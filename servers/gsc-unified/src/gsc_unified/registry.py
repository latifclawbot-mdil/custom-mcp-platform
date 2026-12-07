"""The unified registry: one tool set, two independently-authorised halves.

This is the piece that did not exist before. It owns both tool sets and routes
each call to the half that defines it. Three rules make that safe:

1. **Routing is by tool name, not by argument.** A tool belongs to exactly one
   half, decided when the server is built. No argument, prefix, or capability
   flag can make a read tool reach the write half (or the reverse). Both name
   sets are checked for overlap at construction, so a future edit that adds
   ``gsc_delete_site`` to the read half fails loudly instead of making the
   shadowed binding ambiguous.
2. **Each half validates against its own allowlist.** The unified registry does
   not hold a "combined" allowlist and does not touch either half's checks: it
   delegates to :class:`ReadToolRegistry` / :class:`WriteToolRegistry`, which
   enforce ``GSC_ALLOWED_SITES`` and ``GSC_WRITE_ALLOWED_SITES`` respectively.
   A property being readable says nothing about whether it is writable.
3. **One envelope, one error vocabulary.** The result shape is identical for
   both halves, so a gateway or model sees one server, not two that happen to
   share a port.

**What this layer is not.** It does not authorise operations — that is the
gateway's job (LiteLLM key/tool permissions). MCP tool annotations are hints for
the client and are *never* treated as an authorisation decision here or
anywhere else. A caller allowed to invoke ``gsc_delete_site`` through the
gateway can delete; a caller denied it there never reaches this code.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

from .errors import GscError, InvalidArgumentError
from .read_registry import ReadToolRegistry
from .write_registry import WriteToolRegistry

READ = "read"
WRITE = "write"


@dataclass
class ToolResult:
    """What a tool call produced, independent of the MCP transport."""

    text: str
    is_error: bool = False
    #: Which half answered. Useful for traces and for the tests that assert the
    #: read half never emits a write-only error code.
    half: str = ""


@dataclass(frozen=True)
class UnifiedSpec:
    """A tool as seen from outside the server, tagged with its permission half."""

    name: str
    half: str
    required: tuple[str, ...]
    optional: tuple[str, ...]
    description: str
    destructive: bool
    idempotent: bool
    open_world: bool
    accepts: frozenset[str]
    input_schema: Callable[[], dict[str, Any]]

    @property
    def accepted(self) -> tuple[str, ...]:
        return self.required + self.optional

    @property
    def allows_extra(self) -> bool:
        return False


class UnifiedToolRegistry:
    """Owns the read and write registries and dispatches by tool name."""

    def __init__(
        self,
        *,
        read: ReadToolRegistry,
        write: WriteToolRegistry,
    ) -> None:
        overlap = set(read.names()) & set(write.names())
        if overlap:
            raise ValueError(f"tool names must be unique across halves: {sorted(overlap)}")
        self._read = read
        self._write = write
        self._specs: dict[str, UnifiedSpec] = {}
        for spec in read.specs():
            self._specs[spec.name] = UnifiedSpec(
                name=spec.name,
                half=READ,
                required=spec.required,
                optional=spec.optional,
                description=spec.description,
                destructive=spec.destructive,
                idempotent=spec.idempotent,
                open_world=spec.open_world,
                accepts=frozenset(spec.accepted),
                input_schema=spec.input_schema,
            )
        for spec in write.specs():
            self._specs[spec.name] = UnifiedSpec(
                name=spec.name,
                half=WRITE,
                required=spec.required,
                optional=spec.optional,
                description=spec.description,
                destructive=spec.destructive,
                idempotent=spec.idempotent,
                open_world=spec.open_world,
                accepts=frozenset(spec.accepted),
                input_schema=spec.input_schema,
            )

    # -- introspection -----------------------------------------------------

    def names(self) -> list[str]:
        return list(self._specs)

    def specs(self) -> list[UnifiedSpec]:
        return list(self._specs.values())

    def get(self, name: str) -> UnifiedSpec | None:
        return self._specs.get(name)

    def half_of(self, name: str) -> str | None:
        spec = self._specs.get(name)
        return spec.half if spec is not None else None

    @property
    def read_registry(self) -> ReadToolRegistry:
        return self._read

    @property
    def write_registry(self) -> WriteToolRegistry:
        return self._write

    # -- dispatch ----------------------------------------------------------

    def call(self, name: str, arguments: object) -> ToolResult:
        """Validate, dispatch, and envelope the result. Never raises."""
        spec = self._specs.get(name)
        if spec is None:
            error = InvalidArgumentError("unknown tool")
            return _envelope(tool=name, half="", payload=error.to_payload())

        try:
            if spec.half == READ:
                payload = self._read.call(name, arguments)
            else:
                payload = self._write.call(name, arguments)
        except GscError as exc:
            return _envelope(tool=name, half=spec.half, payload=exc.to_payload())
        except Exception as exc:  # never let a traceback reach the caller
            err = GscError(
                "upstream_error",
                f"unexpected failure in {name} ({type(exc).__name__})",
            )
            return _envelope(tool=name, half=spec.half, payload=err.to_payload())

        envelope: dict[str, Any] = {"tool": name}
        if isinstance(payload, Mapping):
            envelope.update(payload)
        else:
            envelope["ok"] = True
            envelope["result"] = payload
        envelope.setdefault("ok", True)
        return _envelope(tool=name, half=spec.half, payload=envelope, ok=True)

    # -- static (process-wide) sessions ------------------------------------

    def reset_sessions(self) -> None:
        """Drop cached credential sessions. Intended for tests only."""
        from . import auth

        auth.reset_sessions()


def _envelope(
    *,
    tool: str,
    half: str,
    payload: Mapping[str, Any],
    ok: bool | None = None,
) -> ToolResult:
    envelope: dict[str, Any] = {"tool": tool}
    envelope.update(payload)
    if ok is not None:
        envelope.setdefault("ok", True)
    is_error = not bool(envelope.get("ok", False))
    try:
        # allow_nan=False keeps the envelope strict JSON: Python would otherwise
        # emit bare NaN/Infinity tokens that strict parsers reject.
        text = json.dumps(envelope, ensure_ascii=False, sort_keys=False, allow_nan=False)
    except (TypeError, ValueError):
        err = GscError("invalid_response", "result could not be serialised")
        envelope = {"tool": tool}
        envelope.update(err.to_payload())
        text = json.dumps(envelope, ensure_ascii=False, allow_nan=False)
        is_error = True
    return ToolResult(text=text, is_error=is_error, half=half)


def build_unified_registry(
    *,
    read_registry: ReadToolRegistry,
    write_registry: WriteToolRegistry,
) -> UnifiedToolRegistry:
    return UnifiedToolRegistry(read=read_registry, write=write_registry)


def describe(registry: UnifiedToolRegistry, *, halve: Iterable[str] | None = None) -> list[str]:
    """Return ``name:half`` strings, optionally filtered to the named halves.

    A debugging aid for operators that also makes the read/write split visible
    without exposing it on the wire.
    """
    wanted = set(halve) if halve is not None else {READ, WRITE}
    return [f"{s.name}:{s.half}" for s in registry.specs() if s.half in wanted]


__all__ = [
    "READ",
    "WRITE",
    "ToolResult",
    "UnifiedSpec",
    "UnifiedToolRegistry",
    "build_unified_registry",
    "describe",
]
