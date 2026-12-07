"""MCP stdio server: a thin adapter over :class:`~.registry.UnifiedToolRegistry`.

Targets **mcp 2.3.0**, where the v1 ``FastMCP`` class is ``MCPServer``
(``mcp.server.mcpserver``) and the old ``mcp.server.fastmcp`` module raises on
import by design. Everything interesting — validation, allowlisting, scope
checks, redaction — lives below this module and is testable without a transport.

This layer owns exactly three things:

* one ``MCPServer`` with one ``tools/list`` containing all eight tools (four
  read, four write). The gateway sees one Search Console provider;
* per-tool ``ToolAnnotations`` that are *truthful*: read tools are
  ``read_only`` and non-destructive; write tools are not read-only and the two
  deletes are ``destructive``. These are advisory metadata for the client. They
  are **not** an authorisation control and nothing here consults them: a caller
  that invokes a write tool with no gateway permission to do so is refused by
  the gateway, and the tool itself would execute if it reached this code. The
  only controls this layer can enforce are the allowlists and validation;
* the transport-layer argument gate (``reject_unknown_arguments``) plus an
  ``extra="forbid"`` argument model on every tool. The SDK's default argument
  model silently drops unknown keys, so either layer alone would leave a caller
  able to send ``{"host": "https://evil.example"}`` and have it vanish; together
  they reject it in validation *and* answer with this server's structured
  envelope.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Callable

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.tools import Tool
from mcp.types import ToolAnnotations

from . import __version__
from .allowlist import PropertyAllowlist
from .auth import build_read_client, build_write_client
from .read_client import REQUEST_TIMEOUT_SECONDS as READ_TIMEOUT
from .read_registry import ReadToolRegistry
from .registry import UnifiedSpec, UnifiedToolRegistry, build_unified_registry
from .write_client import REQUEST_TIMEOUT_SECONDS as WRITE_TIMEOUT
from .write_registry import WriteToolRegistry

logger = logging.getLogger("gsc_unified.server")

SERVER_NAME = "gsc-unified"

INSTRUCTIONS = """\
Google Search Console, read and write, for one or more explicitly allowlisted
properties. One server, eight fixed operations, two separate permissions.

Read tools (**request** scope: webmasters.readonly, allowlist: GSC_ALLOWED_SITES):
- gsc_list_sites         list allowlisted accessible properties
- gsc_search_analytics   clicks / impressions / CTR / position, bounded and filtered
- gsc_list_sitemaps      sitemaps with submission, error and warning counts
- gsc_inspect_url        index status of one URL inside an allowlisted property

Write tools (**request** scope: webmasters, allowlist: GSC_WRITE_ALLOWED_SITES):
- gsc_add_site           sites.add       PUT
- gsc_delete_site        sites.delete    DELETE (destructive)
- gsc_submit_sitemap     sitemaps.submit PUT
- gsc_delete_sitemap     sitemaps.delete DELETE (destructive)

The scopes are requested from the OAuth token endpoint; they do not grant access
on their own. Google's IAM and each property's user list decide whether the
principal may read or write it, and this server cannot verify that without an
extra API call.

Rules enforced on every call:
- the property must be in the allowlist for that half; the read and write
  allowlists are separate, and being readable does not imply writable;
- a sitemap URL must be inside the property it is submitted to or deleted from;
- inspected URLs must be inside the property;
- the host, scheme, and HTTP method are fixed; no argument can change them,
  and there is no generic "make a request" tool;
- date ranges, row limits, pagination, dimensions and filters are bounded;
- each write sends at most one request and is never retried automatically.

Approval is NOT enforced by this server. Authorisation — which caller may invoke
which tool — is decided by the LiteLLM MCP gateway in front of it, using the
gateway's per-key tool permissions. Tool annotations are advisory and are not
treated as an authorisation decision.
"""


def _annotations(spec: UnifiedSpec) -> ToolAnnotations:
    """Truthful annotations for one tool, derived from its half and operation."""
    return ToolAnnotations(
        read_only_hint=spec.half == "read",
        destructive_hint=False if spec.half == "read" else bool(spec.destructive),
        idempotent_hint=bool(spec.idempotent),
        open_world_hint=bool(spec.open_world),
    )


def build_read_registry(
    allowlist: PropertyAllowlist,
    *,
    client_factory: Callable[[], Any] | None = None,
) -> ReadToolRegistry:
    """Wire the read registry to a read credential.

    ``client_factory`` is injectable so tests can supply a recorder; production
    passes ``None`` and gets an ADC-backed client built lazily after validation.
    """
    if client_factory is None:
        def _default() -> Any:
            return build_read_client(allowlist=allowlist, timeout=READ_TIMEOUT)

        client_factory = _default
    return ReadToolRegistry(client_factory=client_factory, allowlist=allowlist)


def build_write_registry(
    allowlist: PropertyAllowlist,
    *,
    client_factory: Callable[[], Any] | None = None,
) -> WriteToolRegistry:
    """Wire the write registry to a write credential (lazily, after validation)."""
    if client_factory is None:
        def _default() -> Any:
            return build_write_client(allowlist=allowlist, timeout=WRITE_TIMEOUT)

        client_factory = _default
    return WriteToolRegistry(client_factory=client_factory, allowlist=allowlist)


def create_server(
    *,
    read_allowlist: PropertyAllowlist | None = None,
    write_allowlist: PropertyAllowlist | None = None,
    registry: UnifiedToolRegistry | None = None,
) -> MCPServer:
    """Build the MCP server.

    Both allowlists are resolved *here*, at construction, so a server with no
    configured properties for either half fails immediately instead of serving
    an empty or half-configured capability set that looks healthy.
    """
    if registry is None:
        if read_allowlist is None:
            read_allowlist = PropertyAllowlist.for_reads()
        if write_allowlist is None:
            write_allowlist = PropertyAllowlist.for_writes()
        registry = build_unified_registry(
            read_registry=build_read_registry(read_allowlist),
            write_registry=build_write_registry(write_allowlist),
        )

    # Tools are built explicitly and handed to the constructor. The alternative —
    # `server.add_tool(fn)` — derives the input schema from the function
    # signature; a `**kwargs` handler would then be advertised as "an object with
    # arbitrary keys", which is exactly the free-form contract the registries
    # refuse. Building each Tool ourselves keeps the advertised schema and the
    # enforced schema the same object.
    tools = [_build_tool(registry, spec) for spec in registry.specs()]

    return MCPServer(
        name=SERVER_NAME,
        version=__version__,
        instructions=INSTRUCTIONS,
        tools=tools,
        # Transport-layer argument gating: the SDK would otherwise drop unknown
        # keys silently, and would report an unknown tool as a bare string.
        middleware=[reject_unknown_arguments(registry)],
    )


def _build_tool(registry: UnifiedToolRegistry, spec: UnifiedSpec) -> Tool:
    """Turn one registry spec into an SDK ``Tool`` with the registry's schema.

    The handler is given an explicit, generated signature naming each argument
    the registry accepts, each annotated ``Any``. Two reasons, both learned from
    the SDK's behaviour rather than assumed:

    * ``Tool.from_function`` builds a pydantic model from the signature and the
      SDK invokes the function as ``fn(**validated)``. A ``**kwargs`` handler is
      rejected at call time because that model treats the variadic parameter as
      one required *named* field.
    * Annotating a parameter with a concrete type would make the SDK coerce it
      (``"1000"`` -> ``1000``) and silently override the registry's strict type
      checks. ``Any`` leaves the value exactly as it arrived, so the registry
      remains the only validator.
    """
    tool_name = spec.name
    accepted = list(spec.accepted)

    async def _dispatch(**kwargs: Any) -> Any:
        # The generated signature gives every parameter a `None` default, so an
        # omitted argument would otherwise arrive as an explicit null and trip
        # the registry's type checks. Treating null as absent is the intended
        # reading of an omitted optional JSON argument, and keeps the registry's
        # own defaults in charge.
        supplied = {name: value for name, value in kwargs.items() if value is not None}
        return _render(registry.call(tool_name, supplied))

    handler = _make_handler(tool_name, accepted, _dispatch)
    tool = Tool.from_function(
        handler,
        name=tool_name,
        description=spec.description,
        annotations=_annotations(spec),
        # Unstructured output: the envelope is returned as text, so the SDK does
        # not try to serialise it a second time against an inferred schema.
        structured_output=False,
    )

    # The SDK-derived schema annotates every field `Any` (so it would say
    # `{"type":"string","default":null}` per field). Replace it with the
    # registry's explicit schema, which declares the same argument set with
    # correct types and bounds. `additionalProperties` is set explicitly because
    # unknown keys are rejected and the rewrite below makes that claim true.
    schema = spec.input_schema()
    schema["additionalProperties"] = False
    tool.parameters = schema

    # `Tool.parameters` is only the *advertised* schema. At call time the SDK
    # validates arguments against the pydantic model it derived from the
    # handler signature, and that model's default config silently *drops* keys
    # it does not know. A caller sending `{"site_url": ..., "host": ...}` would
    # therefore succeed with the extra key discarded — verified behaviour, not
    # a hypothesis. Setting `extra="forbid"` on the model the SDK actually uses
    # makes the advertised `additionalProperties: false` true at runtime too,
    # so the rejection happens in validation, before the handler, the allowlist,
    # or any credential. The middleware below is kept as the transport-layer
    # gate: it returns the registry's structured envelope instead of the SDK's
    # validation text.
    try:
        from pydantic import ConfigDict

        tool.fn_metadata.arg_model.model_config = ConfigDict(
            **{**dict(tool.fn_metadata.arg_model.model_config), "extra": "forbid"}
        )
        tool.fn_metadata.arg_model.model_rebuild(force=True)
    except Exception as exc:  # pragma: no cover - SDK shape change
        # Fail at construction rather than serve a tool whose schema promises
        # something the runtime does not enforce.
        raise ValueError(
            f"could not make {tool_name!r} reject unknown arguments "
            f"({type(exc).__name__}); refusing to build a tool that would drop them"
        ) from exc
    return tool


def reject_unknown_arguments(registry: UnifiedToolRegistry) -> Any:
    """Middleware that refuses unknown arguments before the SDK parses them.

    Necessary because the SDK's arg model derives its fields from the handler
    signature and *silently drops* any key not in that signature. A caller
    sending ``{"host": "https://evil.example"}`` would otherwise have the key
    vanish and the call succeed, which is the opposite of fail-closed.

    Running at the transport layer also means the rejection happens before any
    tool code, before the allowlist check, and before credential acquisition.
    It routes by name through the unified registry, so a read tool and a write
    tool are gated by the same rule against their own accepted key sets.
    """

    async def middleware(ctx: Any, call_next: Any) -> Any:
        try:
            method = getattr(ctx, "method", None)
            params = getattr(ctx, "params", None)
        except Exception:  # pragma: no cover - context shape change
            return await call_next(ctx)

        if method == "tools/call" and isinstance(params, dict):
            name = params.get("name")
            spec = registry.get(name) if isinstance(name, str) else None
            if spec is None:
                # An unknown tool name would otherwise surface as a bare
                # "Unknown tool: x" string. Return the same structured envelope
                # every other rejection uses, and do it before dispatch.
                return _mcp_error_result(
                    str(name) if name is not None else "",
                    "invalid_argument",
                    "unknown tool",
                )
            arguments = params.get("arguments")
            if isinstance(arguments, dict) and not spec.allows_extra:
                unknown = set(arguments) - set(spec.accepted)
                if unknown:
                    # Return the registry's own redacted envelope rather than
                    # raising, so the client sees the same structured error
                    # shape as every other rejection.
                    return _mcp_error_result(
                        str(name),
                        "invalid_argument",
                        "unknown argument(s) were supplied",
                        {"count": str(len(unknown))},
                    )
        return await call_next(ctx)

    return middleware


def _mcp_error_result(
    tool_name: str,
    code: str,
    message: str,
    details: dict[str, Any] | None = None,
) -> Any:
    """Build a ``CallToolResult`` carrying a redacted error envelope."""
    from mcp.types import CallToolResult, TextContent

    error: dict[str, Any] = {"code": code, "message": message}
    if details:
        error["details"] = details
    text = json.dumps({"tool": tool_name, "ok": False, "error": error})
    return CallToolResult(content=[TextContent(type="text", text=text)], is_error=True)


def _make_handler(
    tool_name: str,
    accepted: list[str],
    dispatch: Callable[..., Any],
) -> Callable[..., Any]:
    """Build an async handler with ``accepted`` as its literal parameter names."""
    if not accepted:
        async def handler():
            return await dispatch()

        handler.__name__ = tool_name
        return handler

    params = ", ".join(f"{name}: Any = None" for name in accepted)
    source = (
        f"async def handler({params}):\n"
        f"    return await _dispatch({_call_args(accepted)})\n"
    )
    namespace: dict[str, Any] = {"_dispatch": dispatch, "Any": Any}
    # The names come from tool spec declarations in this package, never from a
    # caller, so this is not an injection surface. Names are still validated so
    # a future typo fails loudly at construction instead of at call time.
    for name in accepted:
        if not name.isidentifier():
            raise ValueError(f"invalid argument name in tool spec: {name!r}")
    exec(compile(source, f"<tool:{tool_name}>", "exec"), namespace)
    handler = namespace["handler"]
    handler.__name__ = tool_name
    return handler


def _call_args(accepted: list[str]) -> str:
    return ", ".join(f"{name}={name}" for name in accepted)


def _render(result: Any) -> Any:
    """Render a tool result as an MCP ``CallToolResult``.

    The envelope text carries a structured ``ok: false`` error, and the MCP
    ``isError`` flag is set from the same decision, so the two channels agree.
    Returning only the text would leave ``isError`` at the SDK default of false,
    so a refused property or rejected argument would look like a *successful*
    call to any client that branches on the flag.
    """
    from mcp.types import CallToolResult, TextContent

    return CallToolResult(
        content=[TextContent(type="text", text=result.text)],
        is_error=result.is_error,
    )


__all__ = [
    "INSTRUCTIONS",
    "SERVER_NAME",
    "build_read_registry",
    "build_write_registry",
    "create_server",
    "reject_unknown_arguments",
]
