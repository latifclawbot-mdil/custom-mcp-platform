"""MCP server wiring: tools, gate-first dispatch, approval, and the audit log.

Request path for a write
------------------------
1. The SDK has coerced arguments to the advertised schema (unknown keys are
   refused by the argument model).
2. :func:`dispatch` resolves the operation and asks :mod:`zitadel_ops.gate`
   for its effect. A write on a read-only server is refused here.
3. Before anything is hashed or sent, the arguments are canonicalised once by
   :func:`zitadel_ops.operations.normalize_arguments` (ASCII whitespace trimmed,
   list arguments coerced to the list the handler would build, unnormalisable
   shapes refused), then checked against the argument rules the handler applies
   by :func:`zitadel_ops.operations.validate_arguments` (numeric ids, real
   booleans, role-key charset, empty-after-trim required values). Both happen
   *after* normalisation and *before* the plan, the approval check and the
   nonce, so an approval can only ever bind a call that can actually run.
4. A write with no ``approval`` returns the **plan**: the operation, its
   effect, the redacted canonical arguments, the digest the approver must sign, the
   instance origin, and a statement that nothing executed. **No token is
   minted.** The only thing that can unlock the write is an approval produced
   outside this server against that digest.
5. With an approval, :class:`~zitadel_ops.approval.ApprovalVerifier` checks
   origin, digest, issuer, signature and expiry. The nonce is then consumed in
   :class:`~zitadel_ops.approval_store.ApprovalReplayStore`, which records it
   on disk under an exclusive lock. A second call with the same nonce is
   refused — in this process, another process, or after a restart.
6. Handler executes; the audit sink records one line for the attempt.

Reads never touch the approval path and never touch the audit sink.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import logging
import threading
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Mapping, Sequence

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.tools import Tool
from mcp.types import CallToolResult, TextContent, ToolAnnotations

from . import __version__
from .approval import (
    ApprovalError,
    ApprovalVerifier,
    canonical_digest,
    redacted_arguments,
    sensitive_paths,
)
from .approval_store import ApprovalReplayStore
from .auth import TokenError
from .client import (
    AmbiguousWrite,
    ZitadelAPIError,
    ZitadelClient,
    ZitadelTransportError,
    sanitize,
    settings_secrets_for,
)
from .gate import GateConfig, GateConfigError, classify, mcp_tool_names
from .operations import (
    MAX_ITEMS_IN_RESULT,
    REGISTRY,
    Operation,
    OperationError,
    build_registry,
    normalize_arguments,
    plan_warnings,
    validate_arguments,
)
from .settings import ZitadelSettings

logger = logging.getLogger("zitadel_ops.server")

SERVER_NAME = "zitadel-ops"

#: Writes whose response carries a credential that ZITADEL will not show again.
#: The audit line records that this happened, never the value.
_SECRET_RETURNING_OPERATIONS: frozenset[str] = frozenset(
    {
        "zitadel_add_machine_secret",
        "zitadel_create_api_application",
        "zitadel_generate_application_secret",
    }
)

INSTRUCTIONS = """\
Read and write access to one self-hosted ZITADEL instance through its v2 APIs, using a \
service-account key held by the server.

Reads: whoami, health, users, a user's role grants, organizations, the default \
organization, projects, and a project's applications with their client IDs.

Writes: human users (create, profile names, deactivate, reactivate, delete) and M2M \
provisioning (create a service account, generate its client secret, create an API \
application, rotate an application secret, grant roles on a project). Delete is \
irreversible in ZITADEL and is the only delete this server offers. Not implemented: \
project/application updates and deletions, machine keys and PATs, passwords, MFA, IdP \
links, and instance settings.

Every write needs an approval signed OUTSIDE this server by the deployment's approver, \
for the exact operation, arguments and instance origin of the call. Call a write without \
`approval` and you get the plan; `zitadel-ops-approve sign` recomputes the digest from the \
operation and arguments it is shown. This server holds only the approver's public key, so \
it cannot issue or forge that approval. A signature proves the approver key holder signed \
these arguments; it does not by itself prove a human reviewed them.

Use zitadel_list_capabilities to see the complete implemented/not-implemented list.
"""

#: Capability answer text is derived from the registry; guard against the two
#: drifting apart (a test asserts this).
assert "list_capabilities" in "".join(sorted(op.name for op in REGISTRY))


class AuditSink:
    """Append-only JSON-lines record of write *attempts*, one per call.

    Failures here are logged and swallowed: an audit-log outage must surface to
    the operator, but is not a reason to fail a write that already executed
    (the caller is told what happened; the write cannot be un-sent).
    """

    def __init__(self, path: str | None) -> None:
        self._path = path
        self._lock = threading.Lock()

    def record(self, entry: Mapping[str, Any]) -> None:
        if not self._path:
            return
        line = json.dumps({"ts": time.time(), **entry}, sort_keys=True, default=str)
        try:
            with self._lock, open(self._path, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError as exc:
            logger.error("audit sink write failed: %s", type(exc).__name__)


def _scrub_credential_error(exc: BaseException, settings: ZitadelSettings) -> str:
    """A provider failure message that cannot carry the credential.

    ``sanitize`` removes the exact client id/secret as well as JWT/email shapes.
    This is the single place the tool layer turns an exception into the text a
    model will see, so the secret-free guarantee is not repeated per branch.
    """
    return sanitize(str(exc), limit=200, secrets=settings_secrets_for(settings))


def _annotations(effect: str, *, irreversible: bool = False) -> ToolAnnotations:
    if effect == "read":
        return ToolAnnotations(
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=False,
        )
    return ToolAnnotations(
        read_only_hint=False,
        destructive_hint=irreversible,
        idempotent_hint=False,
        open_world_hint=False,
    )


def _json_result(payload: Any, *, is_error: bool = False) -> CallToolResult:
    body = json.dumps(payload, indent=2, default=str)
    return CallToolResult(
        content=[TextContent(type="text", text=body)],
        structured_content=payload if isinstance(payload, dict) else {"result": payload},
        is_error=is_error,
    )


def _error(code: str, message: str, **extra: Any) -> CallToolResult:
    return _json_result({"error": {"code": code, "message": message, **extra}}, is_error=True)


def plan_for(
    operation: Operation,
    arguments: Mapping[str, Any],
    settings: ZitadelSettings,
    approver_issuer: str | None,
) -> dict[str, Any]:
    """The description of a write that has not executed. Contains no token.

    ``arguments`` must already be canonical (:func:`~zitadel_ops.operations.normalize_arguments`);
    the digest printed here is the digest of the values that will execute, so
    what the approver signs cannot describe a different call from the one the
    handler makes.
    """
    origin = settings.api_origin
    digest = canonical_digest(operation.name, arguments)
    sensitive = sensitive_paths(arguments)
    plan: dict[str, Any] = {
        "executed": False,
        "operation": operation.name,
        "effect": "write",
        "irreversible": operation.irreversible,
        "instance": origin,
        "arguments": redacted_arguments(arguments),
        "sensitiveArguments": sensitive,
        "digest": digest,
        "origin": origin,
        "approvalIssuer": approver_issuer,
        "howToApprove": (
            "Have the deployment's approver issue an approval with `zitadel-ops-approve sign "
            "--operation <operation> --arguments-file <this plan's arguments> --origin <origin>`. "
            "The signer recomputes the digest from the operation and arguments it is shown "
            "(it does not accept an opaque digest), so what is signed is the plan printed here. "
            "Then repeat this call with the same arguments plus the returned `approval` object. "
            "Argument values are bound: changing any of them changes the digest and invalidates "
            "the approval. These arguments are already normalised (whitespace trimmed, "
            "list arguments as the exact list that will be sent), and the server normalises "
            "the repeat call the same way, so sign them exactly as printed."
        ),
        "note": "Nothing was sent to ZITADEL. This server cannot mint the approval itself.",
    }
    warnings = plan_warnings(operation, arguments)
    if operation.irreversible:
        warnings.insert(0, "This operation is irreversible in ZITADEL.")
    if warnings:
        plan["warning"] = " ".join(warnings)
        plan["warnings"] = warnings
    return plan


def build_server(
    *,
    settings: ZitadelSettings,
    gate: GateConfig,
    verifier: ApprovalVerifier | None,
    replay_store: ApprovalReplayStore | None = None,
    client_factory: Callable[[ZitadelSettings], Any] | None = None,
    audit: AuditSink | None = None,
    clock: Callable[[], float] = time.time,
) -> MCPServer:
    """Build the MCP server.

    ``client_factory`` exists so tests can inject a fake client without a
    network. The real client is constructed lazily on the first call that needs
    it, so ``initialize``/``tools/list`` never touch the credential.
    """
    if gate.serves_writes and verifier is None:
        # Defence in depth: load_gate already refuses this combination.
        raise GateConfigError("writes require an approval verifier")
    if gate.serves_writes and replay_store is None:
        # A per-process nonce set is replayable after a restart and across
        # replicas. Without a durable store, do not serve writes at all.
        raise GateConfigError(
            "writes require a durable approval replay store; refusing to execute writes "
            "with process-local replay protection"
        )
    registry = build_registry()
    sink = audit or AuditSink(None)
    _client: dict[str, Any] = {}

    def get_client() -> Any:
        if "client" not in _client:
            _client["client"] = client_factory(settings) if client_factory else ZitadelClient(settings)
        return _client["client"]

    def check_arguments(operation: Operation, supplied: Mapping[str, Any]) -> CallToolResult | None:
        """Shape checks that run on the **canonical** arguments.

        Must be called after :func:`normalize_arguments`: a required value of
        ``"   "`` is only recognisably empty once ASCII whitespace is trimmed,
        and a value that normalisation refuses must not reach a plan.
        """
        unknown = operation.unknown_arguments(supplied)
        if unknown:
            return _error(
                "unknown_argument",
                f"unknown argument(s): {', '.join(unknown)}",
                accepted=sorted(operation.accepted),
            )
        missing = sorted(name for name in operation.required if supplied.get(name) in (None, ""))
        if missing:
            return _error(
                "missing_argument",
                f"missing required argument(s): {', '.join(missing)}",
                missing=missing,
            )
        return None

    def refuse_arguments(operation: Operation, supplied: Mapping[str, Any], error: OperationError) -> None:
        """Audit one refused argument set (no values recorded) and return nothing."""
        del supplied
        if operation.effect != "write":
            return
        sink.record(
            {
                "operation": operation.name,
                "instance": settings.api_origin,
                "outcome": "invalid_request",
                "code": "noncanonical_argument",
                **({"field": error.field} if error.field is not None else {}),
            }
        )

    async def dispatch(operation_name: str, arguments: dict[str, Any]) -> CallToolResult:
        try:
            return await _dispatch(operation_name, arguments)
        except TokenError as exc:
            # Last-resort net around the whole call: a credential failure raised
            # anywhere below (including while preparing the client) becomes a
            # structured, secret-free answer. An uncaught exception here would
            # surface to the caller as an opaque transport-level tool error.
            logger.warning("credential exchange failed for %s (%s)", operation_name, type(exc).__name__)
            return _error(
                "authentication_failed",
                "the ZITADEL token endpoint refused this server's credential; "
                "the current request was not sent",
                detail=_scrub_credential_error(exc, settings),
                authenticationMethod=settings.auth_method,
            )

    async def _dispatch(operation_name: str, arguments: dict[str, Any]) -> CallToolResult:
        operation = registry[operation_name]
        try:
            effect = classify(operation.name)
        except GateConfigError as exc:  # pragma: no cover - registry is checked at startup
            return _error("not_permitted", str(exc))

        supplied = {k: v for k, v in arguments.items() if v is not None}
        dry_run = supplied.pop("dry_run", False)
        approval = supplied.pop("approval", None)

        try:
            # One canonical form, computed before the digest, the plan, the
            # approval check and the handler. Everything below this line sees
            # only these values, so an approval can only ever describe the
            # call that will actually be made.
            supplied = normalize_arguments(operation, supplied)
            # …and the handler's own value rules, applied to that canonical
            # form here rather than at execution time. Typing a bad value is
            # not a provider event and must cost no approval: it is refused
            # before the plan, the digest and the nonce.
            validate_arguments(operation, supplied)
        except OperationError as exc:
            refuse_arguments(operation, supplied, exc)
            return _error(
                "invalid_request",
                str(exc),
                **({"field": exc.field} if exc.field is not None else {}),
            )

        # Shape checks on the canonical values: whitespace-only is now empty,
        # so a required argument cannot slip into a plan as "   ".
        refusal = check_arguments(operation, supplied)
        if refusal is not None:
            return refusal

        if effect == "write" and not gate.serves_writes:
            return _error(
                "write_not_permitted",
                f"this server is configured read-only (mode={gate.mode})",
            )

        if effect == "read":
            if dry_run or approval is not None:
                return _error("not_applicable", "dry_run and approval apply only to writes")
            return _run(operation, supplied)

        # -- write, pre-execution ----------------------------------------
        approver_issuer = verifier.issuer if verifier else None
        if dry_run or approval is None:
            return _json_result(plan_for(operation, supplied, settings, approver_issuer))

        assert verifier is not None and replay_store is not None
        try:
            claims = verifier.verify(operation.name, supplied, approval, origin=settings.api_origin)
        except ApprovalError as exc:
            sink.record(
                {
                    "operation": operation.name,
                    "instance": settings.api_origin,
                    "digest": canonical_digest(operation.name, supplied),
                    "outcome": "refused",
                    "code": exc.code,
                }
            )
            return _error(exc.code, str(exc), digest=canonical_digest(operation.name, supplied))
        except Exception as unexpected:  # noqa: BLE001 - a verifier bug is a refusal, not a crash
            # Any unexpected verifier failure fails closed and is audited; it
            # must never surface as an unhandled exception (which some MCP
            # transports turn into a 500 and others into a silent drop).
            logger.exception("approval verification failed unexpectedly for %s", operation.name)
            code = "approval_malformed"
            sink.record(
                {
                    "operation": operation.name,
                    "instance": settings.api_origin,
                    "digest": canonical_digest(operation.name, supplied),
                    "outcome": "refused",
                    "code": code,
                    "detail": type(unexpected).__name__,
                }
            )
            return _error(code, "approval could not be verified", digest=canonical_digest(operation.name, supplied))
        # Consume the nonce before executing. The store is the single source of
        # truth: it is atomic across threads, processes and restarts. A store
        # failure fails closed rather than executing without single use.
        outcome = replay_store.consume(
            nonce=claims["nonce"],
            digest=claims["digest"],
            origin=claims["origin"],
            expires_at=claims["exp"],
        )
        if not outcome.ok:
            code = "approval_replayed" if outcome.status == "replayed" else "approval_store_unavailable"
            message = (
                "approval nonce was already used"
                if outcome.status == "replayed"
                else "the approval replay store could not record this approval; refusing the write"
            )
            sink.record(
                {
                    "operation": operation.name,
                    "instance": settings.api_origin,
                    "digest": canonical_digest(operation.name, supplied),
                    "outcome": "refused",
                    "code": code,
                }
            )
            return _error(code, message, digest=canonical_digest(operation.name, supplied))
        return _run(operation, supplied, approval_claims=claims)

    def _run(operation: Operation, supplied: Mapping[str, Any], *, approval_claims: Mapping[str, Any] | None = None) -> CallToolResult:
        started = clock()
        try:
            result = operation.handler(get_client(), supplied)
        except TokenError as exc:
            # A token exchange or refresh failed. Return a structured,
            # secret-free error instead of allowing the exception to escape
            # through the MCP transport.
            _audit_write(operation, supplied, "authentication_error", None, approval_claims, started)
            return _error(
                "authentication_failed",
                "the ZITADEL token endpoint refused this server's credential; "
                "the current request was not sent",
                detail=_scrub_credential_error(exc, settings),
                authenticationMethod=settings.auth_method,
            )
        except AmbiguousWrite as exc:
            _audit_write(operation, supplied, "ambiguous", None, approval_claims, started)
            return _error("ambiguous", _scrub_credential_error(exc, settings))
        except ZitadelAPIError as exc:
            _audit_write(operation, supplied, "provider_error", exc.status, approval_claims, started)
            return _error(
                "provider_error",
                str(exc),
                httpStatus=exc.status,
                providerCode=exc.code,
                # 401/403 are the provider refusing this service account; a
                # 404/409/5xx is a different problem. The caller needs to tell
                # "not allowed" from "wrong id" without parsing text.
                denied=exc.status in (401, 403),
            )
        except ZitadelTransportError as exc:
            _audit_write(operation, supplied, "transport_error", None, approval_claims, started)
            return _error("transport_error", _scrub_credential_error(exc, settings))
        except OperationError as exc:
            # ``supplied`` is already canonical here, so normalisation of a
            # known write cannot refuse at execution time; keep the fallback
            # fail-closed rather than raising through the transport.
            _audit_write(operation, supplied, "invalid_request", None, approval_claims, started)
            return _error("invalid_request", str(exc))
        if operation.effect == "write":
            _audit_write(operation, supplied, "ok", None, approval_claims, started)
            logger.info(
                "operation=%s effect=write ok nonce=%s",
                operation.name,
                (approval_claims or {}).get("nonce", "-")[:8],
            )
        return _json_result(result.payload)

    def _audit_write(
        operation: Operation,
        supplied: Mapping[str, Any],
        outcome: str,
        status: int | None,
        claims: Mapping[str, Any] | None,
        started: float,
    ) -> None:
        """One audit line per write attempt. Argument values never enter it.

        The line carries the digest (which binds the arguments including
        secrets) and the paths of sensitive fields, but not the values: an
        audit log that recorded a freshly generated client secret would be a
        second copy of that secret.
        """
        if operation.effect != "write":
            return
        sensitive = sensitive_paths(supplied)
        sink.record(
            {
                "operation": operation.name,
                "instance": settings.api_origin,
                "digest": canonical_digest(operation.name, supplied),
                "actor": settings.actor,
                "approvalIssuer": (claims or {}).get("iss"),
                "approvalNonce": (claims or {}).get("nonce"),
                "outcome": outcome,
                "httpStatus": status,
                **({"sensitiveArgs": sensitive} if sensitive else {}),
                **(
                    {"resultNote": "response contained a secret; value not logged"}
                    if operation.name in _SECRET_RETURNING_OPERATIONS
                    else {}
                ),
                "durationMs": int((clock() - started) * 1000),
            }
        )

    advertised = set(mcp_tool_names(gate))
    tools = [_build_tool(registry[name], dispatch) for name in sorted(advertised)]

    return MCPServer(
        name=SERVER_NAME,
        version=__version__,
        instructions=INSTRUCTIONS,
        tools=tools,
        middleware=[reject_undeclared(registry, advertised)],
    )


def reject_undeclared(registry: Mapping[str, Operation], advertised: set[str]) -> Any:
    """Refuse unknown tools and undeclared arguments before the SDK parses them.

    The SDK's argument model is derived from the generated signature and
    refuses extra keys only because :func:`_build_tool` sets ``extra=forbid``.
    This middleware is the second line: it also refuses tools that exist in the
    registry but are not advertised in this mode (e.g. a write tool on a
    read-only server), so a client that cached a tool list from another
    deployment cannot call one by name.
    """

    async def middleware(ctx: Any, call_next: Any) -> Any:
        if getattr(ctx, "method", None) != "tools/call":
            return await call_next(ctx)
        params = getattr(ctx, "params", None)
        if not isinstance(params, dict):
            return await call_next(ctx)
        name = params.get("name")
        if not isinstance(name, str) or name not in advertised:
            return _error("unknown_tool", f"unknown tool: {name!r}")
        arguments = params.get("arguments")
        if isinstance(arguments, dict):
            declared = set(registry[name].accepted) | {"dry_run", "approval"}
            unknown = sorted(set(arguments) - declared)
            if unknown:
                return _error(
                    "unknown_argument",
                    f"unknown argument(s): {', '.join(unknown)}",
                    accepted=sorted(declared),
                )
        return await call_next(ctx)

    return middleware


def _parameter_names(operation: Operation) -> list[str]:
    names = sorted(operation.accepted)
    if operation.effect == "write":
        names = sorted(set(names) | {"approval", "dry_run"})
    return names


def _build_tool(operation: Operation, dispatch: Callable[[str, dict[str, Any]], Awaitable[Any]]) -> Tool:
    """Turn one operation into an SDK ``Tool`` with an explicit signature.

    Parameters are annotated ``Any`` so the SDK does not coerce ``"10"`` to
    ``10``; the operation's own validators are the only type authority.
    """
    params = _parameter_names(operation)

    async def _call(**kwargs: Any) -> Any:
        return await dispatch(operation.name, kwargs)

    _call.__signature__ = _make_signature(params)  # type: ignore[attr-defined]
    _call.__annotations__ = {name: Any for name in params} | {"return": Any, "kwargs": Any}

    description = operation.description
    if operation.effect == "write":
        description += (
            "\n\nWrite operation. Call without `approval` for the plan and digest; the "
            "approval must be issued outside this server for that digest."
        )
        if operation.irreversible:
            description += " IRREVERSIBLE."

    tool = Tool.from_function(
        _call,
        name=operation.name,
        description=description,
        annotations=_annotations(operation.effect, irreversible=operation.irreversible),
    )
    if isinstance(tool.parameters, dict):
        tool.parameters["additionalProperties"] = False
    arg_model = tool.fn_metadata.arg_model
    arg_model.model_config["extra"] = "forbid"
    arg_model.model_rebuild(force=True)
    return tool


def _make_signature(params: Sequence[str]) -> inspect.Signature:
    return inspect.Signature(
        [
            inspect.Parameter(name, kind=inspect.Parameter.KEYWORD_ONLY, default=None, annotation=Any)
            for name in params
        ],
        return_annotation=Any,
    )


def plan_fingerprint(operation: str, arguments: Mapping[str, Any]) -> str:
    """Stable short id for logs, derived from the digest."""
    return canonical_digest(operation, arguments)[:16]
