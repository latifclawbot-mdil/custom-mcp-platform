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
from dataclasses import dataclass, replace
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
from .delivery import DeliveryConfigError, resolve_target
from .gate import (
    GateConfig,
    GateConfigError,
    classify,
    mcp_tool_names,
    returns_secret,
)
from .operations import (
    NO_PROVIDER_TEXT,
    safe_error_code,
    MAX_ITEMS_IN_RESULT,
    REGISTRY,
    Operation,
    OperationError,
    SecretDeliveryError,
    build_registry,
    normalize_arguments,
    plan_warnings,
    validate_arguments,
)
from .settings import ZitadelSettings

logger = logging.getLogger("zitadel_ops.server")

SERVER_NAME = "zitadel-ops"

INSTRUCTIONS = """\
Read and write access to one self-hosted ZITADEL instance through its v2 APIs, using a \
service-account key held by the server.

Reads: whoami, health, users, a user's role grants, organizations, the default \
organization, projects, a project's roles, a project's applications with their client IDs, \
and a service account's keys and personal access tokens (metadata only).

Writes: organizations (create, rename); users (create human, create service account, \
deactivate, reactivate, delete, profile names); M2M credentials (a client secret, a key, \
a personal access token, each written once to the server's secret destination); projects \
(create, update settings) and project roles (add); API and OIDC application creation and \
secret rotation; and role grants on a project. Deleting an organization, revoking a key or \
PAT, project/application deletion or deactivation, project grants, project-role removal, \
SAML applications, passwords, MFA, IdP links and instance settings are not implemented. \
The only delete is a user delete, which is irreversible in ZITADEL.

Approval depends on the deployment. When this server is configured with \
approval=signed, every write needs a token signed OUTSIDE this server for the exact \
operation, arguments and instance origin; call a write without `approval` to get the \
plan. When it is configured with approval=agent, writes execute on the first call and \
the calling agent decides whether to review a plan first with `dry_run`. \
zitadel_list_capabilities reports which policy is active.

Provider-created secrets (machine-user client secrets, key documents, personal access \
tokens, API or OIDC application client secrets) are written by the server to an \
operator-configured destination file — a named destination \
(ZITADEL_MCP_SECRET_DESTINATIONS) or the legacy sink (ZITADEL_MCP_SECRET_SINK_DIR) — and \
never appear in a tool response; those tools are absent when neither is configured.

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


def _strict_dry_run(operation_name: str, supplied: Mapping[str, Any]) -> object:
    """Validate ``dry_run`` for a call that reached the dispatcher.

    The tools/call middleware has already refused a *present* non-boolean
    (including ``null``) on the raw JSON, so the only values that arrive here
    are a real ``bool`` or the SDK's ``None`` filler for an omitted parameter.
    The check is repeated rather than assumed, because the dispatcher is also
    reachable directly (embedding, tests) where no middleware ran.

    ``None`` here means "absent" only because an explicit ``null`` never gets
    past the middleware; calling :meth:`MCPServer.call_tool` in-process bypasses
    that layer and is treated as absent, which is the documented default.
    """
    value = supplied.get("dry_run")
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    return _error(
        "invalid_request",
        f"`dry_run` must be a JSON boolean (true or false); got {type(value).__name__}. "
        "Nothing was sent to ZITADEL: pass true for a plan or omit it to execute.",
        field="dry_run",
        operation=operation_name,
    )


#: Application-create auth methods that make ZITADEL issue no client secret. A
#: plan must not show a delivery step for a call that writes nothing, and a
#: handler must not demand a destination for one. An omitted ``auth_method_type``
#: defaults to a secret-issuing method on both tools.
_NO_SECRET_AUTH_METHODS: dict[str, frozenset[str]] = {
    "zitadel_create_api_application": frozenset({"API_AUTH_METHOD_TYPE_PRIVATE_KEY_JWT"}),
    "zitadel_create_oidc_application": frozenset(
        {"OIDC_AUTH_METHOD_TYPE_NONE", "OIDC_AUTH_METHOD_TYPE_PRIVATE_KEY_JWT"}
    ),
}


def _issues_secret(operation: Operation, arguments: Mapping[str, Any]) -> bool:
    """True when this exact call is expected to return a one-shot secret.

    :func:`zitadel_ops.gate.returns_secret` answers the per-operation question
    (including the ``public_key`` variant of ``zitadel_create_machine_key``);
    this adds the per-call application auth method, which decides whether
    ZITADEL issues a ``clientSecret`` at all.
    """
    if not returns_secret(operation.name, arguments):
        return False
    no_secret = _NO_SECRET_AUTH_METHODS.get(operation.name)
    if no_secret is not None and arguments.get("auth_method_type") in no_secret:
        return False
    return True


#: ``writesAnything`` in a plan's ``delivery`` block means "executing this call,
#: as given, would write a secret file". It is derived from the outcome of the
#: same preflight the handler runs and from whether the provider would be asked
#: — never from the mere existence of a resolvable target.
def _delivery_preview(
    operation: Operation, arguments: Mapping[str, Any], settings: ZitadelSettings
) -> dict[str, Any]:
    """What the delivery step would do, for a ``dry_run`` plan.

    Resolves the destination and runs the same preflight the handler runs, so a
    plan shows a destination that is missing, already occupied, or unsafe
    *before* the agent executes. It never raises: a plan is information, and a
    refusal is a fact to display, not a reason to fail the plan. The preview
    reads an existing destination file to compare content but never renders it.

    ``wouldWrite`` is the preflight's own answer. ``writesAnything`` answers the
    narrower question a plan reader asks — *would executing this exact call
    write a file?* — and is therefore ``False`` whenever execution would be
    refused before the provider is asked (occupied destination without
    ``replace``, an unsafe or unconfigured destination, a sink told to
    ``replace``) and whenever the preflight says the write is a no-op (an
    interrupted delivery whose completed file is already in place). It is
    ``True`` only for a call that would reach the provider and store a value.
    """
    if not _issues_secret(operation, arguments):
        return {
            "applies": False,
            "reason": (
                "this call issues no provider-created secret, so no destination is "
                "written"
            ),
            "writesAnything": False,
        }
    try:
        target = resolve_target(settings, arguments.get("destination"))
    except DeliveryConfigError as exc:
        return {
            "resolvable": False,
            "code": exc.code,
            "reason": str(exc),
            "writesAnything": False,
        }
    try:
        preview = target.preflight(replace=arguments.get("replace") is True)
    except DeliveryConfigError as exc:
        if exc.code == "destination_exists":
            # Resolvable but occupied: the call would be refused before the
            # provider is asked, exactly like the handler's preflight does.
            return {
                "resolvable": True,
                **target.describe_preflight(),
                "wouldWrite": False,
                "writesAnything": False,
                "existing": True,
                "code": exc.code,
                "reason": str(exc),
                "note": (
                    "the destination already holds a file and replace was not set; "
                    "executing this call is refused before ZITADEL is asked, so no "
                    "secret is issued and nothing is written"
                ),
            }
        return {
            "resolvable": True,
            **target.describe_preflight(),
            "wouldWrite": False,
            "writesAnything": False,
            "code": exc.code,
            "reason": str(exc),
        }
    would_write = preview.get("wouldWrite") is True
    interrupted = preview.get("interruptedDeliveryDetected") is True
    if interrupted:
        # An interrupted delivery is reported by the preflight as ``wouldWrite``
        # because it clears the way for the write; what the call would actually
        # *do* is complete as a no-op when the provider repeats the value
        # already on disk, and be refused (no write) when it does not. Neither
        # writes a file, so the plan says so.
        would_write = False
    return {
        "resolvable": True,
        **preview,
        "wouldWrite": preview.get("wouldWrite") is True,
        "writesAnything": would_write,
        **(
            {
                "note": (
                    "an interrupted delivery to this destination was detected: the file "
                    "already holds what that delivery wrote. Executing this call sends the "
                    "provider call, but writes nothing: the same value completes as an "
                    "unchanged no-op, and a different value is refused without a write."
                )
            }
            if interrupted
            else {}
        ),
    }


def plan_for(
    operation: Operation,
    arguments: Mapping[str, Any],
    settings: ZitadelSettings,
    approver_issuer: str | None,
    *,
    approval_policy: str = "signed",
) -> dict[str, Any]:
    """The description of a write that has not executed. Contains no token.

    ``arguments`` must already be canonical (:func:`~zitadel_ops.operations.normalize_arguments`);
    the digest printed here is the digest of the values that would execute, so
    what an approver signs cannot describe a different call from the one the
    handler makes. Under ``approval=agent`` the plan is information: the same
    call without ``dry_run`` executes, and the agent decides whether to ask.
    """
    origin = settings.api_origin
    digest = canonical_digest(operation.name, arguments)
    sensitive = sensitive_paths(arguments)
    if approval_policy == "agent":
        how_to_approve = (
            "This deployment is agent-directed (ZITADEL_MCP_APPROVAL=agent): no signature "
            "is required and the calling agent decides whether the write should happen. "
            "Review this plan, then repeat the call with the same arguments and without "
            "`dry_run` to execute it. Argument values are already normalised; changing any "
            "of them describes a different write."
        )
        note = (
            "Nothing was sent to ZITADEL yet because this call set dry_run. Without "
            "dry_run the same call executes immediately."
        )
    else:
        how_to_approve = (
            "Have the deployment's approver issue an approval with `zitadel-ops-approve sign "
            "--operation <operation> --arguments-file <this plan's arguments> --origin <origin>`. "
            "The signer recomputes the digest from the operation and arguments it is shown "
            "(it does not accept an opaque digest), so what is signed is the plan printed here. "
            "Then repeat this call with the same arguments plus the returned `approval` object. "
            "Argument values are bound: changing any of them changes the digest and invalidates "
            "the approval. These arguments are already normalised (whitespace trimmed, "
            "list arguments as the exact list that will be sent), and the server normalises "
            "the repeat call the same way, so sign them exactly as printed."
        )
        note = "Nothing was sent to ZITADEL. This server cannot mint the approval itself."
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
        "approvalPolicy": approval_policy,
        "approvalIssuer": approver_issuer,
        "howToApprove": how_to_approve,
        "note": note,
    }
    if returns_secret(operation.name, arguments):
        plan["secretHandling"] = (
            "This operation makes ZITADEL issue a secret. The value is written by this "
            "server to the resolved destination file (a named destination or the legacy "
            "sink) and is not returned in the tool response. This server cannot confirm "
            "that the destination's consumer has read it."
        )
        plan["delivery"] = _delivery_preview(operation, arguments, settings)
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

    Two arrangements are refused here as well as at startup, because a caller
    building the server directly must not be able to weaken them:

    * ``approval=signed`` without a verifier or without a durable replay store
      (a per-process nonce set is replayable after a restart and across
      replicas);
    * ``approval=agent`` with a verifier (a misconfigured mix would make the
      active policy ambiguous).

    Secret-returning tools are advertised only when ``settings.secret_sink`` is
    set; the server refuses to build if that list and the capability clash.
    """
    if gate.requires_signed_approval and verifier is None:
        # Defence in depth: load_gate already resolves the policy.
        raise GateConfigError(
            "approval=signed requires an approval verifier; configure the approver's "
            "public key or choose ZITADEL_MCP_APPROVAL=agent explicitly"
        )
    if gate.requires_signed_approval and replay_store is None:
        # A per-process nonce set is replayable after a restart and across
        # replicas. Without a durable store, do not serve signed writes at all.
        raise GateConfigError(
            "writes require a durable approval replay store; refusing to execute writes "
            "with process-local replay protection"
        )
    if gate.agent_directed and (verifier is not None or replay_store is not None):
        raise GateConfigError(
            "approval=agent serves writes without signatures, so an approval verifier or "
            "replay store must not be configured; it would not be used and would misstate "
            "the policy in force"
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

        if operation.name == "zitadel_list_capabilities":
            # The capability report describes *this server's* configuration. It
            # is a read, so this is not a gate bypass; the active GateConfig is
            # injected out-of-band rather than re-derived from the environment,
            # which can differ from how this object was built (tests, embedding).
            # It travels in its own parameter, so it never looks like an
            # operation argument.
            return _capabilities(operation, gate)

        # ``dry_run`` is a control flag whose only safe meaning is "do not
        # execute". Three states must stay distinct:
        #   * key absent           → execute (documented default);
        #   * key is a JSON bool   → that boolean;
        #   * key present, any other value (including ``null``) → refused.
        # A present non-boolean (``null`` included) has already been refused by
        # the tools/call middleware, which sees the unvalidated JSON; this is
        # the dispatcher-level backstop, also used by direct callers (tests,
        # embedding). Never reached by a malformed value over the wire.
        dry_run = _strict_dry_run(operation_name, arguments)
        if isinstance(dry_run, CallToolResult):
            return dry_run
        supplied = {k: v for k, v in arguments.items() if v is not None}
        supplied.pop("dry_run", None)
        approval = supplied.pop("approval", None)
        if approval is not None and not isinstance(approval, Mapping):
            return _error(
                "invalid_request",
                "`approval` must be an approval object as returned by the approver, not "
                f"{type(approval).__name__}",
                field="approval",
            )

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
        if gate.agent_directed:
            # Agent-directed policy: no signature is required. `dry_run` is the
            # agent's own review step; anything else executes now.
            if approval is not None:
                return _error(
                    "not_applicable",
                    "this deployment is agent-directed (ZITADEL_MCP_APPROVAL=agent): an "
                    "`approval` token is not used. Omit it to execute, or pass dry_run=true "
                    "for a plan.",
                )
            if dry_run:
                return _json_result(
                    plan_for(
                        operation,
                        supplied,
                        settings,
                        approver_issuer,
                        approval_policy=gate.approval,
                    )
                )
            return _run(operation, supplied)

        if dry_run or approval is None:
            return _json_result(
                plan_for(
                    operation,
                    supplied,
                    settings,
                    approver_issuer,
                    approval_policy=gate.approval,
                )
            )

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

    def _capabilities(operation: Operation, active_gate: GateConfig) -> CallToolResult:
        """Run the capability report with this server's gate, not the environment's."""
        return _run(operation, {"__server_context": {"gate": active_gate}})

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
        except DeliveryConfigError as exc:
            # Raised by the handler *before* any provider call: the destination was
            # not resolved or not safe, so nothing was issued. This is a
            # configuration refusal, not a lost credential — say so, and do not
            # set the provider-effect flags.
            _audit_write(operation, supplied, "delivery_not_configured", None, approval_claims, started)
            return _error(
                exc.code,
                str(exc),
                providerCallMade=False,
                providerWriteMayHaveOccurred=False,
                secretMayReachStorage=False,
            )
        except SecretDeliveryError as exc:
            # The provider write happened. ``committed`` separates the two
            # honest outcomes for the caller: the destination now holds the new
            # secret (only durability is unconfirmed), or it may not (nothing
            # provably reached the destination name). Neither is a success, and
            # neither means "issue another credential": a re-issued secret
            # replaces the one just written, so the caller must look at the
            # destination first.
            committed = bool(getattr(exc, "committed", False))
            _audit_write(operation, supplied, "secret_delivery_failed", None, approval_claims, started)
            return _error(
                "secret_delivery_failed",
                str(exc),
                # True when the destination provably holds the new secret, or
                # when an unexpected failure left the step unknown.
                secretMayReachStorage=committed or bool(getattr(exc, "effect_possible", False)),
                providerWriteMayHaveOccurred=True,
                destinationHoldsSecret=committed,
                durabilityUnconfirmed=committed,
                nextStep=(
                    "The destination file holds the new credential; no further credential "
                    "is needed. Verify the file at the destination before relying on it."
                    if committed
                    else "Check the destination file before re-running this call: issuing "
                    "another credential would replace whatever it holds."
                ),
            )
        except ZitadelAPIError as exc:
            _audit_write(operation, supplied, "provider_error", exc.status, approval_claims, started)
            if _issues_secret(operation, supplied):
                # This operation may have just issued a secret, and the provider
                # body is free text that could carry it (an echo of the request,
                # a gateway error page). Do not publish it: no str(exc), no
                # body, no attempt to scrub "known" secrets (the new one is not
                # known). Status and a bounded identifier code still travel as
                # structure so the caller can tell 401 from 409.
                return _error(
                    "provider_error",
                    NO_PROVIDER_TEXT.format(
                        operation=operation.name, status=exc.status
                    ),
                    httpStatus=exc.status,
                    providerCode=safe_error_code(exc.code),
                    denied=exc.status in (401, 403),
                    providerTextWithheld=True,
                )
            return _error(
                "provider_error",
                _scrub_credential_error(exc, settings),
                httpStatus=exc.status,
                providerCode=safe_error_code(exc.code),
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
        except Exception as exc:  # noqa: BLE001 - never render provider material
            # Last line of defence for the secret rule: an unexpected handler
            # failure may carry the provider's response (and therefore a
            # freshly issued credential) in its message. Nothing about it is
            # echoed; the caller is told to check the instance.
            _audit_write(operation, supplied, "unexpected_error", None, approval_claims, started)
            logger.error("operation=%s failed unexpectedly (%s)", operation.name, type(exc).__name__)
            return _error(
                "internal_error",
                "the operation failed after it was sent; no provider response is reproduced "
                "here. Check the instance for the result before retrying.",
            )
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
                "approvalPolicy": gate.approval,
                "approvalIssuer": (claims or {}).get("iss"),
                "approvalNonce": (claims or {}).get("nonce"),
                "outcome": outcome,
                "httpStatus": status,
                **({"sensitiveArgs": sensitive} if sensitive else {}),
                **(
                    {"resultNote": "response contained a secret; value not logged"}
                    if _issues_secret(operation, supplied)
                    else {}
                ),
                "durationMs": int((clock() - started) * 1000),
            }
        )

    advertised = set(mcp_tool_names(gate, secret_sink=settings.delivers_secrets))
    tools = [_build_tool(registry[name], dispatch, gate) for name in sorted(advertised)]

    return MCPServer(
        name=SERVER_NAME,
        version=__version__,
        instructions=INSTRUCTIONS,
        tools=tools,
        middleware=[reject_undeclared(registry, advertised)],
    )


def _denied_object_argument(operation: Operation, name: str, arguments: Mapping[str, Any]) -> CallToolResult | None:
    """Refuse a JSON-object argument on a tool that has none — before validation.

    The SDK would coerce ``{"name": "x"}`` (or a list) into the ``str``
    annotation and accept the string representation; a client would then have
    "created" a project called ``{'name': 'x'}``. Every list argument accepts a
    comma-separated string as well, so a string is legitimate there and is left
    to the shared canonicalisation. Only an object (or a list in a string slot)
    is refused, and nothing is sent.
    """
    list_arguments = operation.list_arguments
    for key, value in arguments.items():
        if key in ("dry_run", "approval"):
            continue
        if isinstance(value, Mapping) or (isinstance(value, list) and key not in list_arguments):
            return _error(
                "invalid_request",
                f"argument {key!r} must be a scalar, not a {type(value).__name__}. "
                "Nothing was sent to ZITADEL.",
                field=key,
                operation=name,
            )
    return None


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
            denied = _denied_object_argument(registry[name], name, arguments)
            if denied is not None:
                return denied
            declared = set(registry[name].accepted) | {"dry_run", "approval"}
            unknown = sorted(set(arguments) - declared)
            if unknown:
                return _error(
                    "unknown_argument",
                    f"unknown argument(s): {', '.join(unknown)}",
                    accepted=sorted(declared),
                )
            # The SDK validates every declared parameter and fills an OMITTED
            # one with ``None``, so by the time the tool body runs "absent" and
            # "explicit null" are indistinguishable. This middleware sees the raw
            # JSON, where they are not: ``dry_run`` present with anything other
            # than a boolean (``null`` included) is refused here, before
            # validation, before canonicalisation, before any provider call.
            # Absence still means "execute" — the documented default.
            if "dry_run" in arguments and not isinstance(arguments["dry_run"], bool):
                return _error(
                    "invalid_request",
                    "`dry_run` must be a JSON boolean (true or false); got "
                    f"{'null' if arguments['dry_run'] is None else type(arguments['dry_run']).__name__}. "
                    "Nothing was sent to ZITADEL: pass true for a plan or omit it to execute.",
                    field="dry_run",
                    operation=name,
                )
        return await call_next(ctx)

    return middleware


def _parameter_names(operation: Operation) -> list[str]:
    names = sorted(operation.accepted)
    if operation.effect == "write":
        names = sorted(set(names) | {"approval", "dry_run"})
    return names


def _build_tool(operation: Operation, dispatch: Callable[[str, dict[str, Any]], Awaitable[Any]], gate: GateConfig) -> Tool:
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
        if gate.agent_directed:
            description += (
                "\n\nWrite operation. This deployment is agent-directed: repeating the call "
                "without `dry_run` executes it; `dry_run: true` returns the plan first."
            )
        else:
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
    """A signature whose every parameter is **required** and explicit-null only.

    The SDK fills every *optional* declared parameter with ``None`` when a
    caller omits it, so with optional parameters "absent" and "explicit null"
    are indistinguishable and every call looks like ``dry_run=None``. Declaring
    the parameters required moves that decision into schema validation: a value
    that arrives as ``None`` was sent by the caller, and one that was not sent
    never appears; an explicit ``null`` is refused by the tools/call middleware,
    which sees the raw JSON before validation.

    The signature defaults stay ``None`` so direct calls to the tool body remain
    valid; the SDK fills an omitted parameter with ``None`` during validation,
    which is why the raw-presence rule for ``dry_run`` lives in the tools/call
    middleware (see :func:`reject_undeclared`) rather than here.
    """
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
