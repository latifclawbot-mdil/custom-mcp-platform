"""Effect classification and policy gate for the ZITADEL ops server.

Two questions are answered here, both at startup and again on every call:

1. **What effect does this operation have?** :data:`READ_OPERATIONS` and
   :data:`WRITE_OPERATIONS` are closed sets. An operation in neither is an
   error, never an implicit read. Delete operations are denied twice over: by
   set membership and by the ``delete_`` / ``_delete`` prefix rule, so a future
   handler cannot slip a delete in by naming it plausibly.

2. **Is this deployment allowed to serve it?** ``mode=read`` serves reads only;
   ``mode=apply`` additionally serves writes, under one of two explicitly
   configured approval policies:

   * ``approval=signed`` — a write needs a token signed outside this server
     (see :mod:`zitadel_ops.approval`).
   * ``approval=agent`` — the calling agent decides. A write executes on the
     first call; the plan (``dry_run``) is available for review but is not a
     gate.

   ``approval=none`` with ``apply`` stays a startup error: a write-capable
   server with no stated policy is a configuration mistake, not a mode.
   ``apply`` defaults to ``signed``, so an existing deployment never starts
   executing writes without a signature merely because a variable is absent.
   Choosing ``agent`` is an explicit, documented opt-in.

An approval is never minted by this server. Whether one *can* exist is a
deployment fact (is there a trusted approver reachable at all?), so it is
resolved here as :attr:`GateConfig.approval`. Only the asymmetric ``signed``
scheme is accepted: a shared HMAC key would let the server compute the token it
verifies, which is not an independent approval. A deployment that chooses
``signed`` but cannot produce a verifier refuses to serve writes.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Iterable, Literal, Mapping

__all__ = [
    "DENIED_OPERATIONS",
    "Effect",
    "GateConfig",
    "GateConfigError",
    "Mode",
    "READ_OPERATIONS",
    "SECRET_RETURNING_OPERATIONS",
    "WRITE_OPERATIONS",
    "classify",
    "disabled_tool_reasons",
    "load_gate",
    "mcp_tool_names",
    "returns_secret",
]

Mode = Literal["read", "apply"]
Effect = Literal["read", "write"]
#: ``signed`` — an approver signs the exact call (see :mod:`zitadel_ops.approval`).
#: ``agent`` — the calling agent decides; writes execute on the first call.
#: ``none`` — read-only deployments only; refused with ``apply``.
Approval = Literal["signed", "agent", "none"]

ENV_MODE = "ZITADEL_MCP_MODE"
ENV_APPROVAL = "ZITADEL_MCP_APPROVAL"

VALID_MODES: tuple[Mode, ...] = ("read", "apply")
VALID_APPROVALS: tuple[Approval, ...] = ("signed", "agent", "none")
#: Values accepted historically. They are refused with a message that names the
#: reason, so an old deployment fails loudly instead of degrading silently.
RETIRED_APPROVALS: tuple[str, ...] = ("hmac", "hmac-sha256", "shared")

#: Operations this server implements and classifies as reads.
READ_OPERATIONS: frozenset[str] = frozenset(
    {
        # connection / identity of the server itself
        "zitadel_whoami",
        "zitadel_health",
        "zitadel_list_capabilities",
        # users
        "zitadel_list_users",
        "zitadel_get_user",
        "zitadel_list_user_authorizations",
        "zitadel_list_applications",
        # machine-user credentials (metadata only: never key material or a token)
        "zitadel_list_machine_keys",
        "zitadel_list_personal_access_tokens",
        # organizations / instance
        "zitadel_list_organizations",
        "zitadel_get_default_organization",
        "zitadel_list_projects",
        "zitadel_list_project_roles",
    }
)

#: Operations this server implements and classifies as writes. Every one
#: requires independent human approval (see :mod:`zitadel_ops.approval`).
WRITE_OPERATIONS: frozenset[str] = frozenset(
    {
        # organizations: create and rename. Deactivate/activate/delete/domains
        # remain absent by policy (see DENIED_OPERATIONS).
        "zitadel_create_organization",
        "zitadel_update_organization_name",
        "zitadel_create_human_user",
        "zitadel_create_machine_user",
        "zitadel_add_machine_secret",
        "zitadel_create_machine_key",
        "zitadel_create_personal_access_token",
        "zitadel_create_api_application",
        "zitadel_generate_application_secret",
        "zitadel_create_authorization",
        "zitadel_deactivate_user",
        "zitadel_reactivate_user",
        "zitadel_update_human_profile",
        "zitadel_delete_user",
        "zitadel_create_project",
        "zitadel_update_project",
        "zitadel_add_project_role",
        "zitadel_create_oidc_application",
    }
)

#: Writes whose response carries a credential ZITADEL will never show again.
#: They are advertised **only** when a secret sink is configured: their value
#: must not enter an MCP response, a gateway, a model context or a log, and
#: with nowhere else to put it the only honest answer is not to offer the tool.
#:
#: ``AddKey`` returns ``keyContent`` (a service-account JSON key document that
#: contains an RSA private key) and ``AddPersonalAccessToken`` returns ``token``
#: (a bearer credential). Both are one-shot exactly like a client secret, so
#: they are in this set and follow the same sink-only delivery.
SECRET_RETURNING_OPERATIONS: frozenset[str] = frozenset(
    {
        "zitadel_add_machine_secret",
        "zitadel_create_machine_key",
        "zitadel_create_personal_access_token",
        "zitadel_create_api_application",
        "zitadel_generate_application_secret",
        "zitadel_create_oidc_application",
    }
)

#: Of :data:`SECRET_RETURNING_OPERATIONS`, ``zitadel_create_machine_key`` has a
#: form that issues no secret: with a caller-supplied ``public_key`` ZITADEL keeps
#: only the public half. :func:`returns_secret` answers the per-call question, so
#: the plan and the audit line do not claim a credential was issued when none was.
def returns_secret(operation: str, arguments: Mapping[str, Any]) -> bool:
    """True when a successful call of this operation returns a one-shot secret."""
    if operation not in SECRET_RETURNING_OPERATIONS:
        return False
    if operation == "zitadel_create_machine_key" and arguments.get("public_key") not in (None, ""):
        return False
    return True


#: Writes whose reversal is not an operation this server offers (deletion is
#: final in ZITADEL). The approval requirement for these is identical; the
#: difference is what the plan *says*, so a human approving one knows it.
IRREVERSIBLE_OPERATIONS: frozenset[str] = frozenset({"zitadel_delete_user"})

#: Every ZITADEL delete operation that exists in the APIs this server targets,
#: named so that a report can enumerate them instead of implying they are
#: absent from ZITADEL. None is implemented, except ``zitadel_delete_user``,
#: which the user explicitly permitted and which is approval-gated.
DENIED_OPERATIONS: frozenset[str] = frozenset(
    {
        "zitadel_delete_organization",
        "zitadel_delete_organization_domain",
        "zitadel_delete_organization_metadata",
        "zitadel_delete_organization_settings",
        "zitadel_delete_authorization",
        "zitadel_delete_user_metadata",
        "zitadel_delete_project",
        "zitadel_delete_application",
        "zitadel_delete_grant",
        "zitadel_delete_machine_key",
        "zitadel_delete_machine_secret",
        "zitadel_delete_personal_access_token",
        "zitadel_delete_idp_link",
        "zitadel_delete_passkey",
        "zitadel_delete_totp",
        "zitadel_delete_u2f",
    }
)

DENIED_PREFIXES: tuple[str, ...] = ("delete_", "zitadel_delete_")
#: Suffixes that mark a removal even when the verb is not "delete".
DENIED_SUFFIXES: tuple[str, ...] = ("_delete", "_remove", "_destroy", "_purge")

#: The one delete the user permitted by name in the prior discussion.
PERMITTED_DELETES: frozenset[str] = frozenset({"zitadel_delete_user"})


class GateConfigError(RuntimeError):
    """The server is configured for an effect it must not perform."""


@dataclass(frozen=True)
class GateConfig:
    mode: Mode
    approval: Approval

    def __post_init__(self) -> None:
        if self.mode not in VALID_MODES:
            raise GateConfigError(
                f"{ENV_MODE} must be one of {', '.join(VALID_MODES)}; got {self.mode!r}"
            )
        if self.approval in RETIRED_APPROVALS:
            raise GateConfigError(
                f"{ENV_APPROVAL}={self.approval} is no longer supported: a shared HMAC key "
                "lets this server compute the approvals it verifies. Configure the approver's "
                f"public key and use {ENV_APPROVAL}=signed."
            )
        if self.approval not in VALID_APPROVALS:
            raise GateConfigError(
                f"{ENV_APPROVAL} must be one of {', '.join(VALID_APPROVALS)}; "
                f"got {self.approval!r}"
            )
        if self.mode == "apply" and self.approval == "none":
            raise GateConfigError(
                f"{ENV_MODE}=apply with {ENV_APPROVAL}=none would serve writes "
                "with no stated policy for them. Choose "
                f"{ENV_APPROVAL}=agent (the calling agent decides) or "
                f"{ENV_APPROVAL}=signed (an external approver signs each write)."
            )
        if self.mode == "read" and self.approval == "agent":
            raise GateConfigError(
                f"{ENV_APPROVAL}=agent is a write policy and {ENV_MODE}=read serves no "
                f"writes; set {ENV_MODE}=apply or {ENV_APPROVAL}=none."
            )

    @property
    def serves_writes(self) -> bool:
        return self.mode == "apply"

    @property
    def agent_directed(self) -> bool:
        """True when writes execute on the first call without a signature."""
        return self.serves_writes and self.approval == "agent"

    @property
    def requires_signed_approval(self) -> bool:
        """True when a write needs a verifier and a durable replay store."""
        return self.serves_writes and self.approval == "signed"


def load_gate(env: Mapping[str, str] | None = None) -> GateConfig:
    """Resolve the gate from the environment, failing closed.

    ``apply`` without ``ZITADEL_MCP_APPROVAL`` stays ``signed``: the safe
    default for a write-capable server is the one that cannot execute a write
    by accident. ``agent`` is only ever reached by naming it.
    """
    source = os.environ if env is None else env
    mode = (source.get(ENV_MODE) or "read").strip().lower()
    raw_approval = (source.get(ENV_APPROVAL) or "").strip().lower()
    if raw_approval:
        approval = raw_approval
    else:
        approval = "signed" if mode == "apply" else "none"
    return GateConfig(mode=mode, approval=approval)  # type: ignore[arg-type]


def _is_denied_name(operation: str) -> bool:
    if operation in PERMITTED_DELETES:
        return False
    if operation in DENIED_OPERATIONS:
        return True
    if operation.startswith(DENIED_PREFIXES):
        return True
    return operation.endswith(DENIED_SUFFIXES)


def classify(operation: str) -> Effect:
    """Return the effect of ``operation``, or refuse to classify it."""
    if _is_denied_name(operation):
        raise GateConfigError(f"{operation!r} is a denied operation")
    if operation in READ_OPERATIONS:
        return "read"
    if operation in WRITE_OPERATIONS:
        return "write"
    raise GateConfigError(
        f"{operation!r} is not classified as a read or write operation; refusing to serve it"
    )


def mcp_tool_names(gate: GateConfig, *, secret_sink: bool = False) -> list[str]:
    """The tools that will be advertised in this mode, sorted.

    In ``read`` mode the write tools are not listed at all: a tool that can
    only ever refuse is noise in a model's tool list, and a model that cannot
    see it cannot be talked into attempting it. In ``apply`` mode every write is
    listed except the secret-returning ones, which appear only when the server
    has a configured secret sink (``secret_sink=True``) — that is the only
    arrangement where executing them cannot put a provider-created plaintext
    credential into an MCP response.
    """
    names = set(READ_OPERATIONS)
    if gate.serves_writes:
        names |= WRITE_OPERATIONS
        if not secret_sink:
            names -= SECRET_RETURNING_OPERATIONS
    return sorted(names)


def disabled_tool_reasons(gate: GateConfig, *, secret_sink: bool = False) -> dict[str, str]:
    """Every implemented tool this deployment does not advertise, and why.

    Used by ``zitadel_list_capabilities`` and the docs so a missing tool is
    explained rather than inferred. The reasons are deployment facts, not
    guesses: read mode, or a secret-returning write with no configured sink.
    """
    advertised = set(mcp_tool_names(gate, secret_sink=secret_sink))
    reasons: dict[str, str] = {}
    for name in sorted(READ_OPERATIONS | WRITE_OPERATIONS):
        if name in advertised:
            continue
        if not gate.serves_writes:
            reasons[name] = f"write tool hidden because {ENV_MODE}=read"
        elif name in SECRET_RETURNING_OPERATIONS:
            reasons[name] = (
                "disabled because no secret sink is configured "
                "(ZITADEL_MCP_SECRET_SINK_DIR): the response would carry a "
                "provider-created secret that must not enter an MCP response"
            )
        else:  # pragma: no cover - nothing else can be hidden
            reasons[name] = "not advertised in this configuration"
    return reasons


def assert_servable(operations: Iterable[str], gate: GateConfig) -> None:
    """Startup check: every implemented operation must be servable in this mode."""
    problems: list[str] = []
    for operation in operations:
        try:
            effect = classify(operation)
        except GateConfigError as exc:
            problems.append(str(exc))
            continue
        if effect == "write" and not gate.serves_writes:
            problems.append(f"{operation!r} is a write operation but {ENV_MODE}={gate.mode}")
    if problems:
        raise GateConfigError(
            "refusing to start with this operation set: " + "; ".join(sorted(problems))
        )
