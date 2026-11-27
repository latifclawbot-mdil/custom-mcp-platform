"""Effect classification and policy gate for the ZITADEL ops server.

Two questions are answered here, both at startup and again on every call:

1. **What effect does this operation have?** :data:`READ_OPERATIONS` and
   :data:`WRITE_OPERATIONS` are closed sets. An operation in neither is an
   error, never an implicit read. Delete operations are denied twice over: by
   set membership and by the ``delete_`` / ``_delete`` prefix rule, so a future
   handler cannot slip a delete in by naming it plausibly.

2. **Is this deployment allowed to serve it?** ``mode=read`` serves reads only;
   ``mode=apply`` additionally serves writes through
   :mod:`zitadel_ops.approval`. There is no "admin" mode: the requirement is
   that a sensitive write needs an independent approval, and a mode that turns
   that off would be a mode whose whole purpose is to defeat the requirement.

An approval is never minted by this server. Whether one *can* exist is a
deployment fact (is there a trusted approver reachable at all?), so it is
resolved here as :attr:`GateConfig.approval`. Only the asymmetric ``signed``
scheme is accepted: a shared HMAC key would let the server compute the token it
verifies, which is not an independent approval. A deployment that cannot
produce one refuses to serve writes.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Iterable, Literal, Mapping

__all__ = [
    "DENIED_OPERATIONS",
    "Effect",
    "GateConfig",
    "GateConfigError",
    "Mode",
    "READ_OPERATIONS",
    "WRITE_OPERATIONS",
    "classify",
    "load_gate",
    "mcp_tool_names",
]

Mode = Literal["read", "apply"]
Effect = Literal["read", "write"]
Approval = Literal["signed", "none"]

ENV_MODE = "ZITADEL_MCP_MODE"
ENV_APPROVAL = "ZITADEL_MCP_APPROVAL"

VALID_MODES: tuple[Mode, ...] = ("read", "apply")
VALID_APPROVALS: tuple[Approval, ...] = ("signed", "none")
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
        # organizations / instance
        "zitadel_list_organizations",
        "zitadel_get_default_organization",
        "zitadel_list_projects",
    }
)

#: Operations this server implements and classifies as writes. Every one
#: requires independent human approval (see :mod:`zitadel_ops.approval`).
WRITE_OPERATIONS: frozenset[str] = frozenset(
    {
        "zitadel_create_human_user",
        "zitadel_create_machine_user",
        "zitadel_add_machine_secret",
        "zitadel_create_api_application",
        "zitadel_generate_application_secret",
        "zitadel_create_authorization",
        "zitadel_deactivate_user",
        "zitadel_reactivate_user",
        "zitadel_update_human_profile",
        "zitadel_delete_user",
    }
)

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
        if self.mode == "apply" and self.approval != "signed":
            raise GateConfigError(
                f"{ENV_MODE}=apply with {ENV_APPROVAL}={self.approval} would serve writes "
                "with no independent approval mechanism. This server will not mint "
                "approval itself, so it refuses to start instead."
            )

    @property
    def serves_writes(self) -> bool:
        return self.mode == "apply"


def load_gate(env: Mapping[str, str] | None = None) -> GateConfig:
    """Resolve the gate from the environment, failing closed.

    ``ZITADEL_MCP_APPROVAL`` may only *remove* the approval requirement when
    the mode is read-only; combined with ``apply`` it is a startup error. The
    default for ``apply`` is ``signed`` — never a shared-secret scheme.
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


def mcp_tool_names(gate: GateConfig) -> list[str]:
    """The tools that will be advertised in this mode, sorted.

    In ``read`` mode the write tools are not listed at all: a tool that can
    only ever refuse is noise in a model's tool list, and a model that cannot
    see it cannot be talked into attempting it.
    """
    names = set(READ_OPERATIONS)
    if gate.serves_writes:
        names |= WRITE_OPERATIONS
    return sorted(names)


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
