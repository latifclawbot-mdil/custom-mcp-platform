"""stdio entry point for local use: ``python -m zitadel_ops``.

Same server object, same gate, same approval verifier as the HTTP entry point.
Whether writes need a signature depends on ``ZITADEL_MCP_APPROVAL``: ``signed``
(the default with ``apply``) still requires an approval the server cannot mint;
``agent`` executes on the first call.
"""

from __future__ import annotations

import logging
import os
import sys

from .approval import ApprovalError, load_approval_verifier
from .approval_store import ApprovalReplayStore, ReplayStoreError, approval_store_from_env
from .gate import GateConfigError, assert_servable, load_gate, mcp_tool_names
from .server import AuditSink, build_server
from .settings import SettingsError, load_settings

ENV_AUDIT_LOG = "ZITADEL_MCP_AUDIT_LOG"


def main() -> None:
    logging.basicConfig(level=logging.INFO, stream=sys.stderr)
    try:
        gate = load_gate()
        settings = load_settings()
        assert_servable(
            mcp_tool_names(gate, secret_sink=settings.secret_sink is not None), gate
        )
        verifier = load_approval_verifier() if gate.requires_signed_approval else None
        replay_store = None
        if gate.requires_signed_approval:
            store_dir = approval_store_from_env()
            if not store_dir:
                raise ReplayStoreError(
                    "ZITADEL_MCP_APPROVAL_STORE_DIR is required with "
                    "ZITADEL_MCP_APPROVAL=signed (the default with apply): approvals must "
                    "be single-use across restarts. Use ZITADEL_MCP_APPROVAL=agent only if "
                    "this deployment is meant to execute writes without a signature."
                )
            replay_store = ApprovalReplayStore(store_dir)
    except (GateConfigError, SettingsError, ApprovalError, ReplayStoreError) as exc:
        print(f"zitadel-ops: refusing to start: {exc}", file=sys.stderr)
        raise SystemExit(2) from None
    audit_path = (os.environ.get(ENV_AUDIT_LOG) or "").strip() or None
    server = build_server(
        settings=settings,
        gate=gate,
        verifier=verifier,
        replay_store=replay_store,
        audit=AuditSink(audit_path),
    )
    server.run("stdio")


if __name__ == "__main__":  # pragma: no cover
    main()
