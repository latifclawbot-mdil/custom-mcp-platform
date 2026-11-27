"""stdio entry point for local use: ``python -m zitadel_ops``.

Same server object, same gate, same approval verifier as the HTTP entry point.
Writes still require an approval the server cannot mint.
"""

from __future__ import annotations

import logging
import os
import sys

from .approval import ApprovalError, load_approval_verifier
from .gate import GateConfigError, assert_servable, load_gate, mcp_tool_names
from .server import AuditSink, build_server
from .settings import SettingsError, load_settings

ENV_AUDIT_LOG = "ZITADEL_MCP_AUDIT_LOG"


def main() -> None:
    logging.basicConfig(level=logging.INFO, stream=sys.stderr)
    try:
        gate = load_gate()
        assert_servable(mcp_tool_names(gate), gate)
        settings = load_settings()
        verifier = load_approval_verifier() if gate.serves_writes else None
    except (GateConfigError, SettingsError, ApprovalError) as exc:
        print(f"zitadel-ops: refusing to start: {exc}", file=sys.stderr)
        raise SystemExit(2) from None
    audit_path = (os.environ.get(ENV_AUDIT_LOG) or "").strip() or None
    server = build_server(settings=settings, gate=gate, verifier=verifier, audit=AuditSink(audit_path))
    server.run("stdio")


if __name__ == "__main__":  # pragma: no cover
    main()
