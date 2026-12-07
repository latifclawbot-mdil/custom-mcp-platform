"""Authenticated Streamable HTTP entry point for the ZITADEL ops MCP server.

Startup order, each step fail-closed and each exiting ``2`` with one
secret-free line on stderr:

1. Gate: ``ZITADEL_MCP_MODE`` must be ``read`` or ``apply``. With ``apply``,
   ``ZITADEL_MCP_APPROVAL`` selects the policy: ``signed`` (the default) needs an
   independent approval source and refuses ``none``; ``agent`` serves writes on
   the first call with no signature. The retired shared-HMAC scheme is refused
   either way.
2. ZITADEL settings: https-only origin; either a service user id and RSA key
   file for ``private_key_jwt``, or a protected client-id/secret file for
   ``client_credentials``. The method may be specified with
   ``ZITADEL_AUTH_METHOD`` or inferred from the configured credential file.
   The optional secret sink is validated here (directory, ownership mode).
3. Operation set: every tool this deployment advertises must be classified.
   Secret-returning writes are advertised only when a sink is configured.
4. With ``approval=signed``: an approver issuer plus the approver's **public**
   key, and a durable replay store (``ZITADEL_MCP_APPROVAL_STORE_DIR``) on
   storage shared by every replica; without it the server refuses to start
   rather than serve a write with process-local replay protection. The store is
   probed (read, write, lock, fsync) at startup. With ``approval=agent``
   neither is consulted or required.
5. This endpoint's own bearer token, then the bind address.

The ZITADEL access token is fetched lazily on the first tool call, so
``initialize`` and ``tools/list`` never contact ZITADEL.

Run with ``python -m zitadel_ops.http_main``.
"""

from __future__ import annotations

import logging
import os
import sys

from mcp_http_transport.auth import AuthConfigError
from mcp_http_transport.server import (
    DEFAULT_PATH,
    AppConfig,
    AppConfigError,
    ServeConfig,
    resolve_token,
    serve,
)

from .approval import ApprovalError, load_approval_verifier
from .approval_store import ApprovalReplayStore, ReplayStoreError, approval_store_from_env
from .gate import GateConfigError, assert_servable, load_gate, mcp_tool_names
from .operations import REGISTRY
from .server import SERVER_NAME, AuditSink, build_server
from .settings import SettingsError, load_settings

LOG_LEVEL_ENV = "ZITADEL_MCP_LOG_LEVEL"
ENV_AUDIT_LOG = "ZITADEL_MCP_AUDIT_LOG"


def _allowed_hosts(bind_host: str) -> tuple[str, ...]:
    raw = os.environ.get("MCP_HTTP_ALLOWED_HOSTS", "")
    hosts = tuple(part.strip() for part in raw.split(",") if part.strip())
    return hosts or (bind_host,)


def app_config(bind_host: str = "0.0.0.0") -> AppConfig:
    return AppConfig(
        expected_token=resolve_token(),
        path=os.environ.get("MCP_HTTP_PATH") or DEFAULT_PATH,
        allowed_hosts=_allowed_hosts(bind_host),
        max_sessions=int(os.environ.get("MCP_HTTP_MAX_SESSIONS") or 50),
        session_idle_timeout=float(os.environ.get("MCP_HTTP_SESSION_IDLE_TIMEOUT") or 300.0),
    )


def main() -> None:
    logging.basicConfig(
        level=getattr(logging, os.environ.get(LOG_LEVEL_ENV, "INFO").upper(), logging.INFO),
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    logger = logging.getLogger("zitadel_ops.http_main")

    try:
        gate = load_gate()
        settings = load_settings()
        # The read-only server serves only reads, and a deployment without a
        # secret sink does not serve the secret-returning writes; the advertised
        # set is what this process can actually serve.
        assert_servable(
            mcp_tool_names(gate, secret_sink=settings.delivers_secrets), gate
        )
        verifier = load_approval_verifier() if gate.requires_signed_approval else None
        replay_store = None
        if gate.requires_signed_approval:
            store_dir = approval_store_from_env()
            if not store_dir:
                raise ReplayStoreError(
                    "ZITADEL_MCP_APPROVAL_STORE_DIR is required with "
                    "ZITADEL_MCP_APPROVAL=signed (the default with apply): approvals must be "
                    "single-use across restarts and replicas, which needs a store on shared, "
                    "persistent storage"
                )
            replay_store = ApprovalReplayStore(store_dir)
            if replay_store.newest_record_in_future():
                raise ReplayStoreError(
                    f"approval replay store {store_dir!r} holds records dated in the future; "
                    "the system clock may have moved backwards, which would allow a replay. "
                    "Fix the clock before serving writes."
                )
    except (GateConfigError, SettingsError, ApprovalError, ReplayStoreError) as exc:
        print(f"{SERVER_NAME}: refusing to start: {exc}", file=sys.stderr)
        raise SystemExit(2) from None

    serve_config = ServeConfig.from_env()
    try:
        config = app_config(serve_config.host)
    except (AppConfigError, AuthConfigError) as exc:
        print(f"{SERVER_NAME}: refusing to start: {exc}", file=sys.stderr)
        raise SystemExit(2) from None

    audit_path = (os.environ.get(ENV_AUDIT_LOG) or "").strip() or None
    server = build_server(
        settings=settings,
        gate=gate,
        verifier=verifier,
        replay_store=replay_store,
        audit=AuditSink(audit_path),
    )
    if gate.agent_directed:
        logger.warning(
            "agent-directed writes are enabled (ZITADEL_MCP_APPROVAL=agent): writes execute "
            "on the first call with no signature"
        )
    logger.info(
        "serving %s on %s:%s%s (mode=%s, approval=%s, instance=%s, auth=%s, service_user=%s, "
        "credential_fingerprint=%s, audit=%s, replay_store=%s, secret_delivery=%s)",
        SERVER_NAME,
        serve_config.host,
        serve_config.port,
        config.path,
        gate.mode,
        gate.approval,
        settings.api_origin,
        settings.auth_method,
        settings.user_id or "unset",
        settings.actor,
        "on" if audit_path else "off",
        (replay_store.describe()["directory"] if replay_store else "none"),
        (
            "destinations=" + ",".join(settings.secret_destinations.names())
            if settings.secret_destinations is not None
            else (settings.secret_sink.describe() if settings.secret_sink else "none")
        ),
    )
    serve(server, config, serve_config)


if __name__ == "__main__":  # pragma: no cover - exercised as a subprocess
    main()
