"""Authenticated Streamable HTTP entry point for the unified Play MCP server.

Thin adapter over :func:`play_unified.server.build_server`: the same 40 tools,
the same schemas, the same annotations, the same two package scopes, the same
financial exclusion and the same disabled ``edits.commit``. Only the transport
is new — this module builds no policy of its own.

The HTTP transport authenticates the *caller of this endpoint* with the shared
bearer token from ``MCP_HTTP_AUTH_TOKEN`` (or ``MCP_HTTP_AUTH_TOKEN_FILE``), the
same contract the platform's other MCP servers use. That is endpoint
authentication, not per-operation approval: per-tool permission (which caller may
call which tool) is the LiteLLM gateway's job, in front of this server, and is
deliberately not re-implemented here.

Startup order, each step failing closed before the socket is bound:

1. ``PLAY_UNIFIED_READ_PACKAGES`` / ``PLAY_UNIFIED_WRITE_PACKAGES`` via
   ``load_settings`` — exit 2 if either is missing or malformed.
2. The bearer token and the Host/session bounds — exit 2 if unusable.
3. Google credentials are still acquired lazily on the first API call, so
   ``initialize`` / ``tools/list`` need no Google credential.

**The Host allowlist is not optional and not derived from a wildcard bind.** A
wildcard bind (``0.0.0.0``, ``::``) is not a Host header any client sends, so
using it as the allowlist rejects every real request with ``421``. When the bind
address is a wildcard, ``MCP_HTTP_ALLOWED_HOSTS`` must name the host(s) clients
actually send; there is no permissive default and no ``*`` entry. A concrete
bind address is used as the single allowed Host value, which is correct for a
loopback or single-interface deployment.

Run with ``python -m play_unified.http_main`` or the ``play-unified-mcp-http``
console script.
"""
from __future__ import annotations

import logging
import math
import os
import re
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

from .server import SERVER_NAME, build_server
from .settings import SettingsError, load_settings

LOG_LEVEL_ENV = "PLAY_UNIFIED_HTTP_LOG_LEVEL"

#: Bounds for the numeric HTTP settings, so a typo cannot become an unbounded
#: allocation (``max_sessions``) or a session that never expires.
MAX_SESSIONS_LIMIT = 10_000
MAX_IDLE_TIMEOUT_SECONDS = 86_400.0

#: Comma-separated Host header values the endpoint accepts. Required whenever the
#: bind address is a wildcard.
ALLOWED_HOSTS_ENV = "MCP_HTTP_ALLOWED_HOSTS"

#: Bind addresses that are *not* valid Host header values. A wildcard bind says
#: which interfaces to listen on, never which name a client uses to reach us.
WILDCARD_BINDS = frozenset({"", "*", "0.0.0.0", "::", "[::]", "0.0.0.0/0"})

#: Values that must never appear as an allowed Host: they match everything, or
#: they are the wildcard bind address itself.
WILDCARD_HOST_VALUES = frozenset(
    {"", "*", "0.0.0.0", "::", "[::]", "0.0.0.0:*", "[::]:*", "0.0.0.0/0", "::*"}
)

#: ``host``, ``host:*``, ``host:port``, ``[v6]``, ``[v6]:port``.
#:
#: A host name is label-structured with alphanumerics at both ends of each label,
#: so a leading or trailing ``-`` (invalid in a DNS name) is refused. The port is
#: either ``*`` or a 1-5 digit decimal with **no leading zero**: ``host:08080``
#: would be accepted here yet never match the canonical ``host:8080`` a client
#: sends, which is a startup-time allowlist that can never match — exactly what
#: this resolver exists to refuse.
_HOST_ENTRY_RE = re.compile(
    r"^(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)"
    r"(?::(?:\*|[1-9][0-9]{0,4}))?$"
)


def _port_of(entry: str) -> str:
    """Return the port component of a validated entry, or ``""``.

    Handles ``host:port`` and ``[v6]:port``; a bare ``[v6]`` has no port, and an
    IPv6 literal's own colons must not be mistaken for a port separator.
    """
    if entry.startswith("["):
        close = entry.find("]")
        rest = entry[close + 1 :]
        return rest[1:] if rest.startswith(":") else ""
    if ":" in entry:
        return entry.rpartition(":")[2]
    return ""


def _host_entry(entry: str) -> str:
    """Validate one allowed-Host entry, returning it unchanged."""
    candidate = entry.strip()
    if candidate.lower() in WILDCARD_HOST_VALUES:
        raise AppConfigError(
            f"{ALLOWED_HOSTS_ENV} must not contain a wildcard or wildcard-bind "
            f"address ({entry!r}); list the concrete Host header value(s) "
            f"clients send, for example 'play-unified.internal,localhost'"
        )
    if not _HOST_ENTRY_RE.match(candidate):
        raise AppConfigError(
            f"{ALLOWED_HOSTS_ENV} entry {entry!r} is not a host name or "
            f"host:port; it must not contain a scheme, path, whitespace, a "
            f"wildcard, or a port with a leading zero (clients send the "
            f"canonical decimal port, so a zero-padded one would never match)"
        )
    # The port is validated for both ``host:port`` and ``[v6]:port``.
    port_text = _port_of(candidate)
    if port_text and port_text != "*":
        try:
            port = int(port_text)
        except ValueError:  # pragma: no cover - the regex allows only * or digits
            raise AppConfigError(
                f"{ALLOWED_HOSTS_ENV} entry {entry!r} has an invalid port"
            ) from None
        if not 1 <= port <= 65535:
            raise AppConfigError(
                f"{ALLOWED_HOSTS_ENV} entry {entry!r} has a port outside 1-65535"
            )
    return candidate


def _allowed_hosts(bind_host: str) -> tuple[str, ...]:
    """Resolve the Host allowlist, failing closed on a wildcard bind.

    An explicit ``MCP_HTTP_ALLOWED_HOSTS`` always wins and every entry in it is
    validated. Without it, only a concrete bind address is usable as a Host
    value; a wildcard bind is refused rather than turned into an allowlist that
    can never match (which is exactly the 421 every request would receive).
    """
    raw = os.environ.get(ALLOWED_HOSTS_ENV, "")
    if raw.strip():
        hosts = tuple(part.strip() for part in raw.split(",") if part.strip())
        if not hosts:
            raise AppConfigError(
                f"{ALLOWED_HOSTS_ENV} is set but lists no host; refusing to start"
            )
        return tuple(_host_entry(host) for host in hosts)

    if bind_host.strip().lower() in WILDCARD_BINDS:
        raise AppConfigError(
            f"MCP_HTTP_HOST is a wildcard bind ({bind_host!r}) and "
            f"{ALLOWED_HOSTS_ENV} is unset. A wildcard address is never a Host "
            f"header, so every request would be rejected with 421. Set "
            f"{ALLOWED_HOSTS_ENV} to the concrete Host value(s) clients send "
            f"(for example 'play-unified.internal,localhost'), or bind a "
            f"concrete address."
        )
    return (_host_entry(bind_host),)


def _env_int(name: str, default: int, *, minimum: int, maximum: int) -> int:
    """Parse an integer setting, failing as a clean config error."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except (TypeError, ValueError):
        raise AppConfigError(f"{name} must be an integer") from None
    if value < minimum or value > maximum:
        raise AppConfigError(f"{name} must be between {minimum} and {maximum}") from None
    return value


def _env_float(name: str, default: float, *, minimum: float, maximum: float) -> float:
    """Parse a finite float setting, failing as a clean config error."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw.strip())
    except (TypeError, ValueError):
        raise AppConfigError(f"{name} must be a number") from None
    # ``float('nan')``/``float('inf')`` parse but are not usable timeouts.
    if not math.isfinite(value):
        raise AppConfigError(f"{name} must be a finite number") from None
    if value < minimum or value > maximum:
        raise AppConfigError(f"{name} must be between {minimum} and {maximum}") from None
    return value


def app_config(bind_host: str = "0.0.0.0") -> AppConfig:
    """Build the transport config, resolving the token and the Host allowlist."""
    return AppConfig(
        # The expected token goes straight from the resolver into the frozen
        # AppConfig; it never enters a local that could be logged.
        expected_token=resolve_token(),
        path=os.environ.get("MCP_HTTP_PATH") or DEFAULT_PATH,
        allowed_hosts=_allowed_hosts(bind_host),
        max_sessions=_env_int(
            "MCP_HTTP_MAX_SESSIONS", 100, minimum=1, maximum=MAX_SESSIONS_LIMIT
        ),
        session_idle_timeout=_env_float(
            "MCP_HTTP_SESSION_IDLE_TIMEOUT",
            300.0,
            minimum=0.001,
            maximum=MAX_IDLE_TIMEOUT_SECONDS,
        ),
    )


def main() -> None:
    logging.basicConfig(
        level=getattr(logging, os.environ.get(LOG_LEVEL_ENV, "INFO").upper(), logging.INFO),
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    logger = logging.getLogger("play_unified.http_main")

    try:
        settings = load_settings()
    except SettingsError as exc:
        print(f"{SERVER_NAME}: configuration error: {exc}", file=sys.stderr)
        raise SystemExit(2) from None

    serve_config = ServeConfig.from_env()
    try:
        config = app_config(serve_config.host)
    except (AppConfigError, AuthConfigError) as exc:
        # Both are startup configuration errors: exit 2 with a one-line,
        # secret-free explanation rather than a traceback.
        print(f"{SERVER_NAME}: refusing to start: {exc}", file=sys.stderr)
        raise SystemExit(2) from None

    server = build_server(settings)
    logger.info(
        "serving %s over authenticated streamable HTTP on %s:%s%s",
        SERVER_NAME,
        serve_config.host,
        serve_config.port,
        config.path,
    )
    serve(server, config, serve_config)


if __name__ == "__main__":  # pragma: no cover - exercised as a subprocess
    main()
