"""Authenticated Streamable HTTP entry point for the unified Search Console MCP.

Thin adapter over :func:`gsc_unified.server.create_server`: the same eight
tools, the same per-tool annotations, the same two fail-closed allowlists, the
same ``reject_unknown_arguments`` middleware. Only the transport and the bearer
requirement are new.

The HTTP transport authenticates the *caller of this endpoint* with a shared
bearer token. That is endpoint authentication, not per-operation authorisation:
a caller holding the token can call any tool on any property allowlisted for
that tool's half. Per-operation policy (which key may call which tool, rate
limits, human approval) belongs to the LiteLLM gateway in front of this server
and is deliberately not claimed here.

Startup order:

1. ``GSC_ALLOWED_SITES`` and ``GSC_WRITE_ALLOWED_SITES`` are validated (exit 2
   if either is empty).
2. The bearer token, the bind address, the Host allowlist and the numeric HTTP
   settings are resolved; a bad value exits before binding.
3. Google credentials are still acquired lazily on the first validated call per
   half, so ``initialize`` / ``tools/list`` need no Google credential.

**The Host allowlist is not optional and not derived from a wildcard bind.** A
wildcard bind (``0.0.0.0``, ``::``) is not a Host header any client sends, so
using it as the allowlist rejects every real request with ``421``. When the bind
address is a wildcard, ``MCP_HTTP_ALLOWED_HOSTS`` must name the host(s) clients
actually send; there is no permissive default and no ``*`` entry. A concrete
bind address is used as the single allowed Host value, which is correct for a
loopback or single-interface deployment.

Run with ``python -m gsc_unified.http_main``.
"""

from __future__ import annotations

import logging
import math
import os
import re
import sys

from mcp_http_transport.auth import AuthConfigError
from mcp_http_transport.server import (
    DEFAULT_HOST,
    DEFAULT_PATH,
    DEFAULT_PORT,
    AppConfig,
    AppConfigError,
    ServeConfig,
    resolve_token,
    serve,
)

from .__main__ import SERVER_NAME, _log_level, read_both_allowlists
from .errors import EmptyAllowlistError, NotConfiguredError

#: Bounds for the numeric HTTP settings. They exist so a typo cannot become an
#: unbounded allocation (``max_sessions``) or a session that never expires.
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
    {"", "*", "0.0.0.0", "::", "[::]", "0.0.0.0:*", "[::]:*", "0.0.0.0/0"}
)

#: ``host``, ``host:*``, ``host:port``, ``[v6]``, ``[v6]:port``.
_HOST_ENTRY_RE = re.compile(
    r"^(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)"
    r"(?::(?:\*|[0-9]{1,5}))?$"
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
            f"clients send, for example 'gsc.internal,localhost'"
        )
    if not _HOST_ENTRY_RE.match(candidate):
        raise AppConfigError(
            f"{ALLOWED_HOSTS_ENV} entry {entry!r} is not a host name or "
            f"host:port; it must not contain a scheme, path, whitespace, or "
            f"wildcard"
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

    An explicit ``MCP_HTTP_ALLOWED_HOSTS`` always wins. Without it, only a
    concrete bind address is usable as a Host value; a wildcard bind is refused
    rather than turned into an allowlist that can never match.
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
            f"(for example 'gsc.internal,localhost'), or bind a concrete "
            f"address."
        )
    return (_host_entry(bind_host),)


def _env_int(name: str, default: int, *, minimum: int, maximum: int) -> int:
    """Parse a positive integer setting, failing as a clean config error.

    ``int("many")`` raises ``ValueError``, which at startup is an uncaught
    traceback rather than the documented "refusing to start" message. Every
    numeric setting goes through here.
    """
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
    """Parse a positive finite float setting, failing as a clean config error."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw.strip())
    except (TypeError, ValueError):
        raise AppConfigError(f"{name} must be a number") from None
    # ``float('nan')`` and ``float('inf')`` parse successfully but are not
    # usable timeouts; reject them explicitly.
    if not math.isfinite(value):
        raise AppConfigError(f"{name} must be a finite number") from None
    if value < minimum or value > maximum:
        raise AppConfigError(f"{name} must be between {minimum} and {maximum}") from None
    return value


def _serve_config() -> ServeConfig:
    """Resolve the bind address and port, failing as a clean config error.

    ``ServeConfig.from_env`` calls ``int()`` directly, so ``MCP_HTTP_PORT=abc``
    would raise a ``ValueError`` traceback out of ``main`` instead of the
    documented exit-2 message. Resolving here keeps that failure a startup
    error with no stack trace and no partial bind.
    """
    host = (os.environ.get("MCP_HTTP_HOST") or DEFAULT_HOST).strip()
    if not host:
        raise AppConfigError("MCP_HTTP_HOST must not be empty")
    if "://" in host or "/" in host or any(ch.isspace() for ch in host) or "," in host:
        raise AppConfigError(
            "MCP_HTTP_HOST must be a bare bind address (host or IP), not a URL"
        )
    return ServeConfig(
        host=host,
        port=_env_int("MCP_HTTP_PORT", DEFAULT_PORT, minimum=1, maximum=65535),
        log_level=(os.environ.get("MCP_HTTP_LOG_LEVEL") or "INFO").upper(),
    )


def app_config(serve_config: ServeConfig) -> AppConfig:
    return AppConfig(
        # The expected bearer token goes straight from the resolver into the
        # frozen AppConfig; it never enters a local that could be logged.
        expected_token=resolve_token(),
        path=os.environ.get("MCP_HTTP_PATH") or DEFAULT_PATH,
        allowed_hosts=_allowed_hosts(serve_config.host),
        max_sessions=_env_int(
            "MCP_HTTP_MAX_SESSIONS",
            100,
            minimum=1,
            maximum=MAX_SESSIONS_LIMIT,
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
        level=_log_level(logging.INFO),
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    logger = logging.getLogger("gsc_unified.http_main")

    try:
        reads, writes = read_both_allowlists()
    except (EmptyAllowlistError, NotConfiguredError) as exc:
        print(f"{SERVER_NAME}: refusing to start: {exc.message}", file=sys.stderr)
        raise SystemExit(2) from None

    try:
        serve_config = _serve_config()
        config = app_config(serve_config)
    except (AppConfigError, AuthConfigError) as exc:
        # Both are startup configuration errors: exit 2 with a one-line,
        # secret-free explanation rather than a traceback. Container
        # orchestrators key restart policy off this code.
        print(f"{SERVER_NAME}: refusing to start: {exc}", file=sys.stderr)
        raise SystemExit(2) from None

    from .server import create_server

    server = create_server(read_allowlist=reads, write_allowlist=writes)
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
