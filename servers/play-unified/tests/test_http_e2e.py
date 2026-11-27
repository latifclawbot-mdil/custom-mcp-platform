"""The authenticated Streamable HTTP entry point, driven by a real MCP client.

Each test spawns ``python -m play_unified.http_main`` as a subprocess and talks
to it with the SDK's own ``ClientSession`` + ``streamable_http_client`` — the
same client LiteLLM uses — against an in-process loopback fake upstream. The
subprocess has an empty ``HOME`` and no ADC, so it cannot reach a real account.

What this proves that the in-process tests cannot: the HTTP entry point builds
the *same* server object as stdio (40 tools, no commit, two package scopes), the
bearer gate is actually wired, and a policy refusal over HTTP still sends
nothing upstream.
"""
from __future__ import annotations

import contextlib
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mcp_harness import (  # noqa: E402
    READ_ONLY_PKG,
    READ_PACKAGES_ENV,
    REPO_ROOT,
    SRC,
    WRITABLE,
    WRITE_PACKAGES_ENV,
    FakeUpstream,
    server_env,
)

pytestmark = pytest.mark.anyio

TEST_TOKEN = "play-unified-http-test-token-0123456789"
MODULE = "play_unified.http_main"


@pytest.fixture
def upstream():
    with FakeUpstream() as server:
        yield server


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def wait_for_port(port: int, timeout: float = 30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.25)
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                yield
                return
        time.sleep(0.05)
    raise AssertionError(f"server did not start listening on port {port}")


@contextlib.contextmanager
def spawn(upstream, port: int, tmp_path: Path, **extra_env):
    env = server_env(upstream, **{
        "MCP_HTTP_AUTH_TOKEN": TEST_TOKEN,
        "MCP_HTTP_HOST": "127.0.0.1",
        "MCP_HTTP_PORT": str(port),
        **extra_env,
    })
    log_path = Path(tmp_path) / f"play-unified-http-{port}.log"
    with open(log_path, "wb") as log:
        proc = subprocess.Popen(
            [sys.executable, "-m", MODULE],
            env=env,
            cwd=str(REPO_ROOT),
            stdout=log,
            stderr=subprocess.STDOUT,
        )
    try:
        with wait_for_port(port):
            yield proc, log_path
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:  # pragma: no cover - defensive
            proc.kill()


def read_log(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""


def http_client(token: str):
    import httpx

    return httpx.AsyncClient(headers={"authorization": f"Bearer {token}"}, timeout=30.0)


INIT_BODY = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "http-e2e", "version": "0"},
    },
}
ACCEPT = "application/json, text/event-stream"


def _post_init(port: int, *, token: str, host: str | None = None):
    """One raw ``initialize`` POST, so a mismatched ``Host`` is observable as 421.

    The SDK client sets its own ``Host`` header, so the Host allowlist can only
    be exercised with a raw request that pins it.
    """
    import httpx

    headers = {"authorization": f"Bearer {token}", "accept": ACCEPT,
               "content-type": "application/json"}
    if host is not None:
        headers["Host"] = host
    return httpx.post(f"http://127.0.0.1:{port}/mcp", json=INIT_BODY,
                      headers=headers, timeout=30.0)


def payload_of(result) -> dict:
    import json

    texts = [b.text for b in result.content if getattr(b, "type", None) == "text"]
    assert texts, "tool result contained no text content"
    return json.loads(texts[0])


async def with_session(upstream, tmp_path, body, **extra_env):
    port = free_port()
    with spawn(upstream, port, tmp_path, **extra_env) as (_, log_path):
        url = f"http://127.0.0.1:{port}/mcp"
        async with http_client(TEST_TOKEN) as client:
            async with streamable_http_client(url, http_client=client) as (read, write):
                async with ClientSession(read, write) as session:
                    init = await session.initialize()
                    return await body(session, init), read_log(log_path)


# ---------------------------------------------------------------------------
# Startup contract
# ---------------------------------------------------------------------------

def _run_startup(upstream, **env_overrides) -> subprocess.CompletedProcess:
    """Start the entry point with the given env; it must exit 2, not serve.

    ``env_overrides`` wins over the defaults, so a test can replace the bind
    address or the Host allowlist.
    """
    env = server_env(upstream, **{
        "MCP_HTTP_AUTH_TOKEN": TEST_TOKEN,
        "MCP_HTTP_PORT": str(free_port()),
        "MCP_HTTP_HOST": "127.0.0.1",
        **env_overrides,
    })
    return subprocess.run(
        [sys.executable, "-m", MODULE],
        input=b"",
        capture_output=True,
        env=env,
        cwd=str(REPO_ROOT),
        timeout=60,
    )


def test_http_entry_point_refuses_a_missing_write_scope(upstream):
    """A read scope alone must not start an HTTP server that could write."""
    env = server_env(upstream)
    env.pop(WRITE_PACKAGES_ENV, None)
    env["MCP_HTTP_AUTH_TOKEN"] = TEST_TOKEN
    env["MCP_HTTP_PORT"] = str(free_port())
    env["MCP_HTTP_HOST"] = "127.0.0.1"
    completed = subprocess.run(
        [sys.executable, "-m", MODULE],
        input=b"",
        capture_output=True,
        env=env,
        cwd=str(REPO_ROOT),
        timeout=60,
    )
    assert completed.returncode == 2, completed.stderr
    assert WRITE_PACKAGES_ENV.encode() in completed.stderr


def test_http_entry_point_refuses_the_superseded_single_allowlist(upstream):
    completed = _run_startup(upstream, PLAY_UNIFIED_ALLOWED_PACKAGES=READ_ONLY_PKG)
    assert completed.returncode == 2, completed.stderr
    assert b"PLAY_UNIFIED_ALLOWED_PACKAGES" in completed.stderr


def test_http_entry_point_refuses_to_start_without_a_bearer_token(upstream):
    env = server_env(upstream)
    env.pop("MCP_HTTP_AUTH_TOKEN", None)
    env.pop("MCP_HTTP_AUTH_TOKEN_FILE", None)
    env["MCP_HTTP_PORT"] = str(free_port())
    completed = subprocess.run(
        [sys.executable, "-m", MODULE],
        input=b"",
        capture_output=True,
        env=env,
        cwd=str(REPO_ROOT),
        timeout=60,
    )
    assert completed.returncode == 2, completed.stderr
    assert b"MCP_HTTP_AUTH_TOKEN" in completed.stderr


# ---------------------------------------------------------------------------
# Host allowlist: a wildcard bind is never a Host header
# ---------------------------------------------------------------------------

ALLOWED_HOSTS_ENV = "MCP_HTTP_ALLOWED_HOSTS"


def test_wildcard_bind_without_an_explicit_host_allowlist_is_refused(upstream):
    """The shipped default bind is ``0.0.0.0``; using it as the Host allowlist
    rejects every real request with 421, so startup must refuse instead."""
    env = server_env(upstream, **{"MCP_HTTP_AUTH_TOKEN": TEST_TOKEN,
                                  "MCP_HTTP_PORT": str(free_port())})
    env.pop("MCP_HTTP_HOST", None)
    env.pop(ALLOWED_HOSTS_ENV, None)
    completed = subprocess.run(
        [sys.executable, "-m", MODULE], input=b"", capture_output=True,
        env=env, cwd=str(REPO_ROOT), timeout=60,
    )
    assert completed.returncode == 2, completed.stderr
    stderr = completed.stderr.decode()
    assert "refusing to start" in stderr
    assert ALLOWED_HOSTS_ENV in stderr
    assert "wildcard" in stderr
    assert "Traceback" not in stderr


@pytest.mark.parametrize("bind_host", ["0.0.0.0", "::", "[::]", "*"])
def test_every_wildcard_bind_without_an_allowlist_is_refused(upstream, bind_host):
    completed = _run_startup(upstream, **{"MCP_HTTP_HOST": bind_host})
    assert completed.returncode == 2, completed.stderr
    stderr = completed.stderr.decode()
    assert ALLOWED_HOSTS_ENV in stderr
    assert "Traceback" not in stderr


def test_a_wildcard_bind_with_a_concrete_allowlist_starts_and_serves(upstream, tmp_path):
    """The real deployment shape: bind all interfaces, list the gateway's Host."""
    port = free_port()
    with spawn(upstream, port, tmp_path,
               **{"MCP_HTTP_HOST": "0.0.0.0",
                  ALLOWED_HOSTS_ENV: "play-unified.internal,localhost"}) as (_, log_path):
        response = _post_init(port, token=TEST_TOKEN, host="play-unified.internal")
        assert response.status_code == 200, response.text
        assert "play-unified" in response.text
        # A Host that is not on the allowlist is still refused with 421.
        other = _post_init(port, token=TEST_TOKEN, host="evil.example.com")
        assert other.status_code == 421, other.text
        log = read_log(log_path)
        assert TEST_TOKEN not in log


@pytest.mark.parametrize(
    "allowlist,host_header",
    [
        # A bare name covers the default-port and explicit-port forms.
        ("play-unified.internal", "play-unified.internal"),
        ("play-unified.internal", "play-unified.internal:{port}"),
        # Multiple entries are each honoured.
        ("play-unified.internal,localhost", "localhost:{port}"),
        # An explicit ``:*`` is the SDK's wildcard-port form.
        ("play-unified.internal:*", "play-unified.internal:{port}"),
        # A pinned port matches exactly that Host value.
        ("play-unified.internal:8443", "play-unified.internal:8443"),
    ],
)
def test_valid_host_allowlist_entries_are_accepted_on_the_wire(
        upstream, tmp_path, allowlist, host_header):
    port = free_port()
    host = host_header.format(port=port)
    with spawn(upstream, port, tmp_path, **{ALLOWED_HOSTS_ENV: allowlist}) as (_, log_path):
        response = _post_init(port, token=TEST_TOKEN, host=host)
        assert response.status_code == 200, (host, response.text)
        assert "Traceback" not in read_log(log_path)


@pytest.mark.parametrize("allowlist", ["[::1]", "[::1]:8080"])
def test_bracketed_ipv6_entries_are_validated_and_reach_the_wire(upstream, tmp_path, allowlist):
    """An IPv6 literal is a valid Host value; its own colons are not a port.

    The endpoint is reached over IPv4, so the IPv6 Host is the *wrong* Host: the
    allowlist has to accept it at startup and then answer 421, which proves the
    entry was parsed rather than refused.
    """
    port = free_port()
    with spawn(upstream, port, tmp_path, **{ALLOWED_HOSTS_ENV: allowlist}) as (_, log_path):
        response = _post_init(port, token=TEST_TOKEN)
        assert response.status_code == 421, response.text
        log = read_log(log_path)
        assert "refusing to start" not in log
        assert "Traceback" not in log


@pytest.mark.parametrize(
    "value",
    ["0.0.0.0", "*", "::", "[::]", "0.0.0.0:*", "::*", "0.0.0.0/0",
     "https://play-unified.internal", "play-unified.internal/path",
     "play unified", "host:0", "host:99999", "host:"],
)
def test_invalid_host_allowlist_entries_are_refused(upstream, value):
    completed = _run_startup(upstream, **{ALLOWED_HOSTS_ENV: value})
    assert completed.returncode == 2, completed.stderr
    stderr = completed.stderr.decode()
    assert "refusing to start" in stderr
    assert ALLOWED_HOSTS_ENV in stderr
    assert "Traceback" not in stderr


def test_a_concrete_bind_without_an_allowlist_is_its_own_default(upstream, tmp_path):
    """A loopback bind needs no allowlist: it is a Host value clients send."""
    port = free_port()
    with spawn(upstream, port, tmp_path) as (_, log_path):
        response = _post_init(port, token=TEST_TOKEN)
        assert response.status_code == 200, response.text
        assert "Traceback" not in read_log(log_path)


# ---------------------------------------------------------------------------
# Protocol
# ---------------------------------------------------------------------------

async def test_http_session_lists_the_same_40_tools_with_no_commit(upstream, tmp_path):
    async def body(session, init):
        return init, await session.list_tools()

    (init, listing), _ = await with_session(upstream, tmp_path, body)

    assert init.server_info.name == "play-unified"
    names = {tool.name for tool in listing.tools}
    assert len(names) == 40
    assert "list_reviews" in names
    assert "play_listing_update" in names
    assert not any("commit" in name for name in names)
    for tool in listing.tools:
        assert tool.input_schema.get("additionalProperties") is False, tool.name


async def test_http_read_reaches_the_fixed_path(upstream, tmp_path):
    async def body(session, init):
        return await session.call_tool(
            "get_order", {"package_name": "com.example.app", "order_id": "GPA.1234"})

    result, log = await with_session(upstream, tmp_path, body)

    assert result.is_error is False
    assert payload_of(result)["method_id"] == "orders.get"
    assert upstream.last().method == "GET"
    assert upstream.last().path.endswith("/orders/GPA.1234")
    assert TEST_TOKEN not in log


async def test_http_refuses_a_write_to_a_read_only_package(upstream, tmp_path):
    """Two scopes over HTTP: the read works, the write is refused before network."""

    async def body(session, init):
        read = await session.call_tool("list_reviews", {"package_name": READ_ONLY_PKG})
        write = await session.call_tool("play_edit_insert", {"package_name": READ_ONLY_PKG})
        return read, write

    (read, write), _ = await with_session(upstream, tmp_path, body)

    assert read.is_error is False
    assert write.is_error is True
    assert WRITE_PACKAGES_ENV in write.content[0].text
    assert [r.method for r in upstream.requests] == ["GET"]
    assert READ_ONLY_PKG in upstream.last().path


async def test_http_wrong_token_is_rejected_before_any_tool_runs(upstream, tmp_path):
    port = free_port()
    with spawn(upstream, port, tmp_path) as (_, log_path):
        url = f"http://127.0.0.1:{port}/mcp"
        async with http_client("wrong-token-wrong-token-wrong-token") as client:
            with pytest.raises(Exception):
                async with streamable_http_client(url, http_client=client) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
        assert upstream.requests == []
        log = read_log(log_path)
        assert TEST_TOKEN not in log


async def test_http_release_gate_is_still_off_by_default(upstream, tmp_path):
    async def body(session, init):
        opened = await session.call_tool("play_edit_insert",
                                         {"package_name": "com.example.app"})
        edit_id = payload_of(opened)["data"]["edit_id"]
        gated = await session.call_tool("play_track_update", {
            "package_name": "com.example.app",
            "edit_id": edit_id,
            "track": "production",
            "version_codes": [42],
        })
        return gated

    gated, _ = await with_session(upstream, tmp_path, body)

    assert gated.is_error is True
    assert "PLAY_UNIFIED_ENABLE_RELEASE_GATE" in gated.content[0].text
    assert not any(r.method == "PUT" for r in upstream.requests)
