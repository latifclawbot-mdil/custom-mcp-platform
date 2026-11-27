"""Startup behaviour of the real HTTP entry point, exercised as a subprocess.

These tests spawn ``python -m gsc_unified.http_main`` exactly as a container
does, so they cover the parts an in-process ASGI test cannot:

* a bad numeric setting exits **2** with a one-line message and no traceback;
* a wildcard bind without an explicit Host allowlist is refused at startup
  instead of serving an endpoint that answers ``421`` to every request;
* a wildcard or malformed Host allowlist entry is refused;
* a valid configuration binds, and the endpoint answers with the documented
  status codes: ``401`` before dispatch without a token, ``200`` for
  ``initialize``, ``421`` for a foreign ``Host``;
* **credential laziness**: the process serves ``initialize`` / ``tools/list``
  with an unusable credential path, and only a validated ``tools/call`` reaches
  credential resolution. A call refused by the allowlist returns
  ``site_not_allowed``, never ``not_configured``.

Nothing here talks to Google: the credential path is deliberately unreadable, so
any attempt to resolve a credential fails locally and immediately.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
TRANSPORT_SRC = REPO.parents[1] / "packages" / "mcp_http_transport" / "src"

TOKEN = "startup-test-token-not-a-real-secret"
SITE = "sc-domain:example.com"
OTHER_SITE = "sc-domain:not-mine.example"

INIT_BODY = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "startup-test", "version": "1"},
    },
}
HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}


def _env(**extra: object) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": os.pathsep.join([str(SRC), str(TRANSPORT_SRC)]),
        "PYTHONUNBUFFERED": "1",
        "HOME": os.environ.get("HOME", ""),
        "GSC_ALLOWED_SITES": SITE,
        "GSC_WRITE_ALLOWED_SITES": SITE,
        "MCP_HTTP_AUTH_TOKEN": TOKEN,
        # An unreadable path, so any credential resolution fails immediately and
        # locally: a test can prove *whether* it was attempted.
        "GOOGLE_APPLICATION_CREDENTIALS": "/nonexistent/gsc-startup-test.json",
    }
    env.update({key: str(value) for key, value in extra.items()})
    return env


def _run(env: dict[str, str], *, timeout: float = 60) -> subprocess.CompletedProcess:
    """Run the entry point to completion; used only for the refusal cases."""
    return subprocess.run(
        [sys.executable, "-m", "gsc_unified.http_main"],
        env=env,
        cwd=str(REPO),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
    )


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _Server:
    def __init__(self, env: dict[str, str], port: int) -> None:
        self.port = port
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "gsc_unified.http_main"],
            env=env,
            cwd=str(REPO),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def wait_ready(self, timeout: float = 45) -> "_Server":
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                out, err = self.proc.communicate(timeout=5)
                raise AssertionError(
                    f"server exited early with {self.proc.returncode}\n"
                    f"stdout={out!r}\nstderr={err!r}"
                )
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.5):
                    return self
            except OSError:
                time.sleep(0.05)
        raise AssertionError("server did not start listening")

    def stop(self) -> tuple[bytes, bytes]:
        if self.proc.poll() is None:
            self.proc.terminate()
        try:
            out, err = self.proc.communicate(timeout=15)
        except subprocess.TimeoutExpired:  # pragma: no cover - defensive
            self.proc.kill()
            out, err = self.proc.communicate(timeout=15)
        return out, err

    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/mcp"


@pytest.fixture
def live_server():
    port = _free_port()
    env = _env(
        MCP_HTTP_HOST="127.0.0.1",
        MCP_HTTP_PORT=port,
        MCP_HTTP_ALLOWED_HOSTS="127.0.0.1,localhost",
    )
    server = _Server(env, port).wait_ready()
    try:
        yield server
    finally:
        server.stop()


def _post(client, url, body, *, token=TOKEN, host=None):
    headers = dict(HEADERS)
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if host is not None:
        headers["Host"] = host
    return client.post(url, json=body, headers=headers)


def _payload(response):
    text = response.text
    if response.headers.get("content-type", "").startswith("text/event-stream"):
        for line in text.splitlines():
            if line.startswith("data:"):
                return json.loads(line[len("data:") :].strip())
        raise AssertionError(text)
    return json.loads(text)


# --------------------------------------------------------------------------
# Startup refusals: exit 2, one line, no traceback
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value,expected",
    [
        ("not-a-port", "MCP_HTTP_PORT must be an integer"),
        ("0", "MCP_HTTP_PORT must be between 1 and 65535"),
        ("70000", "MCP_HTTP_PORT must be between 1 and 65535"),
        ("-1", "MCP_HTTP_PORT must be between 1 and 65535"),
        ("8080.5", "MCP_HTTP_PORT must be an integer"),
    ],
)
def test_invalid_port_exits_two_without_a_traceback(value, expected):
    result = _run(_env(MCP_HTTP_HOST="127.0.0.1", MCP_HTTP_PORT=value, MCP_HTTP_ALLOWED_HOSTS="localhost"))
    assert result.returncode == 2, result.stderr
    stderr = result.stderr.decode()
    assert "refusing to start" in stderr
    assert expected in stderr
    assert "Traceback" not in stderr
    assert result.stdout == b""


def test_wildcard_bind_without_an_explicit_host_allowlist_is_refused():
    """The default bind is a wildcard, which is never a valid Host header."""
    result = _run(_env(MCP_HTTP_PORT=_free_port()))
    assert result.returncode == 2, result.stderr
    stderr = result.stderr.decode()
    assert "refusing to start" in stderr
    assert "MCP_HTTP_ALLOWED_HOSTS" in stderr
    assert "wildcard" in stderr
    assert "Traceback" not in stderr


@pytest.mark.parametrize(
    "value",
    ["0.0.0.0", "*", "::", "0.0.0.0:*", "https://gsc.internal", "gsc.internal/path", "gsc internal", "host:0", "host:99999"],
)
def test_invalid_host_allowlist_entries_are_refused(value):
    result = _run(
        _env(MCP_HTTP_HOST="127.0.0.1", MCP_HTTP_PORT=_free_port(), MCP_HTTP_ALLOWED_HOSTS=value)
    )
    assert result.returncode == 2, result.stderr
    stderr = result.stderr.decode()
    assert "refusing to start" in stderr
    assert "MCP_HTTP_ALLOWED_HOSTS" in stderr
    assert "Traceback" not in stderr


@pytest.mark.parametrize(
    "allowlist,host_header",
    [
        # A bare name covers both the default-port and explicit-port forms.
        ("gsc.internal", "gsc.internal"),
        ("gsc.internal", "gsc.internal:{port}"),
        # Multiple entries are each honoured.
        ("gsc.internal,localhost", "localhost"),
        # An explicit ``:*`` pattern is the SDK's wildcard-port form.
        ("gsc.internal:*", "gsc.internal:{port}"),
        # A pinned port matches exactly that Host value.
        ("gsc.internal:8443", "gsc.internal:8443"),
    ],
)
def test_valid_host_allowlist_entries_are_accepted_on_the_wire(allowlist, host_header):
    port = _free_port()
    host = host_header.format(port=port)
    server = _Server(
        _env(MCP_HTTP_HOST="127.0.0.1", MCP_HTTP_PORT=port, MCP_HTTP_ALLOWED_HOSTS=allowlist),
        port,
    ).wait_ready()
    try:
        with httpx.Client(timeout=10) as client:
            response = _post(client, server.url(), INIT_BODY, host=host)
        assert response.status_code == 200, host
    finally:
        _stdout, stderr = server.stop()
    assert "refusing to start" not in stderr.decode()


@pytest.mark.parametrize("allowlist", ["[::1]", "[::1]:8080"])
def test_bracketed_ipv6_host_entries_are_accepted_at_startup(allowlist):
    """IPv6 literals are valid Host values; their own colons are not a port."""
    port = _free_port()
    server = _Server(
        _env(MCP_HTTP_HOST="127.0.0.1", MCP_HTTP_PORT=port, MCP_HTTP_ALLOWED_HOSTS=allowlist),
        port,
    ).wait_ready()
    stdout, stderr = server.stop()
    assert "refusing to start" not in stderr.decode()
    assert "MCP_HTTP_ALLOWED_HOSTS" not in stderr.decode()
    assert stdout == b""


def test_missing_bearer_token_is_refused():
    env = _env(MCP_HTTP_HOST="127.0.0.1", MCP_HTTP_PORT=_free_port(), MCP_HTTP_ALLOWED_HOSTS="localhost")
    env.pop("MCP_HTTP_AUTH_TOKEN")
    result = _run(env)
    assert result.returncode == 2
    assert b"refusing to start" in result.stderr
    assert b"Traceback" not in result.stderr


def test_missing_allowlist_is_refused_before_binding():
    env = _env(MCP_HTTP_HOST="127.0.0.1", MCP_HTTP_PORT=_free_port(), MCP_HTTP_ALLOWED_HOSTS="localhost")
    env.pop("GSC_WRITE_ALLOWED_SITES")
    result = _run(env)
    assert result.returncode == 2
    assert b"GSC_WRITE_ALLOWED_SITES" in result.stderr
    assert b"Traceback" not in result.stderr


def test_a_concrete_bind_address_is_a_valid_default_host_allowlist():
    """Without MCP_HTTP_ALLOWED_HOSTS, a concrete bind still serves requests."""
    port = _free_port()
    server = _Server(_env(MCP_HTTP_HOST="127.0.0.1", MCP_HTTP_PORT=port), port).wait_ready()
    try:
        with httpx.Client(timeout=10) as client:
            response = _post(client, server.url(), INIT_BODY)
        assert response.status_code == 200
        assert _payload(response)["result"]["serverInfo"]["name"] == "gsc-unified"
    finally:
        server.stop()


# --------------------------------------------------------------------------
# Status codes on a running endpoint
# --------------------------------------------------------------------------


def test_no_token_is_401_before_dispatch(live_server):
    with httpx.Client(timeout=10) as client:
        response = _post(client, live_server.url(), INIT_BODY, token=None)
    assert response.status_code == 401
    assert response.json().get("result") is None


def test_wrong_token_is_401(live_server):
    with httpx.Client(timeout=10) as client:
        response = _post(client, live_server.url(), INIT_BODY, token="wrong-token")
    assert response.status_code == 401


def test_foreign_host_is_421(live_server):
    with httpx.Client(timeout=10) as client:
        response = _post(client, live_server.url(), INIT_BODY, host="evil.example")
    assert response.status_code == 421


def test_allowed_host_with_port_is_accepted(live_server):
    """The gateway sends ``host:port``; the allowlist must cover that form."""
    with httpx.Client(timeout=10) as client:
        response = _post(
            client, live_server.url(), INIT_BODY, host=f"127.0.0.1:{live_server.port}"
        )
    assert response.status_code == 200


def test_initialize_and_tools_list_succeed_with_an_unusable_credential(live_server):
    """Credential laziness: discovery never touches the credential path."""
    with httpx.Client(timeout=10) as client:
        init = _post(client, live_server.url(), INIT_BODY)
        assert init.status_code == 200
        payload = _payload(init)
        assert payload["result"]["serverInfo"]["name"] == "gsc-unified"
        session_id = init.headers.get("mcp-session-id")

        headers = {**HEADERS, "Authorization": f"Bearer {TOKEN}"}
        if session_id:
            headers["mcp-session-id"] = session_id
        listing = client.post(
            live_server.url(),
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            headers=headers,
        )
        assert listing.status_code == 200
        names = {tool["name"] for tool in _payload(listing)["result"]["tools"]}
    assert names == {
        "gsc_list_sites",
        "gsc_search_analytics",
        "gsc_list_sitemaps",
        "gsc_inspect_url",
        "gsc_add_site",
        "gsc_delete_site",
        "gsc_submit_sitemap",
        "gsc_delete_sitemap",
    }


def _call(client, url, session_id, name, arguments):
    body = {
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }
    headers = {**HEADERS, "Authorization": f"Bearer {TOKEN}"}
    if session_id:
        headers["mcp-session-id"] = session_id
    response = client.post(url, json=body, headers=headers)
    return response


def test_allowlist_refusal_is_not_a_credential_failure(live_server):
    """A refused call returns ``site_not_allowed``, so no credential was read."""
    with httpx.Client(timeout=10) as client:
        init = _post(client, live_server.url(), INIT_BODY)
        session_id = init.headers.get("mcp-session-id")
        response = _call(
            client, live_server.url(), session_id, "gsc_list_sitemaps", {"site_url": OTHER_SITE}
        )
        assert response.status_code == 200
        payload = _payload(response)
        envelope = json.loads(payload["result"]["content"][0]["text"])
    assert envelope["ok"] is False
    assert envelope["error"]["code"] == "site_not_allowed"
    assert payload["result"]["isError"] is True


def test_unknown_argument_is_refused_before_credential_resolution(live_server):
    with httpx.Client(timeout=10) as client:
        init = _post(client, live_server.url(), INIT_BODY)
        session_id = init.headers.get("mcp-session-id")
        response = _call(
            client,
            live_server.url(),
            session_id,
            "gsc_add_site",
            {"site_url": SITE, "host": "https://evil.example"},
        )
        payload = _payload(response)
        envelope = json.loads(payload["result"]["content"][0]["text"])
    assert envelope["error"]["code"] == "invalid_argument"
    assert "unknown argument" in envelope["error"]["message"]


def test_a_validated_call_does_try_the_credential(live_server):
    """The other side of laziness: a valid call *does* resolve a credential.

    The configured path is unreadable, so the honest outcome is
    ``not_configured`` — which proves the lookup happened only now.
    """
    with httpx.Client(timeout=10) as client:
        init = _post(client, live_server.url(), INIT_BODY)
        session_id = init.headers.get("mcp-session-id")
        response = _call(client, live_server.url(), session_id, "gsc_list_sitemaps", {"site_url": SITE})
        payload = _payload(response)
        envelope = json.loads(payload["result"]["content"][0]["text"])
    assert envelope["ok"] is False
    assert envelope["error"]["code"] == "not_configured"
    assert "GOOGLE_APPLICATION_CREDENTIALS" in envelope["error"]["message"]
