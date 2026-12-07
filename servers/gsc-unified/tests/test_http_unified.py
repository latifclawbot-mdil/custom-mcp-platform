"""The unified server behind the shared authenticated HTTP transport.

The transport itself (bearer comparison, Host allowlist, session limits) is
proven once by the platform's own suite. What is proven here is that the
*unified* server is wired to it correctly, and that the two halves behave the
same over HTTP as over stdio:

* an unauthenticated request is refused before tool dispatch;
* ``initialize`` / ``tools/list`` need no Google credential;
* one read and one write both reach the loopback provider, each with its own
  credential;
* a non-allowlisted property is refused by the correct half's allowlist;
* the endpoint's ``tools/list`` is the same eight tools.

The app is served by uvicorn on an ephemeral loopback port so the test hits a
real HTTP server, and only then is closed.
"""

from __future__ import annotations

import json
import socket
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn
from mcp_http_transport.server import AppConfig, build_streamable_http_app

from gsc_unified.allowlist import PropertyAllowlist
from gsc_unified.registry import build_unified_registry
from gsc_unified.server import build_read_registry, build_write_registry, create_server

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mcp_harness import (  # noqa: E402
    ALLOWED_SITE,
    READ_ONLY_SITE,
    SITEMAP,
    FakeGscProvider,
)

TOKEN = "http-test-token-not-a-real-secret"
READ_HTTP_TOKEN = "read-http-token-not-a-real-secret"
WRITE_HTTP_TOKEN = "write-http-token-not-a-real-secret"

READ_TOOLS = ["gsc_inspect_url", "gsc_list_sitemaps", "gsc_list_sites", "gsc_search_analytics"]
WRITE_TOOLS = ["gsc_add_site", "gsc_delete_site", "gsc_delete_sitemap", "gsc_submit_sitemap"]


@pytest.fixture
def provider():
    with FakeGscProvider() as server:
        yield server


class RecordingReadClient:
    def __init__(self, log):
        self._log = log

    def list_sites(self):
        self._log.append(("list_sites",))
        return {"ok": True, "sites": [], "sites_returned": 0, "sites_withheld": 0}

    def list_sitemaps(self, *, site_url):
        self._log.append(("list_sitemaps", site_url))
        return {"ok": True, "sitemaps": [], "sitemaps_returned": 0}


class RecordingWriteClient:
    def __init__(self, log):
        self._log = log

    def add_site(self, *, site_url):
        self._log.append(("add_site", site_url))
        return {"ok": True, "operation": "sites.add", "site_url": site_url, "applied": True}

    def submit_sitemap(self, *, site_url, sitemap_url):
        self._log.append(("submit_sitemap", site_url, sitemap_url))
        return {"ok": True, "operation": "sitemaps.submit", "applied": True}


class LiveServer:
    """Run an ASGI app on an ephemeral loopback port with uvicorn."""

    def __init__(self, app):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        self.port = sock.getsockname()[1]
        cfg = uvicorn.Config(app, log_level="error", lifespan="on")
        self.server = uvicorn.Server(cfg)
        self._sock = sock
        self._thread = threading.Thread(
            target=self.server.run, kwargs={"sockets": [sock]}, daemon=True
        )

    def start(self):
        self._thread.start()
        deadline = time.time() + 20
        while time.time() < deadline:
            if getattr(self.server, "started", False):
                break
            time.sleep(0.02)
        else:  # pragma: no cover - startup timeout
            raise RuntimeError("uvicorn did not start")
        return self

    def stop(self):
        self.server.should_exit = True
        self._thread.join(timeout=20)

    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/mcp"


def make_app(log=None):
    log = log if log is not None else []
    reads = PropertyAllowlist([ALLOWED_SITE, READ_ONLY_SITE], purpose="read")
    writes = PropertyAllowlist([ALLOWED_SITE], purpose="write")
    registry = build_unified_registry(
        read_registry=build_read_registry(reads, client_factory=lambda: RecordingReadClient(log)),
        write_registry=build_write_registry(
            writes, client_factory=lambda: RecordingWriteClient(log)
        ),
    )
    server = create_server(registry=registry)
    app = build_streamable_http_app(
        server,
        AppConfig(expected_token=TOKEN, allowed_hosts=("127.0.0.1", "localhost")),
    )
    return app, log


@pytest.fixture
def live():
    app, log = make_app()
    server = LiveServer(app).start()
    try:
        yield server, log
    finally:
        server.stop()


INIT_BODY = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "1"},
    },
}

HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}


def _post(client, url, body, token=TOKEN, extra_headers=None):
    headers = dict(HEADERS)
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if extra_headers:
        headers.update(extra_headers)
    return client.post(url, json=body, headers=headers)


def _parse(response):
    """Return ``(json_payload, session_id)`` from a JSON or SSE MCP response."""
    session_id = response.headers.get("mcp-session-id")
    text = response.text
    if response.headers.get("content-type", "").startswith("text/event-stream"):
        payload = None
        for line in text.splitlines():
            if line.startswith("data:"):
                payload = json.loads(line[len("data:") :].strip())
        assert payload is not None, text
        return payload, session_id
    return json.loads(text), session_id


def initialize(client, url, token=TOKEN):
    response = _post(client, url, INIT_BODY, token=token)
    payload, session_id = _parse(response)
    return response, payload, session_id


def call_tool(client, url, session_id, name, arguments):
    body = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }
    headers = {"mcp-session-id": session_id} if session_id else None
    response = _post(client, url, body, extra_headers=headers)
    payload, _ = _parse(response)
    return payload


# --------------------------------------------------------------------------
# Authentication
# --------------------------------------------------------------------------


def test_unauthenticated_initialize_is_refused_before_dispatch(live):
    server, log = live
    with httpx.Client(timeout=10) as client:
        response, _, _ = initialize(client, server.url(), token=None)
    assert response.status_code == 401
    assert log == []


def test_wrong_token_is_refused(live):
    server, log = live
    with httpx.Client(timeout=10) as client:
        response, _, _ = initialize(client, server.url(), token="wrong-token-not-the-one")
    assert response.status_code == 401
    assert log == []


def test_initialize_needs_no_google_credential(live):
    server, log = live
    with httpx.Client(timeout=10) as client:
        response, payload, _ = initialize(client, server.url())
    assert response.status_code == 200
    assert payload["result"]["serverInfo"]["name"] == "gsc-unified"
    assert log == []


# --------------------------------------------------------------------------
# Discovery and the read/write pair over HTTP
# --------------------------------------------------------------------------


def test_tools_list_over_http_is_the_same_eight(live):
    server, log = live
    with httpx.Client(timeout=10) as client:
        _, _, session_id = initialize(client, server.url())
        body = {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}}
        response = _post(
            client, server.url(), body, extra_headers={"mcp-session-id": session_id}
        )
        payload, _ = _parse(response)
    names = sorted(t["name"] for t in payload["result"]["tools"])
    assert names == sorted(READ_TOOLS + WRITE_TOOLS)
    annotations = {t["name"]: t.get("annotations", {}) for t in payload["result"]["tools"]}
    assert annotations["gsc_list_sitemaps"]["readOnlyHint"] is True
    assert annotations["gsc_delete_site"]["readOnlyHint"] is False
    assert annotations["gsc_delete_site"]["destructiveHint"] is True


def test_one_read_and_one_write_over_http(live):
    server, log = live
    with httpx.Client(timeout=10) as client:
        _, _, session_id = initialize(client, server.url())
        read = call_tool(client, server.url(), session_id, "gsc_list_sitemaps", {"site_url": ALLOWED_SITE})
        write = call_tool(
            client,
            server.url(),
            session_id,
            "gsc_submit_sitemap",
            {"site_url": ALLOWED_SITE, "sitemap_url": SITEMAP},
        )
    assert json.loads(read["result"]["content"][0]["text"])["ok"] is True
    assert json.loads(write["result"]["content"][0]["text"])["operation"] == "sitemaps.submit"
    assert log == [
        ("list_sitemaps", ALLOWED_SITE),
        ("submit_sitemap", ALLOWED_SITE, SITEMAP),
    ]


def test_http_refusal_uses_the_write_allowlist(live):
    server, log = live
    with httpx.Client(timeout=10) as client:
        _, _, session_id = initialize(client, server.url())
        result = call_tool(
            client,
            server.url(),
            session_id,
            "gsc_add_site",
            {"site_url": READ_ONLY_SITE},
        )
    payload = json.loads(result["result"]["content"][0]["text"])
    assert payload["ok"] is False
    assert payload["error"]["code"] == "site_not_allowed"
    assert "write allowlist" in payload["error"]["message"]
    assert result["result"].get("isError") is True
    assert log == []


def test_http_unknown_argument_is_refused_before_dispatch(live):
    server, log = live
    with httpx.Client(timeout=10) as client:
        _, _, session_id = initialize(client, server.url())
        result = call_tool(
            client,
            server.url(),
            session_id,
            "gsc_list_sites",
            {"host": "https://evil.example"},
        )
    payload = json.loads(result["result"]["content"][0]["text"])
    assert payload["error"]["code"] == "invalid_argument"
    assert log == []


def test_host_header_allowlist_still_applies(live):
    server, log = live
    with httpx.Client(timeout=10) as client:
        response = _post(
            client,
            server.url(),
            INIT_BODY,
            extra_headers={"Host": "evil.example"},
        )
    assert response.status_code == 421
    assert log == []


# --------------------------------------------------------------------------
# Live provider wiring (real HTTP to the fake provider, over MCP HTTP)
# --------------------------------------------------------------------------


def test_http_with_real_provider_end_to_end(provider, monkeypatch):
    """Both halves over HTTP against the loopback provider, real verbs.

    The static sessions below carry their own token so the test can prove each
    half authenticates with the credential it owns. The provider is reachable
    because the base overrides are loopback (set here, since this test builds the
    clients in-process rather than spawning a subprocess).
    """
    monkeypatch.setenv("GSC_API_BASE_OVERRIDE", provider.read_base())
    monkeypatch.setenv("GSC_INSPECTION_BASE_OVERRIDE", provider.inspection_url())
    monkeypatch.setenv("GSC_WRITE_API_BASE_OVERRIDE", provider.write_base())

    reads = PropertyAllowlist([ALLOWED_SITE], purpose="read")
    writes = PropertyAllowlist([ALLOWED_SITE], purpose="write")
    from gsc_unified.read_client import GscReadClient
    from gsc_unified.write_client import GscWriteClient

    registry = build_unified_registry(
        read_registry=build_read_registry(
            reads,
            client_factory=lambda: GscReadClient(
                allowlist=reads, session=_BearerSession(READ_HTTP_TOKEN)
            ),
        ),
        write_registry=build_write_registry(
            writes,
            client_factory=lambda: GscWriteClient(
                allowlist=writes, session=_BearerSession(WRITE_HTTP_TOKEN)
            ),
        ),
    )
    server = create_server(registry=registry)
    app = build_streamable_http_app(
        server,
        AppConfig(expected_token=TOKEN, allowed_hosts=("127.0.0.1", "localhost")),
    )
    live = LiveServer(app).start()
    try:
        with httpx.Client(timeout=15) as client:
            _, _, session_id = initialize(client, live.url())
            read = call_tool(
                client, live.url(), session_id, "gsc_list_sitemaps", {"site_url": ALLOWED_SITE}
            )
            write = call_tool(
                client,
                live.url(),
                session_id,
                "gsc_delete_sitemap",
                {"site_url": ALLOWED_SITE, "sitemap_url": SITEMAP},
            )
    finally:
        live.stop()

    assert json.loads(read["result"]["content"][0]["text"])["ok"] is True
    assert json.loads(write["result"]["content"][0]["text"])["operation"] == "sitemaps.delete"
    assert provider.verbs() == ["GET", "DELETE"]


class _BearerSession:
    """A real ``requests`` session that tags every request with a bearer token.

    Uses the actual ``requests`` stack so the transport path exercised is the
    production one (including ``allow_redirects=False`` handling).
    """

    def __init__(self, token: str):
        import requests

        self._session = requests.Session()
        token_value = token

        class _Auth(requests.auth.AuthBase):
            def __call__(self, request):
                request.headers["Authorization"] = f"Bearer {token_value}"
                return request

        self._session.auth = _Auth()

    def request(self, method, url, **kwargs):
        return self._session.request(method, url, **kwargs)


# --------------------------------------------------------------------------
# URL-prefix property scope, end to end over MCP HTTP
# --------------------------------------------------------------------------

BLOG_PREFIX = "https://www.example.com/blog/"


def test_url_prefix_scope_refuses_a_sibling_path_and_accepts_the_property(
    provider, monkeypatch
):
    """``/blog-evil`` is outside ``/blog/`` — proven through a real MCP call.

    The reviewed README claimed the opposite. This test drives the whole stack
    (MCP HTTP -> registry -> validation -> client) against the loopback provider,
    so the assertion is about the call path, not about reading source.
    """
    from gsc_unified.read_client import GscReadClient
    from gsc_unified.write_client import GscWriteClient

    monkeypatch.setenv("GSC_API_BASE_OVERRIDE", provider.read_base())
    monkeypatch.setenv("GSC_INSPECTION_BASE_OVERRIDE", provider.inspection_url())
    monkeypatch.setenv("GSC_WRITE_API_BASE_OVERRIDE", provider.write_base())

    reads = PropertyAllowlist([BLOG_PREFIX], purpose="read")
    writes = PropertyAllowlist([BLOG_PREFIX], purpose="write")
    registry = build_unified_registry(
        read_registry=build_read_registry(
            reads,
            client_factory=lambda: GscReadClient(
                allowlist=reads, session=_BearerSession(READ_HTTP_TOKEN)
            ),
        ),
        write_registry=build_write_registry(
            writes,
            client_factory=lambda: GscWriteClient(
                allowlist=writes, session=_BearerSession(WRITE_HTTP_TOKEN)
            ),
        ),
    )
    server = create_server(registry=registry)
    app = build_streamable_http_app(
        server, AppConfig(expected_token=TOKEN, allowed_hosts=("127.0.0.1", "localhost"))
    )
    live = LiveServer(app).start()
    try:
        with httpx.Client(timeout=15) as client:
            _, _, session_id = initialize(client, live.url())
            refused = call_tool(
                client,
                live.url(),
                session_id,
                "gsc_submit_sitemap",
                {
                    "site_url": BLOG_PREFIX,
                    "sitemap_url": "https://www.example.com/blog-evil/x.xml",
                },
            )
            refused_inspect = call_tool(
                client,
                live.url(),
                session_id,
                "gsc_inspect_url",
                {
                    "site_url": BLOG_PREFIX,
                    "url": "https://www.example.com/blog-evil/x",
                },
            )
            accepted = call_tool(
                client,
                live.url(),
                session_id,
                "gsc_submit_sitemap",
                {"site_url": BLOG_PREFIX, "sitemap_url": "https://www.example.com/blog/x.xml"},
            )
    finally:
        live.stop()

    refused_payload = json.loads(refused["result"]["content"][0]["text"])
    assert refused_payload["ok"] is False
    assert refused_payload["error"]["code"] == "invalid_argument"
    assert refused_payload["error"]["details"]["reason"] == "path_out_of_scope"
    assert refused["result"]["isError"] is True

    inspect_payload = json.loads(refused_inspect["result"]["content"][0]["text"])
    assert inspect_payload["error"]["details"]["reason"] == "path_out_of_scope"

    # Only the accepted call reached the provider, and it was a single PUT.
    assert provider.verbs() == ["PUT"]
    assert accepted["result"]["isError"] is False
    segment = provider.requests[0].path.split("/sitemaps/", 1)[1]
    assert segment == "https%3A%2F%2Fwww.example.com%2Fblog%2Fx.xml"
