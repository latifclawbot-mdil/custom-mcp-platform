"""A fake Android Publisher upstream, and the seams that point the server at it.

The fake is a real HTTP server on a loopback port: the client under test uses
its real ``httpx`` transport, real path rendering and real auth-header code.
Only the *far end* is fake. Every request is recorded, so a test can assert on
the verb, the literal path, the query and the body that left the process.

Two ways to reach it:

* :func:`fake_settings` + :func:`call` — build the MCP server object inside the
  test process, call tools through the SDK's own tool manager (``MCPServer.list_tools``
  / ``MCPServer.call_tool``, the same entry points the protocol dispatch uses),
  and run the server's middleware explicitly. Fast; used for most behaviour.
* :func:`server_env` / :func:`stdio_params` — spawn ``python -m play_unified``
  as a subprocess and drive it over real stdio. Used to prove the shipped entry
  point, the transport-level schema guard and the annotations on the wire.
"""
from __future__ import annotations

import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC = REPO_ROOT / "src"

PKG = "com.example.app"
OTHER_PKG = "com.example.other"
#: Read-only target: readable through every read tool, **never** writable.
READ_ONLY_PKG = "com.example.readonly"
ALLOWED = f"{PKG},{OTHER_PKG},{READ_ONLY_PKG}"
#: Default write scope: both read/write packages, and *not* ``READ_ONLY_PKG``.
WRITABLE = f"{PKG},{OTHER_PKG}"

TOKEN_ENV = "PLAY_UNIFIED_TEST_STATIC_TOKEN"
LOOPBACK_ENV = "PLAY_UNIFIED_TEST_LOOPBACK_BASE"
READ_PACKAGES_ENV = "PLAY_UNIFIED_READ_PACKAGES"
WRITE_PACKAGES_ENV = "PLAY_UNIFIED_WRITE_PACKAGES"
SUPERSEDED_ALLOWLIST_ENV = "PLAY_UNIFIED_ALLOWED_PACKAGES"


class RecordedRequest:
    def __init__(self, method: str, path: str, query: dict[str, str], body, headers):
        self.method = method
        self.path = path
        self.query = query
        self.body = body
        self.headers = headers

    @property
    def verb(self) -> str:
        return self.method

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"RecordedRequest({self.method} {self.path}?{self.query})"


DEFAULT_READ = (
    ("/reviews", {"reviews": [{"reviewId": "r-1", "comments": []}]}),
    ("/deviceTierConfigs", {"deviceTierConfigs": []}),
    ("/inappproducts", {"inappproduct": [{"sku": "sku1"}]}),
    ("/subscriptions", {"subscriptions": [{"productId": "sub1"}]}),
    ("/oneTimeProducts", {"oneTimeProducts": [{"productId": "otp1"}]}),
    ("/subscriptionsv2/tokens/", {"subscriptionState": "SUBSCRIPTION_STATE_ACTIVE"}),
    ("/purchases/products/", {"purchaseState": 0, "orderId": "GPA.1234"}),
    ("/purchases/voidedpurchases", {"voidedPurchases": []}),
    ("/orders/", {"orderId": "GPA.1234", "state": "PROCESSING"}),
    ("/appRecoveries", {"recoveryActions": []}),
)


class FakeUpstream:
    """A tiny, recording HTTP server standing in for the Android Publisher API."""

    def __init__(self) -> None:
        self.requests: list[RecordedRequest] = []
        #: (verb, path-substring) -> (status, payload); checked first, any verb.
        self.overrides: dict[tuple[str, str], tuple[int, dict]] = {}
        self._lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):  # noqa: A002 - base class signature
                pass

            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    body = json.loads(raw) if raw else None
                except ValueError:
                    body = raw
                from urllib.parse import parse_qsl, urlparse

                parsed = urlparse(self.path)
                query = dict(parse_qsl(parsed.query))
                with outer._lock:
                    outer.requests.append(
                        RecordedRequest(self.command, parsed.path, query, body,
                                        dict(self.headers))
                    )
                status, payload = outer._route(self.command, parsed.path)
                encoded = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            do_GET = _handle
            do_POST = _handle
            do_PUT = _handle
            do_PATCH = _handle
            do_DELETE = _handle

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self.port = self._server.server_address[1]

    # -- routing -----------------------------------------------------------

    def _route(self, verb: str, path: str) -> tuple[int, dict]:
        for (want_verb, needle), response in list(self.overrides.items()):
            if want_verb == verb and needle in path:
                return response
        if path.endswith("/edits") and verb == "POST":
            return 200, {"id": "edit-1", "expiryTimeSeconds": "1800000000"}
        if path.endswith(":validate"):
            return 200, {"id": "edit-1"}
        if "/details" in path:
            return 200, {"contactEmail": "dev@example.com", "defaultLanguage": "en-US"}
        if "/listings" in path:
            return 200, {"title": "Example", "language": "en-US",
                         "shortDescription": "s", "fullDescription": "f"}
        if "/testers/" in path:
            return 200, {"googleGroups": ["testers@example.com"]}
        if "phoneScreenshots" in path or "featureGraphic" in path:
            return 200, {"images": [{"id": "img-1", "sha1": "abc"}]}
        if "/bundles" in path or "/apks" in path:
            return 200, {"versionCode": 42}
        if "/tracks" in path:
            return 200, {"track": "production", "releases": []}
        if ":reply" in path:
            return 200, {"result": {"replyText": "thanks"}}
        if "/dataSafety" in path:
            return 200, {}
        if "/deviceTierConfigs/" in path:
            return 200, {"deviceTierConfigId": 7}
        if path.endswith("/edits/edit-1"):
            return 200, {"id": "edit-1", "expiryTimeSeconds": "1800000000"}
        for needle, payload in DEFAULT_READ:
            if needle in path:
                return 200, payload
        return 200, {}

    # -- inspection --------------------------------------------------------

    def reset(self) -> None:
        with self._lock:
            self.requests.clear()

    def by_verb(self, verb: str) -> list[RecordedRequest]:
        return [r for r in self.requests if r.method == verb]

    def writes(self) -> list[RecordedRequest]:
        return [r for r in self.requests if r.method != "GET"]

    def last(self) -> RecordedRequest:
        assert self.requests, "no request was sent"
        return self.requests[-1]

    def paths(self) -> list[str]:
        return [r.path for r in self.requests]

    # -- lifecycle ---------------------------------------------------------

    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> "FakeUpstream":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def __enter__(self) -> "FakeUpstream":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()


# ---------------------------------------------------------------------------
# In-process seams
# ---------------------------------------------------------------------------

def fake_settings(upstream: FakeUpstream, **overrides):
    """Settings that point the real client at the loopback fake."""
    from play_unified.settings import Settings

    defaults = dict(
        read_packages=frozenset({PKG, OTHER_PKG, READ_ONLY_PKG}),
        write_packages=frozenset({PKG, OTHER_PKG}),
        request_timeout=10.0,
        max_page_size=50,
        max_reply_length=350,
        enable_artifact_upload=False,
        enable_release_gate=False,
        test_loopback_base=upstream.base_url(),
        # Non-empty so the client uses the static token instead of ADC; the
        # fake never authenticates, it only records the header.
        test_static_token="loopback-test-token-not-a-secret",
    )
    defaults.update(overrides)
    return Settings(**defaults)  # type: ignore[arg-type]


class ServerUnderTest:
    """The real ``MCPServer`` object plus the storage access a client has."""

    def __init__(self, upstream: FakeUpstream, **overrides):
        from play_unified.server import build_all_schemas, build_server

        self.settings = fake_settings(upstream, **overrides)
        self.server = build_server(self.settings)
        self.schemas = build_all_schemas(self.settings)

    async def list_tools(self):
        return await self.server.list_tools()

    async def call_raw(self, name: str, arguments: dict):
        """One ``tools/call`` as the protocol would dispatch it: middleware first."""
        return await self._middleware(name, arguments)

    async def _middleware(self, name: str, arguments: dict):
        from mcp import types as base_types
        from mcp.types import CallToolResult

        from play_unified.server import schema_guard
        from play_unified.schema import SchemaError
        from play_unified.schema import validate as validate_schema

        guard = schema_guard(self.schemas)
        outcome: dict = {}

        async def call_next(ctx):
            outcome["result"] = await self.server.call_tool(name, arguments)
            return outcome["result"]

        class Ctx:
            method = "tools/call"

            class params:  # noqa: N801 - shaped like the SDK's params object
                pass

        Ctx.params.name = name
        Ctx.params.arguments = arguments
        result = await guard(Ctx(), call_next)
        assert isinstance(result, (CallToolResult, base_types.CallToolResult))
        return result

    async def call(self, name: str, arguments: dict) -> dict:
        """Call a tool, require success, and return the parsed JSON envelope."""
        result = await self.call_raw(name, arguments)
        assert not result.is_error, _text(result)
        return json.loads(_text(result))


def _text(result) -> str:
    texts = [b.text for b in result.content if getattr(b, "type", None) == "text"]
    assert texts, "tool result contained no text content"
    return texts[0]


# ---------------------------------------------------------------------------
# Subprocess (stdio) seams
# ---------------------------------------------------------------------------

def server_env(upstream: FakeUpstream, **extra) -> dict:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": str(SRC),
        "PYTHONUNBUFFERED": "1",
        READ_PACKAGES_ENV: ALLOWED,
        WRITE_PACKAGES_ENV: WRITABLE,
        LOOPBACK_ENV: upstream.base_url(),
        TOKEN_ENV: "loopback-test-token-not-a-secret",
        "HOME": str(_empty_home()),
    }
    env.pop("GOOGLE_APPLICATION_CREDENTIALS", None)
    env.update({k: str(v) for k, v in extra.items()})
    return env


_HOME_CACHE: Path | None = None


def _empty_home() -> Path:
    global _HOME_CACHE
    if _HOME_CACHE is None:
        import tempfile

        _HOME_CACHE = Path(tempfile.mkdtemp(prefix="play-unified-nohome-"))
    return _HOME_CACHE


def stdio_params(upstream: FakeUpstream, **extra):
    from mcp.client.stdio import StdioServerParameters

    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "play_unified"],
        env=server_env(upstream, **extra),
        cwd=str(REPO_ROOT),
    )
