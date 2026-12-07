"""A fake Google Search Console provider, and the harness that spawns the server.

This harness exists to test the transport and the request construction, not to
fake either of them:

1. a single loopback HTTP server implements *both* the read request shapes
   (``GET /sites``, ``POST .../searchAnalytics/query``, ``GET .../sitemaps``,
   ``POST .../urlInspection/index:inspect``) and the write request shapes
   (``PUT``/``DELETE`` on ``/sites/{siteUrl}`` and
   ``/sites/{siteUrl}/sitemaps/{feedpath}``), recording every request with its
   verb, path, body and authorization header;
2. the server subprocess is spawned through the SDK's own ``stdio_client`` and
   pointed at that provider via the three loopback-only base overrides, with a
   static test token per half;
3. tests perform real ``initialize``, ``tools/list`` and ``tools/call``.

One fake provider is enough to prove that both halves of the unified server
reach *the* Search Console API, and it makes a cross-half leak visible: a read
tool that somehow issued a ``PUT``, or a write tool that issued a ``GET``, shows
up in the recorded verb sequence.

``GSC_TEST_CAPTURE_DIR`` / ``GSC_WRITE_TEST_CAPTURE_DIR`` make the *server
process* dump what it built (method, URL, and for reads the body) to a file, so
construction is asserted from inside the process that built it.
"""

from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC = REPO_ROOT / "src"

ALLOWED_SITE = "sc-domain:example.com"
ALLOWED_URL_PREFIX = "https://www.example.com/"
SITEMAP = "https://www.example.com/sitemap.xml"
#: Readable but not writable — the property that proves the two allowlists are
#: separate. ``GSC_ALLOWED_SITES`` includes it; ``GSC_WRITE_ALLOWED_SITES`` does
#: not.
READ_ONLY_SITE = "sc-domain:readonly.example.net"

READ_STATIC_TOKEN = "read-test-token-not-a-real-secret"
WRITE_STATIC_TOKEN = "write-test-token-not-a-real-secret"

WEBMASTERS_PREFIX = "/webmasters/v3"
INSPECTION_PATH = "/v1/urlInspection/index:inspect"


class RecordedRequest:
    def __init__(self, method: str, path: str, body, headers):
        self.method = method
        self.path = path
        self.body = body
        self.headers = headers

    @property
    def authorization(self) -> str | None:
        return self.headers.get("Authorization")

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"RecordedRequest({self.method} {self.path})"


class FakeGscProvider:
    """A tiny HTTP server standing in for Google's Search Console API.

    Mutable knobs let a single instance serve every scenario:

    * ``write_status`` / ``write_error_message`` — the answer to ``PUT``/``DELETE``;
    * ``read_status`` / ``read_error_message`` — the answer to every read shape;
    * ``redirect_location`` — sent as ``Location`` so a test can prove a write
      redirect is *not* followed;
    * ``extra_headers`` — lets a test put a hostile header on the response.

    ``require_token`` is deliberately absent: credentials are observed by
    *recording* the ``Authorization`` header, not by enforcing it. A fake that
    rejected a wrong token would make a credential mix-up look like an upstream
    error instead of a plain assertion failure on the recorded header.
    """

    def __init__(self) -> None:
        self.requests: list[RecordedRequest] = []
        self.write_status = 200
        self.write_error_message = "denied"
        self.read_status = 200
        self.read_error_message = "denied"
        self.redirect_location: str | None = None
        self.extra_headers: dict[str, str] = {}
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):  # silence the test output
                pass

            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    body = json.loads(raw) if raw else None
                except ValueError:
                    body = raw.decode("utf-8", "replace")
                outer.requests.append(
                    RecordedRequest(self.command, self.path, body, dict(self.headers))
                )
                status, payload = outer._route(self.command, self.path)
                self._respond(status, payload)

            def _respond(self, status: int, payload: dict | None) -> None:
                encoded = b"" if payload is None else json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                if outer.redirect_location is not None:
                    self.send_header("Location", outer.redirect_location)
                for name, value in outer.extra_headers.items():
                    self.send_header(name, value)
                self.end_headers()
                if encoded:
                    self.wfile.write(encoded)

            do_GET = _handle
            do_POST = _handle
            do_PUT = _handle
            do_DELETE = _handle

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self.port = self._server.server_address[1]

    # -- routing -----------------------------------------------------------

    def _route(self, method: str, path: str) -> tuple[int, dict | None]:
        if method in ("PUT", "DELETE"):
            # The four write methods answer with an empty body on success.
            if self.write_status < 400:
                return self.write_status, None
            return self.write_status, {"error": {"message": self.write_error_message}}

        # A read failure status is applied before routing, so a test can make a
        # *known* read shape fail without changing its path.
        if self.read_status >= 400:
            return self.read_status, {"error": {"message": self.read_error_message}}

        if method == "GET" and path == f"{WEBMASTERS_PREFIX}/sites":
            return 200, {
                "siteEntry": [
                    {"siteUrl": ALLOWED_SITE, "permissionLevel": "siteOwner"},
                    {"siteUrl": ALLOWED_URL_PREFIX, "permissionLevel": "siteOwner"},
                    {"siteUrl": READ_ONLY_SITE, "permissionLevel": "siteOwner"},
                    {"siteUrl": "sc-domain:not-allowlisted.example", "permissionLevel": "siteFullUser"},
                ]
            }
        if method == "POST" and path.endswith("/searchAnalytics/query"):
            return 200, {
                "rows": [
                    {
                        "keys": ["gsc api"],
                        "clicks": 4.0,
                        "impressions": 80.0,
                        "ctr": 0.05,
                        "position": 3.25,
                    }
                ],
                "responseAggregationType": "byProperty",
            }
        if method == "GET" and path.endswith("/sitemaps"):
            return 200, {
                "sitemap": [
                    {
                        "path": SITEMAP,
                        "type": "sitemap",
                        "isPending": False,
                        "isSitemapsIndex": True,
                        "lastSubmitted": "2026-09-01T00:00:00Z",
                        "lastDownloaded": "2026-10-01T00:00:00Z",
                        "errors": "0",
                        "warnings": "2",
                        "contents": [{"type": "web", "submitted": "10", "indexed": "9"}],
                    }
                ]
            }
        if method == "POST" and path == INSPECTION_PATH:
            return 200, {
                "inspectionResult": {
                    "inspectionResultLink": "https://search.google.com/search-console/inspect?x=1",
                    "indexStatusResult": {
                        "verdict": "PASS",
                        "coverageState": "Submitted and indexed",
                        "robotsTxtState": "ALLOWED",
                        "indexingState": "INDEXING_ALLOWED",
                        "pageFetchState": "SUCCESSFUL",
                        "lastCrawlTime": "2026-10-20T00:00:00Z",
                        "googleCanonical": "https://example.com/pricing",
                        "userCanonical": "https://example.com/pricing",
                        "crawledAs": "MOBILE",
                    },
                    "mobileUsabilityResult": {"verdict": "PASS"},
                }
            }
        if self.read_status < 400:
            return self.read_status, {"error": {"message": self.read_error_message}}
        return self.read_status, {"error": {"message": self.read_error_message}}

    # -- lifecycle ---------------------------------------------------------

    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def read_base(self) -> str:
        return self.base_url() + WEBMASTERS_PREFIX

    def inspection_url(self) -> str:
        return self.base_url() + INSPECTION_PATH

    def write_base(self) -> str:
        return self.base_url() + WEBMASTERS_PREFIX

    def start(self) -> "FakeGscProvider":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def __enter__(self) -> "FakeGscProvider":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()

    # -- query helpers -----------------------------------------------------

    def verbs(self) -> list[str]:
        return [r.method for r in self.requests]

    def writes(self) -> list[RecordedRequest]:
        return [r for r in self.requests if r.method in ("PUT", "DELETE")]

    def reads(self) -> list[RecordedRequest]:
        return [r for r in self.requests if r.method in ("GET", "POST")]


_HOME_CACHE: Path | None = None


def _empty_home() -> Path:
    global _HOME_CACHE
    if _HOME_CACHE is None:
        import tempfile

        _HOME_CACHE = Path(tempfile.mkdtemp(prefix="gsc-unified-nohome-"))
    return _HOME_CACHE


def server_env(
    provider: FakeGscProvider,
    capture_dir: Path | None = None,
    write_capture_dir: Path | None = None,
    **extra,
) -> dict:
    """Environment for the server subprocess.

    ``HOME`` is redirected to an empty directory so ``google.auth.default()``
    cannot find real user credentials, and the ADC/service-account variables are
    cleared. Any test that reached a real credential would fail loudly.

    The read allowlist includes ``READ_ONLY_SITE`` and the write allowlist does
    not, which is the fixture for proving the two permissions stay separate.
    """
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": str(SRC),
        "PYTHONUNBUFFERED": "1",
        "GSC_ALLOWED_SITES": f"{ALLOWED_SITE},{ALLOWED_URL_PREFIX},{READ_ONLY_SITE}",
        "GSC_WRITE_ALLOWED_SITES": f"{ALLOWED_SITE},{ALLOWED_URL_PREFIX}",
        "GSC_API_BASE_OVERRIDE": provider.read_base(),
        "GSC_INSPECTION_BASE_OVERRIDE": provider.inspection_url(),
        "GSC_WRITE_API_BASE_OVERRIDE": provider.write_base(),
        "GSC_TEST_STATIC_TOKEN": READ_STATIC_TOKEN,
        "GSC_WRITE_TEST_STATIC_TOKEN": WRITE_STATIC_TOKEN,
        "HOME": str(_empty_home()),
    }
    for name in (
        "GOOGLE_APPLICATION_CREDENTIALS",
        "GSC_WRITE_SERVICE_ACCOUNT_FILE",
    ):
        env.pop(name, None)
    if capture_dir is not None:
        env["GSC_TEST_CAPTURE_DIR"] = str(capture_dir)
    if write_capture_dir is not None:
        env["GSC_WRITE_TEST_CAPTURE_DIR"] = str(write_capture_dir)
    env.update({k: str(v) for k, v in extra.items()})
    return env


def read_capture(capture_dir: Path) -> list[dict]:
    """Read the read-half request records the *server process* produced."""
    return _read_jsonl(capture_dir / "requests.jsonl")


def read_write_capture(capture_dir: Path) -> list[dict]:
    """Read the write-half request records the *server process* produced."""
    return _read_jsonl(capture_dir / "requests.jsonl")


def _read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out
