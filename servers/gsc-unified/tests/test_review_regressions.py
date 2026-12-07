"""Regression tests for the candidate-review defects.

Each test here corresponds to one claim that was *wrong* or unproven in the
reviewed code, and is written so that the pre-fix behaviour fails it:

* **Scope truthfulness.** ``service_account.Credentials`` does expose
  ``.scopes`` (it is the *requested* set, not the granted set), and ADC with
  ``scopes=`` does not establish IAM privilege. The tests pin what the check
  can and cannot prove, and that "cannot check" is reported as unverified
  rather than passed as verified.
* **Sitemap / inspection scope on a URL-prefix property.** ``/blog`` must not
  cover ``/blog-evil``; the check is on segment boundaries of the *raw* path.
* **Percent-encoding.** Exactly one decode pass: ``%20`` is a space,
  ``%2520`` stays ``%20``, and the value sent to Google is the caller's exact
  string.
* **Unknown arguments** are refused at both layers: the SDK's pydantic model
  (``extra="forbid"``) and the transport middleware, with no upstream call.
* **The two allowlists stay independent** after all of the above.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mcp_harness import ALLOWED_SITE, FakeGscProvider  # noqa: E402

from gsc_unified import auth, validation  # noqa: E402
from gsc_unified.allowlist import PropertyAllowlist  # noqa: E402
from gsc_unified.errors import CredentialError, InvalidArgumentError  # noqa: E402
from gsc_unified.read_client import GscReadClient, validate_inspection_target  # noqa: E402
from gsc_unified.registry import build_unified_registry  # noqa: E402
from gsc_unified.server import build_read_registry, build_write_registry  # noqa: E402
from gsc_unified.validation import validate_sitemap_url  # noqa: E402

WEBSITE = "https://www.example.com"
BLOG_PROPERTY = "https://example.com/blog/"


# --------------------------------------------------------------------------
# Scope claims: what is checked, and what is honestly not
# --------------------------------------------------------------------------


def _rsa_service_account_info() -> dict:
    """A syntactically valid service-account key, generated locally, never used."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    return {
        "type": "service_account",
        "project_id": "test-project",
        "private_key_id": "not-a-real-key-id",
        "private_key": pem,
        "client_email": "test@test-project.iam.gserviceaccount.com",
        "client_id": "1",
        "token_uri": "https://oauth2.googleapis.com/token",
    }


def test_service_account_credentials_do_expose_the_requested_scope():
    """Grounds the claim: ``.scopes`` exists and is what we *asked for*.

    It is not a grant: no token exchange happens here, so nothing proves Google
    honoured the request. The check below can only compare intent to intent.
    """
    from google.oauth2 import service_account

    credentials = service_account.Credentials.from_service_account_info(
        _rsa_service_account_info(), scopes=list(auth.WRITE_SCOPES)
    )
    assert list(credentials.scopes) == list(auth.WRITE_SCOPES)
    assert auth._check_scopes(credentials, auth.WRITE_SCOPES, half="write") == auth.SCOPE_VERIFIED


def test_service_account_credential_with_a_wider_scope_is_refused():
    from google.oauth2 import service_account

    credentials = service_account.Credentials.from_service_account_info(
        _rsa_service_account_info(),
        scopes=[*auth.WRITE_SCOPES, "https://www.googleapis.com/auth/siteverification"],
    )
    with pytest.raises(CredentialError, match="broader"):
        auth._check_scopes(credentials, auth.WRITE_SCOPES, half="write")


def test_read_half_refuses_a_credential_scoped_for_writes():
    from google.oauth2 import service_account

    credentials = service_account.Credentials.from_service_account_info(
        _rsa_service_account_info(), scopes=list(auth.WRITE_SCOPES)
    )
    with pytest.raises(CredentialError, match="broader"):
        auth._check_scopes(credentials, auth.READ_SCOPES, half="read")


class _NoDeclaredScopes:
    """A credential type that exposes no usable scope set."""


class _EmptyScopes:
    scopes: list[str] = []


class _StringScope:
    def __init__(self, scope: str) -> None:
        self.scopes = scope


def test_credential_without_a_declared_scope_set_is_reported_unverified(caplog):
    """Unverifiable is not the same as verified, and the server says so."""
    import logging

    caplog.set_level(logging.WARNING, logger="gsc_unified.auth")
    verdict = auth._check_scopes(_NoDeclaredScopes(), auth.READ_SCOPES, half="read")
    assert verdict == auth.SCOPE_UNVERIFIED
    assert "cannot be verified" in caplog.text


def test_credential_with_an_empty_scope_set_is_refused():
    with pytest.raises(CredentialError, match="empty scope set"):
        auth._check_scopes(_EmptyScopes(), auth.READ_SCOPES, half="read")


def test_a_bare_string_scope_is_not_iterated_into_characters():
    ok = _StringScope(auth.READ_SCOPES[0])
    assert auth._check_scopes(ok, auth.READ_SCOPES, half="read") == auth.SCOPE_VERIFIED
    bad = _StringScope("https://www.googleapis.com/auth/drive")
    with pytest.raises(CredentialError, match="broader"):
        auth._check_scopes(bad, auth.READ_SCOPES, half="read")


def test_build_read_session_records_what_it_could_verify(monkeypatch):
    """The verdict is observable, and ADC was asked for the read-only scope."""

    class FakeCredential:
        scopes = list(auth.READ_SCOPES)

    asked: list[object] = []

    def fake_default(scopes=None):
        asked.append(scopes)
        return FakeCredential(), "project"

    import google.auth

    monkeypatch.setattr(google.auth, "default", fake_default)
    monkeypatch.delenv(auth.READ_STATIC_TOKEN_ENV, raising=False)
    monkeypatch.setattr(auth, "_wrap_authorized", lambda creds, *, half: ("wrapped", half))

    session = auth.build_read_session()
    assert asked == [list(auth.READ_SCOPES)], "ADC must be asked for exactly the read scopes"
    assert session == ("wrapped", "read")
    assert auth.scope_verdict("read") == auth.SCOPE_VERIFIED


def test_scope_verdict_reports_unverified_for_scope_less_adc(monkeypatch):
    class FakeCredential:
        scopes = None

    import google.auth

    monkeypatch.setattr(google.auth, "default", lambda scopes=None: (FakeCredential(), "p"))
    monkeypatch.delenv(auth.READ_STATIC_TOKEN_ENV, raising=False)
    monkeypatch.setattr(auth, "_wrap_authorized", lambda creds, *, half: creds)

    auth.build_read_session()
    assert auth.scope_verdict("read") == auth.SCOPE_UNVERIFIED


# --------------------------------------------------------------------------
# URL-prefix scope: segment boundary, not a raw string prefix
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "candidate,reason",
    [
        ("https://example.com/blog/sitemap.xml", None),
        ("https://example.com/blog/", None),
        ("https://example.com/blog-evil/x.xml", "path_out_of_scope"),
        ("https://example.com/blog2/x.xml", "path_out_of_scope"),
        ("https://example.com/blog", "path_out_of_scope"),
        ("https://example.com/blog%2Fx", "path_out_of_scope"),
        ("https://other.example/blog/x.xml", "host_out_of_scope"),
        ("http://example.com/blog/x.xml", "scheme_out_of_scope"),
    ],
)
def test_sitemap_scope_is_checked_on_the_raw_path_with_a_segment_boundary(candidate, reason):
    if reason is None:
        assert validate_sitemap_url(BLOG_PROPERTY, candidate) == candidate
    else:
        with pytest.raises(InvalidArgumentError) as excinfo:
            validate_sitemap_url(BLOG_PROPERTY, candidate)
        assert excinfo.value.details["reason"] == reason


@pytest.mark.parametrize(
    "candidate,reason",
    [
        ("https://example.com/blog/pricing", None),
        ("https://example.com/blog-evil/pricing", "path_out_of_scope"),
        ("https://example.com/blog2/pricing", "path_out_of_scope"),
    ],
)
def test_inspection_scope_uses_the_same_boundary_rule(candidate, reason):
    if reason is None:
        assert validate_inspection_target(BLOG_PROPERTY, candidate) == candidate
    else:
        with pytest.raises(InvalidArgumentError) as excinfo:
            validate_inspection_target(BLOG_PROPERTY, candidate)
        assert excinfo.value.details["reason"] == reason


def test_property_path_without_trailing_slash_cannot_cover_a_sibling():
    assert validation.path_within_property("/blog", "/blog/x") is True
    assert validation.path_within_property("/blog", "/blog") is True
    assert validation.path_within_property("/blog", "/blog-evil/x") is False
    assert validation.path_within_property("/", "/anything") is True


# --------------------------------------------------------------------------
# Percent-encoding: one decode pass, exact preservation
# --------------------------------------------------------------------------


def test_decoding_is_a_single_pass():
    assert validation.decode_path_once("/a%20b") == "/a b"
    assert validation.decode_path_once("/a%2520b") == "/a%20b"
    assert validation.decode_path_once("/%2e%2e") == "/.."


def test_encoded_dot_segments_are_rejected_but_double_encoded_ones_are_not_traversal():
    assert validation.has_dot_segment("/a/%2e%2e/b") is True
    assert validation.has_dot_segment("/a/%2E%2E/b") is True
    # After one decode this is the literal segment ``%2e%2e``, not ``..``.
    assert validation.has_dot_segment("/a/%252e%252e/b") is False
    assert validation.has_dot_segment("/report.v2.html") is False


def test_encoded_control_characters_are_rejected():
    assert validation.has_decoded_control_character("/a%00b") is True
    assert validation.has_decoded_control_character("/a%0Ab") is True
    assert validation.has_decoded_control_character("/a%20b") is False


def test_space_in_a_sitemap_path_is_accepted_and_sent_unchanged():
    """``%20`` is a legitimate sitemap name; the exact string must reach Google."""
    from gsc_unified.write_client import GscWriteClient

    sitemap = "https://example.com/blog/my%20sitemap.xml"
    assert validate_sitemap_url(BLOG_PROPERTY, sitemap) == sitemap
    assert validation.decode_path_once("/blog/my%20sitemap.xml") == "/blog/my sitemap.xml"

    captured: list[tuple[str, str]] = []

    class RecordingSession:
        def request(self, method, url, **kwargs):
            captured.append((method, url))

            class Response:
                status_code = 200
                history: list = []
                headers: dict = {}

                def json(self):
                    return {}

            return Response()

    writer = GscWriteClient(
        allowlist=PropertyAllowlist([BLOG_PROPERTY], purpose="write"), session=RecordingSession()
    )
    writer.submit_sitemap(site_url=BLOG_PROPERTY, sitemap_url=sitemap)
    assert len(captured) == 1
    method, url = captured[0]
    assert method == "PUT"
    # The sitemap URL occupies one path segment and is encoded once for
    # transport, so ``%20`` appears as ``%2520`` in the path: a single decode by
    # the server yields the caller's exact string, not a double-decoded one.
    segment = url.split("/sitemaps/", 1)[1]
    assert segment == "https%3A%2F%2Fexample.com%2Fblog%2Fmy%2520sitemap.xml"
    assert validation.decode_path_once(segment) == sitemap


def test_inspection_body_preserves_the_exact_caller_url(monkeypatch):
    captured: dict = {}

    class RecordingSession:
        def request(self, method, url, **kwargs):
            captured["method"] = method
            captured["url"] = url
            captured["json"] = kwargs.get("json")

            class Response:
                status_code = 200
                history: list = []
                headers: dict = {}

                def json(self):
                    return {"inspectionResult": {}}

            return Response()

    client = GscReadClient(
        allowlist=PropertyAllowlist([BLOG_PROPERTY], purpose="read"), session=RecordingSession()
    )
    url = "https://example.com/blog/a%20b?q=1&x=%2520"
    client.inspect_url(site_url=BLOG_PROPERTY, url=url)
    assert captured["json"]["inspectionUrl"] == url


def test_percent_encoded_traversal_is_refused_before_any_request():
    from gsc_unified.read_client import validate_inspection_target as check

    with pytest.raises(InvalidArgumentError) as excinfo:
        check(BLOG_PROPERTY, "https://example.com/blog/%2e%2e/secrets")
    assert excinfo.value.details["reason"] == "path_traversal"


# --------------------------------------------------------------------------
# Unknown arguments: model-level and middleware-level refusal
# --------------------------------------------------------------------------


def _recording_registry():
    log: list = []

    class Read:
        def list_sitemaps(self, *, site_url):
            log.append(("read", site_url))
            return {"ok": True, "sitemaps": [], "sitemaps_returned": 0}

    class Write:
        def add_site(self, *, site_url):
            log.append(("write", site_url))
            return {"ok": True, "operation": "sites.add", "applied": True}

    reads = PropertyAllowlist([ALLOWED_SITE], purpose="read")
    writes = PropertyAllowlist([ALLOWED_SITE], purpose="write")
    registry = build_unified_registry(
        read_registry=build_read_registry(reads, client_factory=Read),
        write_registry=build_write_registry(writes, client_factory=Write),
    )
    return registry, log


def test_sdk_argument_model_rejects_extra_keys():
    """The model the SDK validates against must forbid extras, not drop them."""
    from pydantic import ValidationError

    from gsc_unified.server import create_server

    registry, log = _recording_registry()
    server = create_server(registry=registry)
    tools = {t.name: t for t in server._tool_manager.list_tools()}
    for tool in tools.values():
        assert tool.fn_metadata.arg_model.model_config.get("extra") == "forbid", tool.name
        with pytest.raises(ValidationError):
            tool.fn_metadata.arg_model.model_validate({"site_url": ALLOWED_SITE, "host": "x"})
    assert log == []


@pytest.mark.anyio
async def test_middleware_refuses_unknown_arguments_before_dispatch():
    from gsc_unified.server import create_server, reject_unknown_arguments

    registry, log = _recording_registry()
    server = create_server(registry=registry)
    middleware = reject_unknown_arguments(registry)

    class Ctx:
        method = "tools/call"

        def __init__(self, params):
            self.params = params

    async def call_next(_ctx):  # pragma: no cover - must not run
        raise AssertionError("dispatch must not be reached")

    result = await middleware(Ctx({"name": "gsc_add_site", "arguments": {"site_url": ALLOWED_SITE, "url": "x"}}), call_next)
    payload = json.loads(result.content[0].text)
    assert payload["error"]["code"] == "invalid_argument"
    assert result.is_error is True
    assert log == []


def test_registry_itself_refuses_unknown_arguments():
    registry, log = _recording_registry()
    result = registry.call("gsc_add_site", {"site_url": ALLOWED_SITE, "method": "GET"})
    payload = json.loads(result.text)
    assert payload["error"]["code"] == "invalid_argument"
    assert log == []


# --------------------------------------------------------------------------
# The allowlists stay independent through all of the above
# --------------------------------------------------------------------------


def test_scope_fixes_do_not_merge_the_allowlists():
    reads = PropertyAllowlist(["https://read.example/"], purpose="read")
    writes = PropertyAllowlist(["https://write.example/"], purpose="write")
    assert "https://write.example/" not in reads
    assert "https://read.example/" not in writes
    with pytest.raises(Exception):
        validate_sitemap_url(writes.require("https://write.example/"), "https://read.example/x.xml")


def test_sitemap_scope_error_does_not_echo_the_property_inventory():
    with pytest.raises(InvalidArgumentError) as excinfo:
        validate_sitemap_url(BLOG_PROPERTY, "https://example.com/other/x.xml")
    assert "blog" not in excinfo.value.message
    assert excinfo.value.details == {"reason": "path_out_of_scope"}


# --------------------------------------------------------------------------
# Live end-to-end: these rules hold on the wire
# --------------------------------------------------------------------------


@pytest.fixture
def provider():
    with FakeGscProvider() as server:
        yield server


def test_unknown_argument_never_reaches_the_upstream(provider, monkeypatch):
    monkeypatch.setenv("GSC_WRITE_API_BASE_OVERRIDE", provider.write_base())
    monkeypatch.setenv(auth.WRITE_STATIC_TOKEN_ENV, "write-static-token-for-test")
    from gsc_unified import server as server_module

    writes = PropertyAllowlist([ALLOWED_SITE], purpose="write")
    registry = build_unified_registry(
        read_registry=build_read_registry(
            PropertyAllowlist([ALLOWED_SITE], purpose="read"),
            client_factory=lambda: None,
        ),
        write_registry=build_write_registry(writes),
    )
    result = registry.call("gsc_add_site", {"site_url": ALLOWED_SITE, "host": "https://evil.example"})
    assert json.loads(result.text)["error"]["code"] == "invalid_argument"
    assert provider.requests == []
    assert server_module.SERVER_NAME == "gsc-unified"
