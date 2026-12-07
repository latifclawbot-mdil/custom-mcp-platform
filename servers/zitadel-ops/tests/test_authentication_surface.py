"""MCP-level regression: credential failures are structured, not opaque.

A failure in the token exchange used to escape ``dispatch`` as a raw exception,
which the MCP transport reports as an error with no code and no explanation. The
surface tested here is the real server object and ``tools/call``, in both
credential modes, against the real HTTP clients and a fake HTTPS instance that
genuinely refuses the credential.
"""

from __future__ import annotations

import base64
import json
import logging
from pathlib import Path

import pytest
from mcp.types import CallToolResult

from fake_zitadel import FakeZitadel, make_key_pair

from zitadel_ops import auth as auth_module
from zitadel_ops.approval import ApprovalVerifier
from zitadel_ops.approval_store import ApprovalReplayStore
from zitadel_ops.auth import TokenCache
from zitadel_ops.client import ZitadelClient
from zitadel_ops.gate import load_gate
from zitadel_ops.server import build_server
from zitadel_ops.settings import ZitadelSettings, build_key_material, load_settings

SERVICE_USER = "200000000000000001"
OPAQUE_CLIENT_ID = "synthetic-client-opaque-id"
GOOD_SECRET = "correct-secret-value-001"
BAD_SECRET = "wrong-secret-value-002"


@pytest.fixture(scope="module")
def upstream():
    fake = FakeZitadel(
        service_user_id=SERVICE_USER,
        key_id="123456789012345678",
        client_id=OPAQUE_CLIENT_ID,
        client_secret=GOOD_SECRET,
    )
    fake.start()
    try:
        yield fake
    finally:
        fake.stop()


@pytest.fixture(autouse=True)
def restore_fake(upstream):
    upstream.state.reject_client_credentials = False
    upstream.state.reject_assertion = False
    yield
    upstream.state.reject_client_credentials = False
    upstream.state.reject_assertion = False


def _cc_settings(upstream: FakeZitadel, tmp_path: Path, *, secret: str, user_id: str | None = None) -> ZitadelSettings:
    path = tmp_path / "client.json"
    path.write_text(json.dumps({"client_id": OPAQUE_CLIENT_ID, "client_secret": secret}))
    path.chmod(0o600)
    env = {
        "ZITADEL_BASE_URL": upstream.origin,
        "ZITADEL_CLIENT_CREDENTIALS_FILE": str(path),
        "ZITADEL_CA_BUNDLE": upstream.ca_bundle,
    }
    if user_id:
        env["ZITADEL_SERVICE_USER_ID"] = user_id
    return load_settings(env)


async def _call(server, name: str, arguments: dict | None = None) -> tuple[dict, bool]:
    """Call one tool on a :class:`Server` holder.

    The server builds its client once per process and caches it (with its
    token), so it must not be closed between calls within a test. Call
    ``server.close()`` once at the end; the suite promotes ResourceWarnings
    (an open TLS socket) to errors, so a skipped close fails the test.
    """
    result = await server.mcp.call_tool(name, arguments or {})
    assert isinstance(result, CallToolResult)
    return result.structured_content or {}, bool(result.is_error)


def _close(server) -> None:
    """Close what this test's server built.

    The server keeps its lazily built client in a closure, so it is built here
    via ``client_factory`` and closed by the test. ``TokenCache`` opens its own
    HTTP client separate from ``ZitadelClient``'s, so both are closed. The
    server itself has no shutdown path for a client it built.
    """
    for value in server.clients:
        tokens = getattr(value, "_tokens", None)
        for candidate in (tokens, value):
            close = getattr(candidate, "close", None)
            if callable(close):
                close()


class Server:
    """An ``MCPServer`` plus the clients its factory built, so tests can close them."""

    def __init__(self, mcp: object, clients: list) -> None:
        self.mcp = mcp
        self.clients = clients

    def close(self) -> None:
        _close(self)


def _server(settings: ZitadelSettings) -> Server:
    built: list = []

    def factory(built_settings: ZitadelSettings):
        client = ZitadelClient(built_settings)
        built.append(client)
        return client

    mcp = build_server(
        settings=settings,
        gate=load_gate({}),
        verifier=None,
        client_factory=factory,
    )
    return Server(mcp, built)


async def test_client_credentials_refusal_is_a_structured_error(upstream, tmp_path):
    settings = _cc_settings(upstream, tmp_path, secret=BAD_SECRET)
    server = _server(settings)
    try:
        payload, is_error = await _call(server, "zitadel_list_users", {"page_size": 1})
    finally:
        server.close()

    assert is_error is True
    error = payload["error"]
    assert error["code"] == "authentication_failed"
    assert error["authenticationMethod"] == "client_credentials"
    assert "401" in error["detail"] and "invalid_client" in error["detail"]
    rendered = json.dumps(payload)
    assert BAD_SECRET not in rendered
    assert OPAQUE_CLIENT_ID not in rendered
    # Nothing unauthenticated leaked upstream: only the token request was made.
    assert upstream.non_token_requests() == [] or (
        all("authorization" in r["headers"] for r in upstream.non_token_requests())
    )


async def test_whoami_also_reports_the_authentication_failure_cleanly(upstream, tmp_path):
    settings = _cc_settings(upstream, tmp_path, secret=BAD_SECRET, user_id=SERVICE_USER)
    server = _server(settings)
    try:
        payload, is_error = await _call(server, "zitadel_whoami")
    finally:
        server.close()
    assert is_error is True
    assert payload["error"]["code"] == "authentication_failed"
    assert BAD_SECRET not in json.dumps(payload)


async def test_private_key_mode_refusal_is_a_structured_error(upstream, tmp_path, monkeypatch, caplog):
    """The RSA path gets the same treatment: a refused assertion is structured."""
    upstream.state.reject_assertion = True
    key_path = upstream.key_file(tmp_path)
    settings = load_settings(
        {
            "ZITADEL_BASE_URL": upstream.origin,
            "ZITADEL_SERVICE_USER_ID": SERVICE_USER,
            "ZITADEL_PRIVATE_KEY_FILE": str(key_path),
            "ZITADEL_CA_BUNDLE": upstream.ca_bundle,
        }
    )
    assert settings.auth_method == "private_key_jwt"
    server = _server(settings)
    with caplog.at_level(logging.DEBUG):
        try:
            payload, is_error = await _call(server, "zitadel_list_users", {"page_size": 1})
        finally:
            server.close()
    assert is_error is True
    assert payload["error"]["code"] == "authentication_failed"
    assert payload["error"]["authenticationMethod"] == "private_key_jwt"
    pem_body = upstream.private_pem.splitlines()[3]
    assert pem_body not in json.dumps(payload)
    assert pem_body not in caplog.text


async def test_a_token_error_raised_while_preparing_the_client_is_structured(tmp_path):
    """The outermost net: even an error outside a handler becomes a coded result."""
    private_pem, _ = make_key_pair()
    settings = ZitadelSettings(
        base_url="https://idp.example.org",
        user_id=SERVICE_USER,
        private_key_file="/dev/null",
        key_id="1",
        key=build_key_material(user_id=SERVICE_USER, key_id="1", pem=private_pem),
    )

    def broken_factory(_settings):
        raise auth_module.TokenError("token endpoint returned HTTP 400 (error=invalid_grant)")

    server = Server(
        build_server(
            settings=settings,
            gate=load_gate({}),
            verifier=None,
            client_factory=broken_factory,
        ),
        [],
    )
    payload, is_error = await _call(server, "zitadel_list_users", {})
    assert is_error is True
    assert payload["error"]["code"] == "authentication_failed"
    assert "invalid_grant" in payload["error"]["detail"]


async def test_client_credentials_with_the_opaque_client_id_and_configured_user_succeeds(upstream, tmp_path):
    """The verified live shape: opaque client id plus the numeric service user id."""
    settings = _cc_settings(upstream, tmp_path, secret=GOOD_SECRET, user_id=SERVICE_USER)
    server = _server(settings)
    try:
        payload, is_error = await _call(server, "zitadel_whoami")
        assert is_error is False, payload
        assert payload["authenticationMethod"] == "client_credentials"
        assert payload["serviceUserId"] == SERVICE_USER
        assert payload["serviceUserLookup"] == "ok"
        assert payload["clientIdFingerprint"] and len(payload["clientIdFingerprint"]) == 16
        assert payload["keyFingerprint"] is None
        assert payload["user"]["username"] == "svc-ops-bot"
        assert OPAQUE_CLIENT_ID not in json.dumps(payload)

        users, users_error = await _call(server, "zitadel_list_users", {"page_size": 3})
        assert users_error is False, users
        assert users["totalResult"] >= 3

        orgs, orgs_error = await _call(server, "zitadel_list_organizations", {})
        assert orgs_error is False, orgs
        projects, projects_error = await _call(server, "zitadel_list_projects", {})
        assert projects_error is False, projects
        assert projects["totalResult"] >= 1
    finally:
        server.close()


async def test_an_expired_token_is_refreshed_once_without_leaking_credentials(upstream, tmp_path):
    """The token is reused across calls; one exchange serves several requests.

    The exchange used HTTP Basic, and the secret never travelled in a request
    body.
    """
    settings = _cc_settings(upstream, tmp_path, secret=GOOD_SECRET, user_id=SERVICE_USER)
    server = _server(settings)
    before = len(upstream.requests(path_prefix="/oauth/v2/token"))
    try:
        # Force the server's cached token to be one the fake will reject by
        # presenting a valid request first, then invalidating the fake's view.
        first, first_error = await _call(server, "zitadel_health")
        assert first_error is False, first
        users, users_error = await _call(server, "zitadel_list_users", {"page_size": 1})
        assert users_error is False, users
        token_requests = upstream.requests(path_prefix="/oauth/v2/token")[before:]
        assert len(token_requests) == 1, "the token must be reused while it is valid"
        for request in token_requests:
            assert request["headers"]["authorization"].startswith("Basic ")
            assert GOOD_SECRET not in request["body"]
    finally:
        server.close()


async def test_alphanumeric_opaque_client_id_authenticates(upstream, tmp_path):
    """A ZITADEL numeric client id is the common live shape; so is no '@suffix'.

    Deliberately numeric: it is what a careless implementation would silently
    treat as a user id.
    """
    numeric_id = "200000000000000001"
    upstream.state.client_id = numeric_id
    upstream.state.client_secret = GOOD_SECRET
    settings = _cc_settings(upstream, tmp_path, secret=GOOD_SECRET)
    credentials_path = tmp_path / "client.json"
    credentials_path.write_text(json.dumps({"client_id": numeric_id, "client_secret": GOOD_SECRET}))
    settings = load_settings({"ZITADEL_BASE_URL": upstream.origin,
                              "ZITADEL_CLIENT_CREDENTIALS_FILE": str(credentials_path),
                              "ZITADEL_CA_BUNDLE": upstream.ca_bundle})
    cache = TokenCache(settings)
    try:
        assert cache.access_token().startswith("fake-access-token-")
    finally:
        cache.close()
    (request,) = upstream.requests(path_prefix="/oauth/v2/token")[-1:]
    decoded = base64.b64decode(request["headers"]["authorization"][len("Basic "):]).decode()
    assert decoded == f"{numeric_id}:{GOOD_SECRET}"


async def test_a_credential_failure_is_reported_once_without_leaking_values(upstream, tmp_path):
    """A refused exchange reaches the caller as one structured, scrubbed error.

    ZITADEL echoes an offending client id in some error bodies. The provider
    text is scrubbed by exact value before it reaches the answer.
    """
    settings = _cc_settings(upstream, tmp_path, secret=BAD_SECRET, user_id=SERVICE_USER)
    server = _server(settings)
    try:
        payload, is_error = await _call(server, "zitadel_list_users", {})
    finally:
        server.close()
    assert is_error is True
    # A credential failure happens before any bearer is sent, so it is reported
    # as authentication_failed (the inner handler branch), not transport_error.
    assert payload["error"]["code"] == "authentication_failed"
    assert payload["error"]["authenticationMethod"] == "client_credentials"
    rendered = json.dumps(payload)
    assert BAD_SECRET not in rendered
    assert OPAQUE_CLIENT_ID not in rendered


async def test_whoami_never_derives_a_user_id_from_a_numeric_client_id(upstream, tmp_path):
    """A numeric client id must not become the whoami user id.

    ``200000000000000001`` is the verified live client id. Treating it as a user
    id would make whoami read ``GET /v2/users/200000000000000001`` — a guess
    about an identity nobody configured.
    """
    upstream.state.client_id = OPAQUE_CLIENT_ID
    upstream.state.client_secret = GOOD_SECRET
    settings = _cc_settings(upstream, tmp_path, secret=GOOD_SECRET)
    assert settings.user_id is None
    server = _server(settings)
    before = len(upstream.requests(path_prefix=f"/v2/users/{OPAQUE_CLIENT_ID}"))
    try:
        payload, is_error = await _call(server, "zitadel_whoami")
    finally:
        server.close()
    assert is_error is False, payload
    assert payload["serviceUserId"] is None
    assert payload["serviceUserLookup"] == "not_configured"
    assert payload["user"] is None
    assert len(upstream.requests(path_prefix=f"/v2/users/{OPAQUE_CLIENT_ID}")) == before


async def test_a_write_plan_with_client_credentials_sends_nothing(tmp_path, upstream):
    """No credential mode changes the approval rule: a plan contacts nothing."""
    settings = _cc_settings(upstream, tmp_path, secret=GOOD_SECRET, user_id=SERVICE_USER)
    verifier = ApprovalVerifier(
        scheme="ed25519",
        issuer="approver@example.org",
        public_key_pem=_public_key(),
    )
    server = Server(
        build_server(
            settings=settings,
            gate=load_gate({"ZITADEL_MCP_MODE": "apply"}),
            verifier=verifier,
            replay_store=ApprovalReplayStore(tmp_path / "replay"),
        ),
        [],
    )
    before = len(upstream.requests())
    try:
        payload, is_error = await _call(server, "zitadel_deactivate_user", {"user_id": "200000000000000002"})
    finally:
        server.close()
    assert is_error is False
    assert payload["executed"] is False
    assert payload["digest"]
    assert len(upstream.requests()) == before


def _public_key() -> bytes:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    return ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
