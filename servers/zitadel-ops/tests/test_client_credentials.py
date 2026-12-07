"""Client-credentials authentication: exact provider request, caching, redaction.

The fake instance is the oracle here, not the client's own opinion of what it
sent: it verifies the HTTP Basic value, refuses the body form, requires the
ZITADEL API audience scope and serves real HTTPS. The Basic vector is the one
ZITADEL publishes for ``client_secret_basic``
(https://zitadel.com/docs/apis/openidoauth/authn-methods), so form-urlencoding
before base64 is checked against the provider's own example.
"""

from __future__ import annotations

import base64
import json
import logging
from pathlib import Path
from urllib.parse import parse_qs, quote

import pytest

from fake_zitadel import FakeZitadel

from zitadel_ops.auth import TokenCache, TokenError
from zitadel_ops.client import ZitadelClient
from zitadel_ops.operations import whoami
from zitadel_ops.settings import (
    ENV_AUTH_METHOD,
    ENV_CLIENT_CREDENTIALS_FILE,
    SettingsError,
    load_client_credentials,
    load_settings,
)

#: ZITADEL's documented example pair, chosen because both values need
#: form-urlencoding (``@`` and ``!``) — a client that base64s the raw pair
#: produces a different header and the fake rejects it.
CLIENT_ID = "78366401571920522@acme"
CLIENT_SECRET = "veryweaksecret!"
#: Computed from ZITADEL's normative formula ``base64(formUrlEncode(client_id)
#: + ":" + formUrlEncode(client_secret))`` (authn-methods, "Client Secret
#: Basic"). The *rendered* example header on that page decodes to
#: ``78366401571920522%40amce`` — ``@amce``, missing the ``c`` of ``@acme`` —
#: an editorial slip in the doc, not a different algorithm: the same formula
#: with the same pair yields the value below.
DOCUMENTED_BASIC = "Basic NzgzNjY0MDE1NzE5MjA1MjIlNDBhY21lOnZlcnl3ZWFrc2VjcmV0JTIx"
SCOPE = "openid urn:zitadel:iam:org:project:id:zitadel:aud"
SERVICE_USER = "200000000000000001"


@pytest.fixture(scope="module")
def upstream():
    fake = FakeZitadel(
        service_user_id=SERVICE_USER,
        key_id="123456789012345678",
        client_id=CLIENT_ID,
        client_secret=CLIENT_SECRET,
    )
    fake.start()
    try:
        yield fake
    finally:
        fake.stop()


@pytest.fixture(autouse=True)
def reset_fake(upstream):
    upstream.state.token_redirect = None
    upstream.state.reject_client_credentials = False
    upstream.state.token_validity = 3600.0
    yield
    upstream.state.token_redirect = None
    upstream.state.reject_client_credentials = False
    upstream.state.token_validity = 3600.0


def write_credentials(
    directory: Path,
    *,
    client_id: object = CLIENT_ID,
    client_secret: object = CLIENT_SECRET,
    mode: int = 0o600,
    extra: dict | None = None,
    raw: str | None = None,
) -> Path:
    path = directory / "provisioner-client.json"
    if raw is not None:
        path.write_text(raw)
    else:
        payload: dict[str, object] = {"client_id": client_id, "client_secret": client_secret}
        payload.update(extra or {})
        path.write_text(json.dumps(payload))
    path.chmod(mode)
    return path


def cc_settings(upstream, directory: Path, *, user_id: str | None = None, user_agent: str | None = None, **overrides: str):
    env = {
        "ZITADEL_BASE_URL": upstream.origin,
        ENV_AUTH_METHOD: "client_credentials",
        ENV_CLIENT_CREDENTIALS_FILE: str(write_credentials(directory)),
        "ZITADEL_CA_BUNDLE": upstream.ca_bundle,
    }
    if user_id is not None:
        env["ZITADEL_SERVICE_USER_ID"] = user_id
    if user_agent is not None:
        env["ZITADEL_USER_AGENT"] = user_agent
    env.update(overrides)
    return load_settings(env)


class _Clock:
    def __init__(self, now: float = 1_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def _token_requests(upstream: FakeZitadel, *, since: int = 0) -> list[dict]:
    return upstream.requests(path_prefix="/oauth/v2/token")[since:]


def test_token_request_is_exactly_client_credentials_with_basic_auth(upstream, tmp_path):
    settings = cc_settings(upstream, tmp_path)
    before = len(upstream.requests(path_prefix="/oauth/v2/token"))
    cache = TokenCache(settings)
    try:
        assert cache.access_token().startswith("fake-access-token-")
    finally:
        cache.close()

    (request,) = _token_requests(upstream, since=before)
    assert request["method"] == "POST"
    assert request["path"] == "/oauth/v2/token"
    assert request["headers"]["authorization"] == DOCUMENTED_BASIC
    assert request["headers"]["content-type"] == "application/x-www-form-urlencoded"
    assert request["headers"]["accept"] == "application/json"
    assert request["headers"]["user-agent"] == "zitadel-ops-mcp"

    form = parse_qs(request["body"])
    assert form == {"grant_type": ["client_credentials"], "scope": [SCOPE]}
    # The secret must never travel in a body that a proxy or a debug log can
    # record; client_secret_basic keeps it in one header.
    assert "client_secret" not in request["body"]
    assert "client_id" not in request["body"]
    assert CLIENT_SECRET not in request["body"]


def test_basic_value_is_form_urlencoded_before_base64(upstream, tmp_path):
    settings = cc_settings(upstream, tmp_path)
    before = len(upstream.requests(path_prefix="/oauth/v2/token"))
    cache = TokenCache(settings)
    try:
        cache.access_token()
    finally:
        cache.close()

    (request,) = _token_requests(upstream, since=before)
    header = request["headers"]["authorization"]
    decoded = base64.b64decode(header[len("Basic "):]).decode("ascii")
    assert decoded == f"{quote(CLIENT_ID, safe='')}:{quote(CLIENT_SECRET, safe='')}"
    assert decoded == "78366401571920522%40acme:veryweaksecret%21"
    assert decoded != f"{CLIENT_ID}:{CLIENT_SECRET}"


def test_token_is_cached_until_expiry_and_then_refreshed(upstream, tmp_path):
    settings = cc_settings(upstream, tmp_path)
    before = len(upstream.requests(path_prefix="/oauth/v2/token"))
    clock = _Clock()
    cache = TokenCache(settings, clock=clock)
    try:
        first = cache.access_token()
        assert cache.access_token() == first
        assert len(_token_requests(upstream, since=before)) == 1

        clock.now += 3601
        second = cache.access_token()
        assert second != first
        assert len(_token_requests(upstream, since=before)) == 2
    finally:
        cache.close()


def test_invalidate_forces_a_new_token(upstream, tmp_path):
    settings = cc_settings(upstream, tmp_path)
    before = len(upstream.requests(path_prefix="/oauth/v2/token"))
    cache = TokenCache(settings)
    try:
        first = cache.access_token()
        cache.invalidate()
        assert cache.access_token() != first
        assert len(_token_requests(upstream, since=before)) == 2
    finally:
        cache.close()


def test_token_redirect_is_not_followed(upstream, tmp_path):
    upstream.state.token_redirect = "https://evil.example/steal"
    settings = cc_settings(upstream, tmp_path)
    before = len(upstream.requests(path_prefix="/oauth/v2/token"))
    cache = TokenCache(settings)
    try:
        with pytest.raises(TokenError) as caught:
            cache.access_token()
    finally:
        cache.close()
    assert "redirect" in str(caught.value)
    assert len(_token_requests(upstream, since=before)) == 1


def test_refused_credentials_do_not_echo_the_secret(upstream, tmp_path, caplog):
    upstream.state.reject_client_credentials = True
    settings = cc_settings(upstream, tmp_path)
    cache = TokenCache(settings)
    try:
        with caplog.at_level(logging.DEBUG):
            with pytest.raises(TokenError) as caught:
                cache.access_token()
    finally:
        cache.close()
    message = str(caught.value)
    assert "401" in message and "invalid_client" in message
    assert CLIENT_SECRET not in message
    assert CLIENT_SECRET not in caplog.text


def test_credentials_are_redacted_from_every_repr(upstream, tmp_path):
    settings = cc_settings(upstream, tmp_path)
    credentials = settings.client_credentials
    assert credentials is not None
    cache = TokenCache(settings)
    try:
        surfaces = [repr(settings), str(settings), repr(credentials), str(credentials), repr(cache)]
    finally:
        cache.close()
    for surface in surfaces:
        assert CLIENT_SECRET not in surface
        assert CLIENT_ID not in surface
    assert len(credentials.fingerprint) == 16


def test_whoami_without_a_service_user_id_is_truthful(upstream, tmp_path):
    settings = cc_settings(upstream, tmp_path)
    assert settings.user_id is None
    client = ZitadelClient(settings)
    before = len(upstream.requests(path_prefix="/v2/users/"))
    try:
        payload = whoami(client, {}).payload
    finally:
        client.close()
    assert payload["authenticationMethod"] == "client_credentials"
    assert payload["serviceUserId"] is None
    assert payload["serviceUserLookup"] == "not_configured"
    assert payload["user"] is None
    assert payload["keyFingerprint"] is None
    assert len(payload["clientIdFingerprint"]) == 16
    assert payload["tokenScopes"] == ["openid", "urn:zitadel:iam:org:project:id:zitadel:aud"]
    # No guess: with no configured user id it must not GET /v2/users/{client_id}.
    assert len(upstream.requests(path_prefix="/v2/users/")) == before
    rendered = json.dumps(payload)
    assert CLIENT_SECRET not in rendered
    assert CLIENT_ID not in rendered


def test_whoami_with_a_service_user_id_reads_that_user(upstream, tmp_path):
    settings = cc_settings(upstream, tmp_path, user_id=SERVICE_USER)
    client = ZitadelClient(settings)
    try:
        payload = whoami(client, {}).payload
    finally:
        client.close()
    assert payload["serviceUserId"] == SERVICE_USER
    assert payload["serviceUserLookup"] == "ok"
    assert payload["user"]["username"] == "svc-ops-bot"
    assert payload["authenticationMethod"] == "client_credentials"


def test_configured_user_agent_is_used_for_token_and_api_requests(upstream, tmp_path):
    agent = "Zitadel-Provisioner/1.0 (+ops; integration)"
    settings = cc_settings(upstream, tmp_path, user_agent=agent)
    client = ZitadelClient(settings)
    before_tokens = len(upstream.requests(path_prefix="/oauth/v2/token"))
    before_api = len(upstream.non_token_requests())
    try:
        client.request("GET", "/v2/settings", operation="probe")
    finally:
        client.close()
    (token_request,) = _token_requests(upstream, since=before_tokens)
    assert token_request["headers"]["user-agent"] == agent
    (api_request,) = upstream.non_token_requests()[before_api:]
    assert api_request["headers"]["user-agent"] == agent


def test_client_credentials_never_honours_env_proxies(upstream, tmp_path, monkeypatch):
    """An env-configured proxy would receive the Basic header and the token."""
    monkeypatch.setenv("HTTPS_PROXY", "http://attacker.example:3128")
    settings = cc_settings(upstream, tmp_path)
    before = len(upstream.requests(path_prefix="/oauth/v2/token"))
    cache = TokenCache(settings)
    try:
        assert cache._http.trust_env is False
        assert cache.access_token().startswith("fake-access-token-")
    finally:
        cache.close()
    # It reached the real instance directly, not the proxy from the environment.
    assert len(upstream.requests(path_prefix="/oauth/v2/token")) == before + 1


def test_wrong_credentials_fail_without_leaking_them(tmp_path):
    fake = FakeZitadel(
        service_user_id=SERVICE_USER,
        key_id="1",
        client_id=CLIENT_ID,
        client_secret="a-different-secret",
    )
    fake.start()
    try:
        settings = cc_settings(fake, tmp_path)
        cache = TokenCache(settings)
        try:
            with pytest.raises(TokenError) as caught:
                cache.access_token()
        finally:
            cache.close()
        assert "invalid_client" in str(caught.value)
        assert CLIENT_SECRET not in str(caught.value)
    finally:
        fake.stop()


# -- configuration: fail closed, never echo --------------------------------


def test_group_readable_credentials_file_is_refused(tmp_path):
    path = write_credentials(tmp_path, mode=0o640)
    with pytest.raises(SettingsError) as caught:
        load_client_credentials(str(path))
    assert "group or others" in str(caught.value)
    assert CLIENT_SECRET not in str(caught.value)


def test_malformed_credentials_json_is_refused_without_echoing_it(tmp_path):
    path = write_credentials(tmp_path, raw='{"client_id": "x", "client_secret": "' + CLIENT_SECRET + '"')
    with pytest.raises(SettingsError) as caught:
        load_client_credentials(str(path))
    assert "not JSON" in str(caught.value)
    assert CLIENT_SECRET not in str(caught.value)


@pytest.mark.parametrize(
    "payload, needle",
    [
        ({}, "client_id"),
        ({"client_id": CLIENT_ID}, "client_secret"),
        ({"client_secret": CLIENT_SECRET}, "client_id"),
        ({"client_id": "", "client_secret": CLIENT_SECRET}, "client_id"),
        ({"client_id": CLIENT_ID, "client_secret": "   "}, "client_secret"),
        ({"client_id": 123, "client_secret": CLIENT_SECRET}, "client_id"),
        ([CLIENT_ID, CLIENT_SECRET], "JSON object"),
    ],
)
def test_incomplete_credentials_files_are_refused(tmp_path, payload, needle):
    path = write_credentials(tmp_path, raw=json.dumps(payload))
    with pytest.raises(SettingsError) as caught:
        load_client_credentials(str(path))
    assert needle in str(caught.value)
    assert CLIENT_SECRET not in str(caught.value)


def test_credentials_file_accepts_camel_case_aliases(tmp_path):
    path = write_credentials(tmp_path, raw=json.dumps({"clientId": CLIENT_ID, "clientSecret": CLIENT_SECRET}))
    credentials = load_client_credentials(str(path))
    assert credentials.client_id == CLIENT_ID
    assert credentials.client_secret == CLIENT_SECRET


def test_conflicting_alias_spellings_are_refused(tmp_path):
    path = write_credentials(
        tmp_path,
        raw=json.dumps({"client_id": CLIENT_ID, "clientId": "other", "client_secret": CLIENT_SECRET}),
    )
    with pytest.raises(SettingsError) as caught:
        load_client_credentials(str(path))
    assert "conflict" in str(caught.value).lower()


def test_control_characters_in_credentials_are_refused(tmp_path):
    path = write_credentials(tmp_path, client_id="id\nInjected: x")
    with pytest.raises(SettingsError) as caught:
        load_client_credentials(str(path))
    assert "control" in str(caught.value).lower()


@pytest.mark.parametrize(
    "value, needle",
    [
        (f" {CLIENT_SECRET}", "whitespace"),
        (f"{CLIENT_SECRET}\n", "whitespace"),
        ("x" * 5000, "longer than"),
        (f"{CLIENT_SECRET}\x00", "control"),
    ],
)
def test_a_rejected_secret_value_is_never_echoed(tmp_path, value, needle):
    """Every rejection path must describe the problem without the value."""
    path = write_credentials(tmp_path, raw=json.dumps({"client_id": CLIENT_ID, "client_secret": value}))
    with pytest.raises(SettingsError) as caught:
        load_client_credentials(str(path))
    message = str(caught.value)
    assert needle in message
    assert value.strip("\x00\n").strip() not in message
    assert CLIENT_SECRET not in message


def test_credentials_file_alone_selects_client_credentials(tmp_path):
    """The credential file determines the method, so RSA deployments keep working."""
    settings = load_settings(
        {"ZITADEL_BASE_URL": "https://idp.example.org", ENV_CLIENT_CREDENTIALS_FILE: str(write_credentials(tmp_path))}
    )
    assert settings.auth_method == "client_credentials"
    assert settings.key is None
    assert settings.private_key_file is None


def test_private_key_file_alone_still_selects_private_key_jwt(tmp_path):
    from fake_zitadel import make_key_pair

    private_pem, _ = make_key_pair()
    path = tmp_path / "key.json"
    path.write_text(json.dumps({"keyId": "1", "key": private_pem, "userId": SERVICE_USER}))
    path.chmod(0o600)
    settings = load_settings(
        {
            "ZITADEL_BASE_URL": "https://idp.example.org",
            "ZITADEL_SERVICE_USER_ID": SERVICE_USER,
            "ZITADEL_PRIVATE_KEY_FILE": str(path),
        }
    )
    assert settings.auth_method == "private_key_jwt"
    assert settings.client_credentials is None
    assert settings.user_agent == "zitadel-ops-mcp"


def test_client_credentials_without_a_file_is_refused(tmp_path):
    env = {"ZITADEL_BASE_URL": "https://idp.example.org", ENV_AUTH_METHOD: "client_credentials"}
    with pytest.raises(SettingsError) as caught:
        load_settings(env)
    assert ENV_CLIENT_CREDENTIALS_FILE in str(caught.value)


def test_client_credentials_refuses_a_private_key_file(tmp_path):
    env = {
        "ZITADEL_BASE_URL": "https://idp.example.org",
        ENV_AUTH_METHOD: "client_credentials",
        ENV_CLIENT_CREDENTIALS_FILE: str(write_credentials(tmp_path)),
        "ZITADEL_PRIVATE_KEY_FILE": str(tmp_path / "unused.json"),
    }
    with pytest.raises(SettingsError) as caught:
        load_settings(env)
    assert "alternatives" in str(caught.value)


def test_both_credential_files_are_refused_without_the_method_variable(tmp_path):
    env = {
        "ZITADEL_BASE_URL": "https://idp.example.org",
        "ZITADEL_SERVICE_USER_ID": SERVICE_USER,
        "ZITADEL_PRIVATE_KEY_FILE": str(tmp_path / "unused.json"),
        ENV_CLIENT_CREDENTIALS_FILE: str(write_credentials(tmp_path)),
    }
    with pytest.raises(SettingsError) as caught:
        load_settings(env)
    assert "alternatives" in str(caught.value)


def test_private_key_jwt_refuses_a_client_credentials_file(tmp_path):
    env = {
        "ZITADEL_BASE_URL": "https://idp.example.org",
        "ZITADEL_SERVICE_USER_ID": SERVICE_USER,
        "ZITADEL_PRIVATE_KEY_FILE": str(tmp_path / "unused.json"),
        ENV_AUTH_METHOD: "private_key_jwt",
        ENV_CLIENT_CREDENTIALS_FILE: str(write_credentials(tmp_path)),
    }
    with pytest.raises(SettingsError) as caught:
        load_settings(env)
    assert "both set" in str(caught.value)


def test_unknown_authentication_method_is_refused(tmp_path):
    env = {
        "ZITADEL_BASE_URL": "https://idp.example.org",
        ENV_AUTH_METHOD: "password",
        ENV_CLIENT_CREDENTIALS_FILE: str(write_credentials(tmp_path)),
    }
    with pytest.raises(SettingsError) as caught:
        load_settings(env)
    assert ENV_AUTH_METHOD in str(caught.value)


@pytest.mark.parametrize(
    "method, variable",
    [
        ("client_credentials", ENV_CLIENT_CREDENTIALS_FILE),
        ("private_key_jwt", "ZITADEL_PRIVATE_KEY_FILE"),
    ],
)
def test_an_explicit_method_requires_its_own_credential_file(method, variable):
    """Selecting a method must not silently fall back to the other one."""
    with pytest.raises(SettingsError) as caught:
        load_settings({"ZITADEL_BASE_URL": "https://idp.example.org", ENV_AUTH_METHOD: method})
    assert variable in str(caught.value)


def test_service_user_id_is_optional_but_validated_when_present(tmp_path):
    base = {
        "ZITADEL_BASE_URL": "https://idp.example.org",
        ENV_AUTH_METHOD: "client_credentials",
        ENV_CLIENT_CREDENTIALS_FILE: str(write_credentials(tmp_path)),
    }
    assert load_settings(base).user_id is None
    assert load_settings({**base, "ZITADEL_SERVICE_USER_ID": SERVICE_USER}).user_id == SERVICE_USER
    with pytest.raises(SettingsError) as caught:
        load_settings({**base, "ZITADEL_SERVICE_USER_ID": CLIENT_ID})
    assert "digits" in str(caught.value)


def test_user_agent_with_a_newline_is_refused(tmp_path):
    env = {
        "ZITADEL_BASE_URL": "https://idp.example.org",
        ENV_AUTH_METHOD: "client_credentials",
        ENV_CLIENT_CREDENTIALS_FILE: str(write_credentials(tmp_path)),
        "ZITADEL_USER_AGENT": "ok\r\nX-Injected: yes",
    }
    with pytest.raises(SettingsError) as caught:
        load_settings(env)
    assert "ZITADEL_USER_AGENT" in str(caught.value)
