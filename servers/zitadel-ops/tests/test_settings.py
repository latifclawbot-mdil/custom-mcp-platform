"""Configuration is fail-closed, and the failure messages never leak key material."""

from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path

import pytest

from fake_zitadel import make_key_pair

from zitadel_ops.settings import (
    SettingsError,
    build_key_material,
    load_key_file,
    load_settings,
)


def _key_file(tmp_path: Path, *, user_id: str = "200000000000000001", key_id: str = "111", extra: dict | None = None, mode: int = 0o600) -> Path:
    private_pem, _ = make_key_pair(2048)
    payload = {"type": "serviceaccount", "keyId": key_id, "key": private_pem, "userId": user_id}
    payload.update(extra or {})
    path = tmp_path / "key.json"
    path.write_text(json.dumps(payload))
    path.chmod(mode)
    return path


def _env(path: Path, **overrides: str) -> dict[str, str]:
    env = {
        "ZITADEL_BASE_URL": "https://idp.example.org",
        "ZITADEL_SERVICE_USER_ID": "200000000000000001",
        "ZITADEL_PRIVATE_KEY_FILE": str(path),
    }
    env.update(overrides)
    return env


def test_valid_settings_resolve_and_repr_hides_the_key(tmp_path):
    settings = load_settings(_env(_key_file(tmp_path)))
    assert settings.api_origin == "https://idp.example.org"
    assert settings.token_url == "https://idp.example.org/oauth/v2/token"
    assert settings.assertion_audience == "https://idp.example.org"
    assert settings.key is not None
    assert len(settings.key.fingerprint) == 16
    text = repr(settings) + str(settings) + repr(settings.key)
    # The public half is printable by design; the private half must never be.
    assert "PRIVATE KEY" not in text
    assert settings.key.private_pem not in text


def test_a_project_id_is_not_an_assertion_audience_and_is_refused_by_name(tmp_path):
    """A project id in ``aud`` is not what ZITADEL documents; fail loudly.

    The assertion's audience is the issuing origin; a project audience reaches
    the access token through the ``urn:zitadel:iam:org:project:id:zitadel:aud``
    scope, which the server always requests.
    """
    with pytest.raises(SettingsError) as caught:
        load_settings(_env(_key_file(tmp_path), ZITADEL_PROJECT_ID="300000000000000001"))
    message = str(caught.value)
    assert "ZITADEL_PROJECT_ID" in message
    assert "urn:zitadel:iam:org:project:id:zitadel:aud" in message


@pytest.mark.parametrize(
    "overrides, needle",
    [
        ({"ZITADEL_BASE_URL": ""}, "ZITADEL_BASE_URL is required"),
        ({"ZITADEL_BASE_URL": "http://idp.example.org"}, "https"),
        ({"ZITADEL_BASE_URL": "https://idp.example.org/ui/console"}, "path"),
        ({"ZITADEL_BASE_URL": "https://idp.example.org?x=1"}, "query"),
        ({"ZITADEL_BASE_URL": "https://user:pw@idp.example.org"}, "credentials"),
        ({"ZITADEL_SERVICE_USER_ID": "abc"}, "numeric" if False else "digits"),
        ({"ZITADEL_SERVICE_USER_ID": ""}, "required"),
        ({"ZITADEL_PRIVATE_KEY_FILE": ""}, "file"),
        ({"ZITADEL_HTTP_TIMEOUT": "0"}, "positive"),
        ({"ZITADEL_MAX_PAGE_SIZE": "nope"}, "integer"),
    ],
)
def test_unsafe_settings_are_refused(tmp_path, overrides, needle):
    env = _env(_key_file(tmp_path), **overrides)
    with pytest.raises(SettingsError) as caught:
        load_settings(env)
    assert needle in str(caught.value)


def test_plaintext_base_url_is_refused_before_any_key_read(tmp_path):
    # The key path is deliberately bogus: the URL must be rejected first, so a
    # misconfigured deployment never even loads a key.
    with pytest.raises(SettingsError) as caught:
        load_settings({"ZITADEL_BASE_URL": "http://idp.example.org", "ZITADEL_SERVICE_USER_ID": "1", "ZITADEL_PRIVATE_KEY_FILE": "/nonexistent"})
    assert "https" in str(caught.value)


def test_group_readable_key_file_is_refused(tmp_path):
    path = _key_file(tmp_path, mode=0o640)
    with pytest.raises(SettingsError) as caught:
        load_settings(_env(path))
    assert "group or others" in str(caught.value)


def test_key_file_for_a_different_user_is_refused(tmp_path):
    path = _key_file(tmp_path, user_id="299999999999999999")
    with pytest.raises(SettingsError) as caught:
        load_settings(_env(path))
    assert "does not match" in str(caught.value)


def test_expired_key_is_refused(tmp_path):
    past = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    path = _key_file(tmp_path, extra={"expirationDate": past})
    with pytest.raises(SettingsError) as caught:
        load_settings(_env(path))
    assert "expired" in str(caught.value)


def test_future_expiry_is_accepted(tmp_path):
    future = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    settings = load_settings(_env(_key_file(tmp_path, extra={"expirationDate": future})))
    assert settings.key is not None


def test_non_serviceaccount_type_is_refused(tmp_path):
    path = _key_file(tmp_path, extra={"type": "application"})
    with pytest.raises(SettingsError) as caught:
        load_settings(_env(path))
    assert "serviceaccount" in str(caught.value)


def test_non_rsa_key_is_refused_without_echoing_it(tmp_path):
    from fake_zitadel import make_key_pair as _  # noqa: F401
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    pem = ed25519.Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    path = tmp_path / "key.json"
    path.write_text(json.dumps({"type": "serviceaccount", "keyId": "1", "key": pem, "userId": "200000000000000001"}))
    path.chmod(0o600)
    with pytest.raises(SettingsError) as caught:
        load_settings(_env(path))
    assert "RSA" in str(caught.value)
    assert "PRIVATE" not in str(caught.value)


def test_garbage_pem_reports_type_only(tmp_path):
    path = tmp_path / "key.json"
    path.write_text(json.dumps({"keyId": "1", "key": "not a pem", "userId": "200000000000000001"}))
    path.chmod(0o600)
    with pytest.raises(SettingsError) as caught:
        load_settings(_env(path))
    assert "not an unencrypted PEM" in str(caught.value)
    assert "not a pem" not in str(caught.value)


def test_key_file_env_value_is_not_accepted():
    with pytest.raises(SettingsError) as caught:
        load_settings({"ZITADEL_BASE_URL": "https://x.example", "ZITADEL_SERVICE_USER_ID": "1", "ZITADEL_PRIVATE_KEY_FILE": "  "})
    assert "file" in str(caught.value)


def test_key_material_derives_a_public_key(tmp_path):
    material = load_key_file(str(_key_file(tmp_path)))
    assert material.public_pem.startswith("-----BEGIN PUBLIC KEY-----")
    assert os.stat(_key_file(tmp_path)).st_mode & 0o077 == 0
    assert build_key_material(user_id="1", key_id="2", pem=material.private_pem).fingerprint == material.fingerprint
