"""The JWT assertion and token cache: real RSA signatures, verified independently.

These tests do not trust ``TokenCache``'s opinion of the assertion it made: the
token tests in ``test_server_http.py`` run against a fake that verifies the
signature. Here the assertion is verified against ``b"".join()`` of a fresh
public-key check so a wrong claim or a wrong key fails here too.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from fake_zitadel import make_key_pair

from zitadel_ops.auth import AssertionSigner, TokenCache, TokenError, b64url
from zitadel_ops.settings import build_key_material, ZitadelSettings


@pytest.fixture(scope="module")
def key():
    private_pem, public_pem = make_key_pair()
    return build_key_material(user_id="200000000000000001", key_id="42", pem=private_pem), public_pem


def _decode(assertion: str) -> tuple[dict, dict, bytes]:
    header_b64, claims_b64, sig_b64 = assertion.split(".")

    def b64d(part: str) -> bytes:
        import base64

        return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))

    return json.loads(b64d(header_b64)), json.loads(b64d(claims_b64)), b64d(sig_b64)


def test_assertion_carries_the_rfc7523_claims(key):
    material, public_pem = key
    assertion = AssertionSigner(material, audience="https://idp.example.org").sign(now=1_000_000, lifetime=300)
    header, claims, signature = _decode(assertion)
    assert header == {"alg": "RS256", "kid": "42", "typ": "JWT"}
    assert claims == {
        "iss": "200000000000000001",
        "sub": "200000000000000001",
        "aud": "https://idp.example.org",
        "iat": 1_000_000,
        "exp": 1_000_300,
    }
    signing_input = assertion.rsplit(".", 1)[0].encode()
    serialization.load_pem_public_key(public_pem.encode()).verify(
        signature, signing_input, padding.PKCS1v15(), hashes.SHA256()
    )


def test_assertion_audience_ignores_a_trailing_slash(key):
    material, _ = key
    assertion = AssertionSigner(material, audience="https://idp.example.org/").sign()
    _, claims, _ = _decode(assertion)
    assert claims["aud"] == "https://idp.example.org"


def test_assertion_audience_keeps_an_explicit_port(key):
    material, _ = key
    assertion = AssertionSigner(material, audience="https://idp.example.org:8443/").sign()
    _, claims, _ = _decode(assertion)
    assert claims["aud"] == "https://idp.example.org:8443"


@pytest.mark.parametrize(
    "audience",
    [
        "https://idp.example.org/oauth/v2/token",
        "https://idp.example.org?x=1",
        "https://user:pw@idp.example.org",
        "300000000000000001",
    ],
)
def test_assertion_audience_must_be_the_bare_instance_origin(key, audience):
    material, _ = key
    with pytest.raises(ValueError):
        AssertionSigner(material, audience=audience)


def test_assertion_audience_must_be_https(key):
    material, _ = key
    with pytest.raises(ValueError):
        AssertionSigner(material, audience="http://idp.example.org")


def test_assertion_is_different_every_second(key):
    material, _ = key
    signer = AssertionSigner(material, audience="https://idp.example.org")
    assert signer.sign(now=10) != signer.sign(now=11)


def _settings(material) -> ZitadelSettings:
    return ZitadelSettings(
        base_url="https://idp.example.org",
        user_id="200000000000000001",
        private_key_file="/dev/null",
        key_id="42",
        key=material,
    )


class _Clock:
    def __init__(self, now: float = 1_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def test_token_is_fetched_once_and_cached(key):
    material, _ = key
    calls: list[httpx.Request] = []

    def transport(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"access_token": "tok-1", "expires_in": 3600})

    clock = _Clock()
    cache = TokenCache(_settings(material), transport=httpx.MockTransport(transport), clock=clock)
    assert cache.access_token() == "tok-1"
    assert cache.access_token() == "tok-1"
    assert len(calls) == 1
    request = calls[0]
    assert str(request.url) == "https://idp.example.org/oauth/v2/token"
    body = request.content.decode()
    assert "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer" in body
    assert "assertion=" in body
    # openid plus the ZITADEL API audience scope: without the latter the v2
    # APIs reject the token (zitadel.com/docs/guides/integrate/zitadel-apis/access-zitadel-apis).
    assert "scope=openid+urn%3Azitadel%3Aiam%3Aorg%3Aproject%3Aid%3Azitadel%3Aaud" in body
    assert "tok-1" not in repr(cache)


def test_token_is_refreshed_before_expiry(key):
    material, _ = key
    tokens = iter(["tok-1", "tok-2"])
    clock = _Clock()

    def transport(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"access_token": next(tokens), "expires_in": 120})

    cache = TokenCache(_settings(material), transport=httpx.MockTransport(transport), clock=clock)
    assert cache.access_token() == "tok-1"
    clock.now += 61  # inside the 60s skew window
    assert cache.access_token() == "tok-2"


def test_invalidate_forces_a_new_token(key):
    material, _ = key
    tokens = iter(["tok-1", "tok-2"])

    def transport(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"access_token": next(tokens), "expires_in": 3600})

    cache = TokenCache(_settings(material), transport=httpx.MockTransport(transport))
    assert cache.access_token() == "tok-1"
    cache.invalidate()
    assert cache.access_token() == "tok-2"


def test_redirect_on_token_endpoint_is_refused(key):
    material, _ = key

    def transport(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://evil.example/steal"})

    cache = TokenCache(_settings(material), transport=httpx.MockTransport(transport))
    with pytest.raises(TokenError) as caught:
        cache.access_token()
    assert "redirect" in str(caught.value)


def test_token_error_body_is_not_echoed(key):
    material, _ = key

    def transport(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"error": "invalid_grant", "error_description": "key abc def leaked"})

    cache = TokenCache(_settings(material), transport=httpx.MockTransport(transport))
    with pytest.raises(TokenError) as caught:
        cache.access_token()
    message = str(caught.value)
    assert "invalid_grant" in message and "400" in message
    assert "key abc def leaked" not in message


def test_token_response_without_access_token_fails(key):
    material, _ = key
    cache = TokenCache(
        _settings(material),
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json={"token_type": "Bearer"})),
    )
    with pytest.raises(TokenError):
        cache.access_token()


def test_token_cache_never_honours_env_proxies(key, monkeypatch):
    material, _ = key
    monkeypatch.setenv("HTTPS_PROXY", "http://attacker.example:3128")
    cache = TokenCache(_settings(material), transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"access_token": "x"})))
    # trust_env=False is the property under test; reach into the client because
    # there is no other way to prove it before a request is made.
    assert cache._http.trust_env is False
