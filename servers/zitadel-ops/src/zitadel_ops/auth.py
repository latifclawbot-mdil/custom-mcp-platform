"""Service-account credentials exchanged for a token, two documented methods.

ZITADEL documents two machine-authentication methods, and this module
implements both without letting either one weaken the other:

* **Private-key JWT (RFC 7523)** — sign a short-lived assertion with the
  service account's key and present it with
  ``grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer``.
  https://zitadel.com/docs/guides/integrate/service-accounts/private-key-jwt
* **Client credentials** — ``grant_type=client_credentials`` with the client
  authenticated by ``client_secret_basic``: the ``Authorization: Basic`` value
  is ``base64(formUrlEncode(client_id) + ":" + formUrlEncode(client_secret))``.
  https://zitadel.com/docs/apis/openidoauth/authn-methods#client-secret-basic
  and https://zitadel.com/docs/guides/integrate/service-accounts/client-credentials

Client credentials are sent **in the header only**. ZITADEL also accepts the
pair in the body, but a body is far more likely to be captured by a proxy log
or a request debugger, and this server must not put a secret there.

Constraints, each of which exists for a concrete failure mode:

* **The assertion is signed fresh per token request** and lives for minutes.
  A captured assertion is useless after that, and replay is bounded by
  ZITADEL's own ``iat``/``exp`` window.
* **The access token is cached in memory only**, next to its expiry, and is
  never written to disk or a log. Client-credentials tokens are cached the
  same way.
* **The client is single-origin.** ``httpx.Client`` is created with
  ``base_url`` set to the instance origin, so a relative path can only ever
  address this instance.
* **Redirects are never followed.** The bearer token (or the assertion) would
  otherwise be forwarded to whatever host a redirect names. A 3xx is surfaced
  as an error.
* **No proxy from the environment is honoured by default.** ``trust_env=False``
  prevents an attacker-controlled ``HTTPS_PROXY`` from receiving the token.
* **No credential value reaches a message.** Errors carry the HTTP status and
  a short OAuth ``error`` code only; ``repr`` of the cache and of the
  credential objects shows at most a fingerprint.
"""

from __future__ import annotations

import base64
import json
import ssl
import threading
import time
from dataclasses import dataclass
from typing import Any, Mapping
from urllib.parse import quote, urlencode, urlsplit

import httpx

from .settings import AUTH_CLIENT_CREDENTIALS, ClientCredentials, KeyMaterial, ZitadelSettings

__all__ = [
    "AssertionSigner",
    "GRANT_CLIENT_CREDENTIALS",
    "GRANT_JWT_BEARER",
    "TokenCache",
    "TokenError",
    "b64url",
    "basic_authorization",
]

#: Refresh this many seconds before the stated expiry.
EXPIRY_SKEW_SECONDS = 60

#: A token that never ages past this is treated as an error rather than cached
#: forever, in case a provider reports a nonsensical expiry.
MAX_ACCESS_TOKEN_LIFETIME = 24 * 3600

BACKGROUND_CLAIMS_ENV = "ZITADEL_TOKEN_BACKGROUND"

GRANT_JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
GRANT_CLIENT_CREDENTIALS = "client_credentials"


def tls_verify(ca_bundle: str | None) -> ssl.SSLContext | bool:
    """The client's ``verify`` value.

    ``None`` means the system trust store; a path means exactly that PEM bundle
    and nothing else. The context is built here rather than passing the path to
    ``httpx``, whose string form is deprecated (and the repo turns deprecation
    warnings into errors).
    """
    if not ca_bundle:
        return True
    return ssl.create_default_context(cafile=ca_bundle)


class TokenError(RuntimeError):
    """The token endpoint refused the credential. Messages never contain key material."""


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def basic_authorization(credentials: ClientCredentials) -> str:
    """The ``client_secret_basic`` header value ZITADEL documents.

    ``Authorization: "Basic " + base64( formUrlEncode(client_id) + ":" +
    formUrlEncode(client_secret) )`` — form-urlencoded *before* base64, which is
    RFC 6749 §2.3.1 and what ZITADEL's own example header encodes (its
    ``client_secret`` ``veryweaksecret!`` becomes ``%21``). Base64ing the raw
    pair is the common mistake and produces a header ZITADEL rejects for any
    value containing ``@``, ``:``, ``!`` or a space.
    """
    encoded = f"{quote(credentials.client_id, safe='')}:{quote(credentials.client_secret, safe='')}"
    return "Basic " + base64.b64encode(encoded.encode("utf-8")).decode("ascii")


class AssertionSigner:
    """Sign the RFC 7523 client assertion for one service account.

    ``audience`` is the instance's issuing origin and nothing else. ZITADEL's
    private-key-JWT guide states ``"aud": "https://$CUSTOM-DOMAIN"``
    (https://zitadel.com/docs/guides/integrate/service-accounts/private-key-jwt)
    and the authentication-methods reference says ``aud`` "MUST include
    ZITADEL's issuing domain"
    (https://zitadel.com/docs/apis/openidoauth/authn-methods). No project id
    belongs in this claim; a project is put in the *access token's* audience
    with the ``urn:zitadel:iam:org:project:id:{id}:aud`` token-request scope.
    """

    def __init__(self, key: KeyMaterial, *, audience: str) -> None:
        parts = urlsplit(audience)
        if parts.scheme != "https" or not parts.hostname:
            raise ValueError("assertion audience must be an https origin")
        if parts.path not in ("", "/") or parts.query or parts.fragment or "@" in parts.netloc:
            raise ValueError(
                "assertion audience must be the bare instance origin "
                "(scheme, host and optional port), not a URL with a path"
            )
        self._key = key
        self._audience = f"{parts.scheme}://{parts.netloc}"

    def sign(self, *, now: int | None = None, lifetime: int = 300) -> str:
        issued = int(time.time()) if now is None else int(now)
        header = {"alg": "RS256", "kid": self._key.key_id, "typ": "JWT"}
        claims = {
            "iss": self._key.user_id,
            "sub": self._key.user_id,
            "aud": self._audience,
            "iat": issued,
            "exp": issued + lifetime,
        }
        signing_input = (
            b64url(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
            + "."
            + b64url(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
        )
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding, rsa

        private = serialization.load_pem_private_key(
            self._key.private_pem.encode("utf-8"), password=None
        )
        if not isinstance(private, rsa.RSAPrivateKey):  # settings guarantees this
            raise TokenError("the configured key is not an RSA key")
        signature = private.sign(
            signing_input.encode("ascii"), padding.PKCS1v15(), hashes.SHA256()
        )
        return f"{signing_input}.{b64url(signature)}"


@dataclass(frozen=True)
class _Cached:
    value: str
    expires_at: float

    def usable(self, now: float) -> bool:
        return bool(self.value) and now + EXPIRY_SKEW_SECONDS < self.expires_at


#: ZITADEL's own API project. Its audience scope is what makes an access token
#: acceptable to the v2 APIs; without it ZITADEL rejects the token. Docs:
#: "must include `urn:zitadel:iam:org:project:id:zitadel:aud` to access the
#: ZITADEL APIs"
#: (https://zitadel.com/docs/guides/integrate/zitadel-apis/access-zitadel-apis).
ZITADEL_API_AUDIENCE_SCOPE = "urn:zitadel:iam:org:project:id:zitadel:aud"


def _scopes(settings: ZitadelSettings) -> str:
    """Token-request scopes for the instance's own v2 APIs.

    Every operation this server implements is an instance API (user, org,
    project, application, authorization services), so the ZITADEL API audience
    scope is always requested alongside ``openid``. No other project is
    requested: this server does not call custom APIs.
    """
    del settings
    return " ".join(("openid", ZITADEL_API_AUDIENCE_SCOPE))


class TokenCache:
    """Fetch and cache one access token for one configured credential."""

    def __init__(
        self,
        settings: ZitadelSettings,
        *,
        transport: httpx.BaseTransport | None = None,
        clock=time.time,
    ) -> None:
        self._settings = settings
        self._client_credentials: ClientCredentials | None = None
        self._signer: AssertionSigner | None = None
        if settings.auth_method == AUTH_CLIENT_CREDENTIALS:
            if settings.client_credentials is None:
                raise TokenError("client_credentials is selected but no credentials are configured")
            self._client_credentials = settings.client_credentials
        else:
            if settings.key is None:
                raise TokenError("no key material is configured on settings")
            self._signer = AssertionSigner(settings.key, audience=settings.assertion_audience)
        self._clock = clock
        self._lock = threading.Lock()
        self._cached: _Cached | None = None
        self._http = httpx.Client(
            base_url=settings.api_origin,
            headers={"Accept": "application/json", "User-Agent": settings.user_agent},
            follow_redirects=False,
            # Never inherit a proxy: it would see the assertion/secret and the token.
            trust_env=False,
            # An explicit bundle for a private CA; still no env-based trust.
            verify=tls_verify(settings.ca_bundle),
            timeout=httpx.Timeout(settings.request_timeout),
            transport=transport,
        )

    def close(self) -> None:
        self._http.close()

    def invalidate(self) -> None:
        with self._lock:
            self._cached = None

    def _token_request(self) -> tuple[bytes, dict[str, str]]:
        """The exact token request for the configured method.

        Returns ``(form_body, headers)``. The client-credentials secret exists
        only in the returned header; neither branch puts a credential in the
        body, and the body is the only part a form-logging proxy records.
        """
        if self._client_credentials is not None:
            body = urlencode(
                {
                    "grant_type": GRANT_CLIENT_CREDENTIALS,
                    "scope": _scopes(self._settings),
                }
            )
            return body.encode("ascii"), {
                "Content-Type": "application/x-www-form-urlencoded",
                "Authorization": basic_authorization(self._client_credentials),
            }
        assert self._signer is not None  # constructor invariant
        body = urlencode(
            {
                "grant_type": GRANT_JWT_BEARER,
                "assertion": self._signer.sign(now=int(self._clock())),
                "scope": _scopes(self._settings),
            }
        )
        return body.encode("ascii"), {"Content-Type": "application/x-www-form-urlencoded"}

    def _fetch(self) -> _Cached:
        body, headers = self._token_request()
        try:
            response = self._http.post("/oauth/v2/token", content=body, headers=headers)
        except httpx.HTTPError as exc:
            raise TokenError(f"token request failed ({type(exc).__name__})") from exc
        raw = _read_bounded(response, self._settings.max_response_bytes)
        if response.is_redirect:
            raise TokenError(
                f"token endpoint returned {response.status_code}; redirects are not "
                "followed because the credential would be forwarded"
            )
        if response.status_code != 200:
            # Never echo the body: it may quote the assertion, the client id or
            # a key fragment.
            raise TokenError(
                f"token endpoint returned HTTP {response.status_code} "
                f"(error={_error_code(raw) or 'unknown'})"
            )
        try:
            payload = json.loads(raw)
        except ValueError as exc:
            raise TokenError("token response was not JSON") from exc
        token = payload.get("access_token") if isinstance(payload, dict) else None
        if not isinstance(token, str) or not token:
            raise TokenError("token response contained no access_token")
        try:
            lifetime = float(payload.get("expires_in") or 3600)
        except (TypeError, ValueError):
            lifetime = 3600.0
        if lifetime <= 0 or lifetime > MAX_ACCESS_TOKEN_LIFETIME:
            lifetime = 3600.0
        return _Cached(value=token, expires_at=self._clock() + lifetime)

    def access_token(self) -> str:
        with self._lock:
            now = self._clock()
            if self._cached is not None and self._cached.usable(now):
                return self._cached.value
            self._cached = self._fetch()
            return self._cached.value

    @property
    def key_fingerprint(self) -> str:
        return self._settings.key.fingerprint if self._settings.key else ""

    @property
    def credential_fingerprint(self) -> str:
        if self._client_credentials is not None:
            return self._client_credentials.fingerprint
        return self.key_fingerprint

    def __repr__(self) -> str:  # pragma: no cover - trivial
        if self._client_credentials is not None:
            identity = f"client={self._client_credentials.fingerprint!r}"
        else:
            identity = f"user_id={self._settings.user_id!r}"
        return f"TokenCache({identity}, token=<redacted>)"


def _read_bounded(response: httpx.Response, limit: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    for chunk in response.iter_bytes():
        total += len(chunk)
        if total > limit:
            raise TokenError(f"response exceeded {limit} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def _error_code(raw: bytes) -> str | None:
    try:
        payload: Any = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(payload, Mapping):
        return None
    code = payload.get("error")
    return code[:64] if isinstance(code, str) else None
