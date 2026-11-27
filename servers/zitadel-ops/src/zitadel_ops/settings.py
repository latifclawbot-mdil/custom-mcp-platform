"""Runtime configuration for the ZITADEL ops MCP server.

Resolved once at startup, immutable afterwards. The constraints encode the
deployment rules this server exists to honour:

* The instance URL is the **only** URL the server will ever contact. Every
  request path is built from :attr:`Settings.api_root`, which has no
  user-controlled component, so there is no "generic URL" tool to abuse.
* That URL must be ``https://``. The service-account private key is signed
  into an assertion; over plaintext both the assertion and the access token
  would travel in the clear, so a non-HTTPS base is a startup error.
* The private key comes from a file, never an environment value, and a
  group/world-readable key file is a startup error. A wrong key produces a
  fingerprint so the operator can compare it without the key entering a log.
* There is no field for the instance's admin password, so no code path can
  read one.
"""

from __future__ import annotations

import hashlib
import json
import os
import urllib.parse
from dataclasses import dataclass, field
from typing import Mapping

__all__ = [
    "DEFAULT_TIMEOUT",
    "ENV_BASE_URL",
    "ENV_CA_BUNDLE",
    "ENV_KEY_FILE",
    "ENV_MAX_PAGE_SIZE",
    "ENV_PRIVATE_KEY_FILE",
    "ENV_PROJECT_ID",
    "ENV_TIMEOUT",
    "ENV_USER_ID",
    "MAX_RESPONSE_BYTES",
    "ZitadelSettings",
    "SettingsError",
    "load_key_file",
    "load_settings",
]

ENV_BASE_URL = "ZITADEL_BASE_URL"
ENV_USER_ID = "ZITADEL_SERVICE_USER_ID"
ENV_PRIVATE_KEY_FILE = "ZITADEL_PRIVATE_KEY_FILE"
ENV_KEY_FILE = "ZITADEL_KEY_ID"
ENV_TIMEOUT = "ZITADEL_HTTP_TIMEOUT"
ENV_MAX_PAGE_SIZE = "ZITADEL_MAX_PAGE_SIZE"
ENV_CA_BUNDLE = "ZITADEL_CA_BUNDLE"

#: Retired. Its only effect was to append a bare ``<project id>`` to the JWT
#: assertion's ``aud``, which is not a documented ZITADEL audience (the docs
#: name the issuing domain, and add a project audience through the scope
#: ``urn:zitadel:iam:org:project:id:{id}:aud`` on the *token request* instead).
#: A deployment that still sets it fails at startup, naming the replacement.
ENV_PROJECT_ID = "ZITADEL_PROJECT_ID"

DEFAULT_TIMEOUT = 20.0
DEFAULT_MAX_PAGE_SIZE = 100
MAX_RESPONSE_BYTES = 4 * 1024 * 1024

#: ZITADEL edges: a user id / org id is numeric, max 200 characters. Anything
#: else is refused before it can be interpolated into a path.
MAX_ID_LENGTH = 200


class SettingsError(RuntimeError):
    """Invalid or unsafe configuration. Never contains key material."""


@dataclass(frozen=True)
class KeyMaterial:
    """The service account's key, held in memory only.

    ``repr`` is the dataclass default precisely because the private key is not
    a field of it: only the derived public key and the identifiers are. Nothing
    in this object can be logged into a key.
    """

    user_id: str
    key_id: str
    private_pem: str = field(repr=False)
    public_pem: str
    fingerprint: str


@dataclass(frozen=True, repr=False)
class ZitadelSettings:
    """Resolved, immutable configuration for one server process."""

    base_url: str
    user_id: str
    private_key_file: str
    key_id: str
    request_timeout: float = DEFAULT_TIMEOUT
    max_page_size: int = DEFAULT_MAX_PAGE_SIZE
    max_response_bytes: int = MAX_RESPONSE_BYTES
    #: PEM bundle used to verify the instance's TLS certificate. Needed for a
    #: self-hosted instance behind a private CA. ``None`` means the system trust
    #: store, and ``trust_env`` stays off either way so no proxy env is honoured.
    ca_bundle: str | None = None
    #: Populated by :func:`load_settings`; ``None`` in tests that only need
    #: the URL/audience.
    key: KeyMaterial | None = field(default=None, repr=False)

    def __repr__(self) -> str:  # pragma: no cover - trivial
        return (
            f"ZitadelSettings(base_url={self.base_url!r}, user_id={self.user_id!r}, "
            f"key_id={self.key_id!r}, "
            f"request_timeout={self.request_timeout}, max_page_size={self.max_page_size})"
        )

    __str__ = __repr__

    @property
    def api_origin(self) -> str:
        """``scheme://host[:port]`` — the exact audience ZITADEL expects."""
        parts = urllib.parse.urlsplit(self.base_url)
        return f"{parts.scheme}://{parts.netloc}"

    @property
    def token_url(self) -> str:
        return f"{self.api_origin}/oauth/v2/token"

    def path(self, suffix: str) -> str:
        """Absolute URL for a fixed API path.

        ``suffix`` is always a module-level constant or a path built from
        validated identifiers by the client; it is never a caller-supplied URL.
        """
        if not suffix.startswith("/"):
            raise SettingsError("API paths are absolute and start with '/'")
        return f"{self.api_origin}{suffix}"

    @property
    def assertion_audience(self) -> str:
        """The ``aud`` claim of the service-account JWT assertion.

        ZITADEL documents exactly one value here: "Your Custom Domain" — the
        issuing origin of the instance, as in
        https://zitadel.com/docs/guides/integrate/service-accounts/private-key-jwt
        (``"aud": "https://$CUSTOM-DOMAIN"``), and likewise
        https://zitadel.com/docs/apis/openidoauth/authn-methods ("MUST include
        ZITADEL's issuing domain"). A project id is **not** an assertion
        audience: project audiences are added to the resulting *access token*
        by requesting the ``urn:zitadel:iam:org:project:id:{id}:aud`` scope at
        the token endpoint (see :meth:`TokenCache` scopes in
        :mod:`zitadel_ops.auth`), which is what the ZITADEL API checks.
        """
        return self.api_origin

    def clamp_page_size(self, requested: int | None) -> int:
        if requested is None:
            return self.max_page_size
        if not isinstance(requested, int) or isinstance(requested, bool):
            raise SettingsError("page_size must be an integer")
        if requested < 1:
            raise SettingsError("page_size must be >= 1")
        return min(requested, self.max_page_size)


def _read_private_file(path: str, *, label: str) -> str:
    try:
        st = os.stat(path)
    except OSError as exc:
        raise SettingsError(
            f"{label} points at {path!r}, which cannot be read ({exc.strerror})"
        ) from exc
    if not os.path.isfile(path):
        raise SettingsError(f"{label} points at {path!r}, which is not a regular file")
    if st.st_mode & 0o077:
        raise SettingsError(
            f"{label} file {path!r} is accessible by group or others "
            f"(mode {oct(st.st_mode & 0o777)}); expected 0600 or stricter"
        )
    try:
        with open(path, encoding="utf-8") as handle:
            value = handle.read()
    except OSError as exc:
        raise SettingsError(
            f"{label} file {path!r} cannot be read ({exc.strerror})"
        ) from exc
    if not value.strip():
        raise SettingsError(f"{label} file {path!r} is empty")
    return value


def load_key_file(path: str) -> KeyMaterial:
    """Parse a ZITADEL service-account key JSON file into validated material.

    Accepts the file ZITADEL's Console downloads, whose fields are ``type``,
    ``keyId``, ``key`` (PEM), ``userId``, and ``expirationDate``. An identity
    that has already expired is an error: the token request would fail anyway,
    and failing at startup names the real problem.
    """
    raw = _read_private_file(path, label=ENV_PRIVATE_KEY_FILE)
    try:
        payload = json.loads(raw)
    except ValueError as exc:
        raise SettingsError(
            f"{ENV_PRIVATE_KEY_FILE} is not JSON; expected the service-account key file "
            "downloaded from the ZITADEL Console"
        ) from exc
    if not isinstance(payload, dict):
        raise SettingsError(f"{ENV_PRIVATE_KEY_FILE} must contain a JSON object")
    if payload.get("type") not in (None, "serviceaccount"):
        raise SettingsError(
            f"{ENV_PRIVATE_KEY_FILE} has type {payload.get('type')!r}; expected "
            "'serviceaccount'"
        )
    user_id = payload.get("userId")
    key_id = payload.get("keyId")
    pem = payload.get("key")
    for name, value in (("userId", user_id), ("keyId", key_id), ("key", pem)):
        if not isinstance(value, str) or not value.strip():
            raise SettingsError(f"{ENV_PRIVATE_KEY_FILE} is missing {name!r}")
    expiration = payload.get("expirationDate")
    if expiration is not None:
        from datetime import datetime, timezone

        try:
            expires = datetime.fromisoformat(str(expiration).replace("Z", "+00:00"))
        except ValueError as exc:
            raise SettingsError(
                f"{ENV_PRIVATE_KEY_FILE} has an unparseable expirationDate"
            ) from exc
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if expires <= datetime.now(timezone.utc):
            raise SettingsError(
                f"{ENV_PRIVATE_KEY_FILE} belongs to a key that expired at "
                f"{expires.isoformat()}; add a fresh key in the ZITADEL Console"
            )
    assert isinstance(user_id, str) and isinstance(key_id, str) and isinstance(pem, str)
    return build_key_material(user_id=user_id, key_id=key_id, pem=pem)


def build_key_material(*, user_id: str, key_id: str, pem: str) -> KeyMaterial:
    """Validate a PEM private key and derive its public half.

    ``cryptography`` is imported lazily so ``initialize``/``tools/list`` and the
    config tests do not need it. The private key never appears in an exception
    message: a parse failure reports the exception type only.
    """
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
    except ImportError as exc:  # pragma: no cover - environment failure
        raise SettingsError(
            "the 'cryptography' package is required to sign the token assertion"
        ) from exc
    try:
        key = serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
    except (ValueError, TypeError) as exc:
        raise SettingsError(
            "the service account key is not an unencrypted PEM private key "
            f"({type(exc).__name__})"
        ) from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise SettingsError(
            "the service account key must be an RSA key (ZITADEL issues RS256 keys)"
        )
    public_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    # Short, non-reversible identifier so an operator can confirm *which* key
    # a process loaded without the key itself entering a log or a report.
    fingerprint = hashlib.sha256(public_pem).hexdigest()[:16]
    return KeyMaterial(
        user_id=user_id,
        key_id=key_id,
        private_pem=pem,
        public_pem=public_pem.decode("ascii"),
        fingerprint=fingerprint,
    )


def _require_id(name: str, raw: str) -> str:
    value = raw.strip()
    if not value:
        raise SettingsError(f"{name} is required")
    if len(value) > MAX_ID_LENGTH or not value.isdigit():
        raise SettingsError(
            f"{name} must be a ZITADEL identifier (digits only, max {MAX_ID_LENGTH})"
        )
    return value


def load_settings(env: Mapping[str, str] | None = None) -> ZitadelSettings:
    """Build :class:`ZitadelSettings` from the environment, failing closed."""
    source = os.environ if env is None else env

    base_url = (source.get(ENV_BASE_URL) or "").strip().rstrip("/")
    if not base_url:
        raise SettingsError(
            f"{ENV_BASE_URL} is required (for example https://idp.example.org)"
        )
    parts = urllib.parse.urlsplit(base_url)
    if parts.scheme != "https":
        raise SettingsError(
            f"{ENV_BASE_URL} must be an https:// URL; refused {base_url!r}"
        )
    if not parts.hostname:
        raise SettingsError(f"{ENV_BASE_URL} has no host")
    if parts.query or parts.fragment or parts.username or parts.password:
        raise SettingsError(
            f"{ENV_BASE_URL} must be a bare origin URL with no path query, fragment "
            "or credentials"
        )
    if parts.path not in ("", "/"):
        raise SettingsError(
            f"{ENV_BASE_URL} must not carry a path (got {parts.path!r}); ZITADEL "
            "serves its API from the origin root"
        )

    user_id = _require_id(ENV_USER_ID, source.get(ENV_USER_ID) or "")

    key_file = (source.get(ENV_PRIVATE_KEY_FILE) or "").strip()
    if not key_file:
        raise SettingsError(
            f"{ENV_PRIVATE_KEY_FILE} is required: the service-account key must be "
            "provided as a file, not as an environment value"
        )
    key = load_key_file(key_file)
    if key.user_id != user_id:
        raise SettingsError(
            f"{ENV_USER_ID} ({user_id}) does not match the key file's userId; "
            "signing an assertion for one user with another user's key always fails"
        )

    key_id = (source.get(ENV_KEY_FILE) or "").strip() or key.key_id

    ca_bundle = (source.get(ENV_CA_BUNDLE) or "").strip() or None
    if ca_bundle is not None and not os.path.isfile(ca_bundle):
        raise SettingsError(f"{ENV_CA_BUNDLE} points at {ca_bundle!r}, which is not a file")

    if (source.get(ENV_PROJECT_ID) or "").strip():
        raise SettingsError(
            f"{ENV_PROJECT_ID} is no longer supported: a project id is not a JWT assertion "
            "audience (the assertion's aud is the instance origin). ZITADEL API access is "
            "authorised by the access-token scope "
            "urn:zitadel:iam:org:project:id:zitadel:aud, which this server always requests. "
            "Remove the variable."
        )

    def _float(name: str, default: float) -> float:
        raw = (source.get(name) or "").strip()
        if not raw:
            return default
        try:
            value = float(raw)
        except ValueError as exc:
            raise SettingsError(f"{name} must be a number") from exc
        if value <= 0:
            raise SettingsError(f"{name} must be positive")
        return value

    def _int(name: str, default: int) -> int:
        raw = (source.get(name) or "").strip()
        if not raw:
            return default
        try:
            value = int(raw)
        except ValueError as exc:
            raise SettingsError(f"{name} must be an integer") from exc
        if value < 1:
            raise SettingsError(f"{name} must be >= 1")
        return value

    return ZitadelSettings(
        base_url=base_url,
        user_id=user_id,
        private_key_file=key_file,
        key_id=key_id,
        request_timeout=_float(ENV_TIMEOUT, DEFAULT_TIMEOUT),
        max_page_size=_int(ENV_MAX_PAGE_SIZE, DEFAULT_MAX_PAGE_SIZE),
        ca_bundle=ca_bundle,
        key=key,
    )
