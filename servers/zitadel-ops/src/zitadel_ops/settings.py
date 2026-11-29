"""Runtime configuration for the ZITADEL ops MCP server.

Resolved once at startup, immutable afterwards. The constraints encode the
deployment rules this server exists to honour:

* The instance URL is the **only** URL the server will ever contact. Every
  request path is built from :attr:`Settings.api_root`, which has no
  user-controlled component, so there is no "generic URL" tool to abuse.
* That URL must be ``https://``. The service-account credential is exchanged
  for a bearer token; over plaintext both the credential and the token would
  travel in the clear, so a non-HTTPS base is a startup error.
* Credentials come from files, never environment values, and a
  group/world-readable file is a startup error. Two authentication methods are
  supported, one credential file each, and exactly one may be configured:
  ``private_key_jwt`` (the original RSA key file, the default when only that
  file is present) and ``client_credentials`` (a JSON file with
  ``client_id``/``client_secret``). ``ZITADEL_AUTH_METHOD`` is optional and
  only has to be set to contradict—never to confirm—the file present.
* The service user id is **separate** from the credential. It is required for
  ``private_key_jwt`` (the assertion's ``iss``/``sub`` and whoami's read) and
  optional for ``client_credentials``, where the client id may be opaque and
  is not assumed to be a user id.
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

from .secret_delivery import (
    ENV_SECRET_DEFAULT_DESTINATION,
    ENV_SECRET_DESTINATIONS,
    SecretDeliveryError,
    SecretDeliverySeam,
)
from .secret_sink import ENV_SECRET_SINK_DIR, SecretSink, SecretSinkError

__all__ = [
    "AUTH_CLIENT_CREDENTIALS",
    "AUTH_PRIVATE_KEY_JWT",
    "AUTH_METHODS",
    "ClientCredentials",
    "DEFAULT_TIMEOUT",
    "DEFAULT_USER_AGENT",
    "ENV_AUTH_METHOD",
    "ENV_BASE_URL",
    "ENV_CA_BUNDLE",
    "ENV_CLIENT_CREDENTIALS_FILE",
    "ENV_KEY_FILE",
    "ENV_MAX_PAGE_SIZE",
    "ENV_PRIVATE_KEY_FILE",
    "ENV_PROJECT_ID",
    "ENV_TIMEOUT",
    "ENV_USER_AGENT",
    "ENV_USER_ID",
    "MAX_RESPONSE_BYTES",
    "ZitadelSettings",
    "SettingsError",
    "load_client_credentials",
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
ENV_AUTH_METHOD = "ZITADEL_AUTH_METHOD"
ENV_CLIENT_CREDENTIALS_FILE = "ZITADEL_CLIENT_CREDENTIALS_FILE"
#: Outbound User-Agent for the token and API clients. Some deployments sit
#: behind a WAF that refuses non-browser agents; this is configurable so that
#: can be handled explicitly, without this server claiming a browser is needed.
ENV_USER_AGENT = "ZITADEL_USER_AGENT"

AUTH_PRIVATE_KEY_JWT = "private_key_jwt"
AUTH_CLIENT_CREDENTIALS = "client_credentials"
AUTH_METHODS: tuple[str, ...] = (AUTH_PRIVATE_KEY_JWT, AUTH_CLIENT_CREDENTIALS)

DEFAULT_USER_AGENT = "zitadel-ops-mcp"
MAX_USER_AGENT_LENGTH = 200
MAX_CLIENT_ID_LENGTH = 200
MAX_CLIENT_SECRET_LENGTH = 4096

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
class ClientCredentials:
    """An OAuth ``client_credentials`` pair, held in memory only.

    The client id is an identifier, but it is still half of a credential and
    has no diagnostic value that the fingerprint does not provide, so neither
    value appears in ``repr`` or ``str``. The fingerprint is a short,
    non-reversible digest of the client id: an operator can confirm *which*
    client a process loaded without either value entering a log.
    """

    client_id: str
    client_secret: str = field(repr=False)
    fingerprint: str = ""

    def __repr__(self) -> str:  # pragma: no cover - trivial
        return f"ClientCredentials(client=<redacted>, fingerprint={self.fingerprint!r})"

    __str__ = __repr__


@dataclass(frozen=True, repr=False)
class ZitadelSettings:
    """Resolved, immutable configuration for one server process."""

    base_url: str
    #: The service account's ZITADEL user id. Required for
    #: ``private_key_jwt`` (it is the assertion's ``iss``/``sub``), optional
    #: for ``client_credentials`` because a client id may be opaque and is not
    #: assumed to be a user id.
    user_id: str | None
    private_key_file: str | None = None
    key_id: str | None = None
    request_timeout: float = DEFAULT_TIMEOUT
    max_page_size: int = DEFAULT_MAX_PAGE_SIZE
    max_response_bytes: int = MAX_RESPONSE_BYTES
    #: PEM bundle used to verify the instance's TLS certificate. Needed for a
    #: self-hosted instance behind a private CA. ``None`` means the system trust
    #: store, and ``trust_env`` stays off either way so no proxy env is honoured.
    ca_bundle: str | None = None
    auth_method: str = AUTH_PRIVATE_KEY_JWT
    #: Populated by :func:`load_settings` for ``client_credentials`` only.
    client_credentials: ClientCredentials | None = field(default=None, repr=False)
    #: Outbound ``User-Agent`` for the token and API clients.
    user_agent: str = DEFAULT_USER_AGENT
    #: Populated by :func:`load_settings` for ``private_key_jwt`` only;
    #: ``None`` in tests that only need the URL/audience.
    key: KeyMaterial | None = field(default=None, repr=False)
    #: Where provider-created secrets are delivered instead of being returned.
    #: ``None`` and no destinations means the secret-returning tools are not
    #: advertised at all.
    secret_sink: SecretSink | None = field(default=None, repr=False)
    #: Operator-declared delivery destinations, chosen by name
    #: (``ZITADEL_MCP_SECRET_DESTINATIONS``).
    secret_destinations: SecretDeliverySeam | None = field(default=None, repr=False)
    #: The destination a call that omits ``destination`` uses, when configured.
    #: ``None`` means "the only destination, or the legacy sink" (see
    #: :func:`zitadel_ops.delivery.resolve_target`).
    secret_default_destination: str | None = None

    @property
    def delivers_secrets(self) -> bool:
        """True when some mechanism can hold a provider-created secret."""
        return self.secret_sink is not None or self.secret_destinations is not None

    def __repr__(self) -> str:  # pragma: no cover - trivial
        if self.client_credentials is not None:
            credential = f"client={self.client_credentials.fingerprint!r}"
        else:
            credential = f"key_id={self.key_id!r}"
        return (
            f"ZitadelSettings(base_url={self.base_url!r}, auth_method={self.auth_method!r}, "
            f"user_id={self.user_id!r}, {credential}, "
            f"request_timeout={self.request_timeout}, max_page_size={self.max_page_size})"
        )

    __str__ = __repr__

    @property
    def uses_client_credentials(self) -> bool:
        return self.auth_method == AUTH_CLIENT_CREDENTIALS

    @property
    def actor(self) -> str:
        """A non-secret audit identity for the configured credential.

        The service user id when known; otherwise the credential class plus the
        client fingerprint. Never a client id or secret.
        """
        if self.user_id:
            return self.user_id
        if self.client_credentials is not None:
            return f"client_credentials:{self.client_credentials.fingerprint}"
        return "unknown"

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


def _credential_value(
    payload: Mapping[str, object], name: str, alias: str, *, max_length: int, label: str
) -> str:
    """One credential field, accepting the snake_case or camelCase spelling.

    A file that carries both spellings with different values is ambiguous and
    refused: silently preferring one would mean the operator cannot tell which
    credential the process uses. A rejection names the file and the field, never
    the value, because the value is half a credential.
    """
    present = {key: payload[key] for key in (name, alias) if key in payload}
    if not present:
        raise SettingsError(
            f"{label} is missing {name!r} (accepted spellings: {name!r}, {alias!r})"
        )
    values = set(present.values())
    if len(values) > 1:
        raise SettingsError(
            f"{label} has conflicting {name!r} and {alias!r}; keep one spelling"
        )
    value = present[next(iter(present))]
    if not isinstance(value, str):
        raise SettingsError(f"{label} field {name!r} must be a string")
    if value != value.strip():
        raise SettingsError(
            f"{label} field {name!r} has leading or trailing whitespace; "
            "a credential must match byte for byte"
        )
    if not value:
        raise SettingsError(f"{label} field {name!r} is empty")
    if len(value) > max_length:
        raise SettingsError(f"{label} field {name!r} is longer than {max_length} characters")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise SettingsError(
            f"{label} field {name!r} contains a control character; a credential "
            "must match byte for byte"
        )
    return value


def load_client_credentials(path: str) -> ClientCredentials:
    """Parse a ``{"client_id", "client_secret"}`` JSON file into validated material.

    Same file posture as the private-key file: a regular file, mode 0600 or
    stricter, read and parsed once at startup. Neither value ever appears in an
    exception message; the fingerprint (a SHA-256 prefix of the client id) is
    the only thing derived from it that can be printed.
    """
    raw = _read_private_file(path, label=ENV_CLIENT_CREDENTIALS_FILE)
    try:
        payload = json.loads(raw)
    except ValueError as exc:
        raise SettingsError(
            f"{ENV_CLIENT_CREDENTIALS_FILE} is not JSON; expected "
            '{"client_id": "...", "client_secret": "..."}'
        ) from exc
    if not isinstance(payload, dict):
        raise SettingsError(f"{ENV_CLIENT_CREDENTIALS_FILE} must contain a JSON object")
    client_id = _credential_value(
        payload,
        "client_id",
        "clientId",
        max_length=MAX_CLIENT_ID_LENGTH,
        label=ENV_CLIENT_CREDENTIALS_FILE,
    )
    client_secret = _credential_value(
        payload,
        "client_secret",
        "clientSecret",
        max_length=MAX_CLIENT_SECRET_LENGTH,
        label=ENV_CLIENT_CREDENTIALS_FILE,
    )
    return ClientCredentials(
        client_id=client_id,
        client_secret=client_secret,
        fingerprint=hashlib.sha256(client_id.encode("utf-8")).hexdigest()[:16],
    )


def _user_agent(source: Mapping[str, str]) -> str:
    raw = source.get(ENV_USER_AGENT)
    if raw is None or not raw.strip():
        return DEFAULT_USER_AGENT
    value = raw.strip()
    if len(value) > MAX_USER_AGENT_LENGTH:
        raise SettingsError(f"{ENV_USER_AGENT} must be at most {MAX_USER_AGENT_LENGTH} characters")
    # A CR/LF here would let a configuration value inject a header.
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise SettingsError(f"{ENV_USER_AGENT} must not contain control characters")
    return value


def _auth_method(source: Mapping[str, str]) -> str:
    """Resolve the authentication method, refusing ambiguity.

    The method follows the credential file that is configured, because that is
    what the file *is*: a private-key file can only be used for
    ``private_key_jwt`` and a client-id/secret file only for
    ``client_credentials``. So an existing private-key-jwt deployment keeps
    working with no new variable, while configuring both files (or an explicit
    ``ZITADEL_AUTH_METHOD`` that contradicts the file present) is a startup
    error rather than a silent choice between two credentials.
    """
    raw = (source.get(ENV_AUTH_METHOD) or "").strip().lower()
    key_file = (source.get(ENV_PRIVATE_KEY_FILE) or "").strip()
    credentials_file = (source.get(ENV_CLIENT_CREDENTIALS_FILE) or "").strip()
    if raw and raw not in AUTH_METHODS:
        raise SettingsError(f"{ENV_AUTH_METHOD} must be one of {', '.join(AUTH_METHODS)}")
    if raw == AUTH_CLIENT_CREDENTIALS and not credentials_file:
        raise SettingsError(
            f"{ENV_AUTH_METHOD}={AUTH_CLIENT_CREDENTIALS} requires "
            f"{ENV_CLIENT_CREDENTIALS_FILE}; remove the variables or set the path "
            f"(got {raw!r})"
        )
    if raw == AUTH_PRIVATE_KEY_JWT and not key_file:
        raise SettingsError(
            f"{ENV_AUTH_METHOD}={AUTH_PRIVATE_KEY_JWT} requires {ENV_PRIVATE_KEY_FILE}; "
            f"remove the variables or set the path (got {raw!r})"
        )
    if key_file and credentials_file:
        raise SettingsError(
            f"{ENV_PRIVATE_KEY_FILE} and {ENV_CLIENT_CREDENTIALS_FILE} are both set; the two "
            "authentication methods are alternatives, so keep exactly one credential file"
        )
    if raw == AUTH_CLIENT_CREDENTIALS and key_file:
        raise SettingsError(
            f"{ENV_AUTH_METHOD}={AUTH_CLIENT_CREDENTIALS} but {ENV_PRIVATE_KEY_FILE} is set; "
            f"remove the key file and provide {ENV_CLIENT_CREDENTIALS_FILE}"
        )
    if raw == AUTH_PRIVATE_KEY_JWT and credentials_file:
        raise SettingsError(
            f"{ENV_AUTH_METHOD}={AUTH_PRIVATE_KEY_JWT} but {ENV_CLIENT_CREDENTIALS_FILE} is "
            f"set; remove the file or set {ENV_AUTH_METHOD}={AUTH_CLIENT_CREDENTIALS}"
        )
    if raw:
        return raw
    return AUTH_CLIENT_CREDENTIALS if credentials_file else AUTH_PRIVATE_KEY_JWT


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

    auth_method = _auth_method(source)
    user_agent = _user_agent(source)
    configured_user_id = (source.get(ENV_USER_ID) or "").strip()

    key = None
    key_file: str | None = None
    key_id: str | None = None
    credentials: ClientCredentials | None = None

    if auth_method == AUTH_CLIENT_CREDENTIALS:
        credentials_file = (source.get(ENV_CLIENT_CREDENTIALS_FILE) or "").strip()
        if not credentials_file:
            raise SettingsError(
                f"{ENV_CLIENT_CREDENTIALS_FILE} is required for {ENV_AUTH_METHOD}="
                f"{AUTH_CLIENT_CREDENTIALS}: the client id and secret must come from a "
                "file, not from environment values"
            )
        credentials = load_client_credentials(credentials_file)
        # The service user id is an identity hint, not part of the credential:
        # a client id may be opaque, so it is never derived from the file.
        user_id = _require_id(ENV_USER_ID, configured_user_id) if configured_user_id else None
    else:
        user_id = _require_id(ENV_USER_ID, configured_user_id)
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

    sink_path = (source.get(ENV_SECRET_SINK_DIR) or "").strip()
    secret_sink: SecretSink | None = None
    if sink_path:
        try:
            secret_sink = SecretSink.load(sink_path)
        except SecretSinkError as exc:
            raise SettingsError(f"{ENV_SECRET_SINK_DIR}: {exc}") from exc

    # Named delivery destinations: an operator-declared table of
    # ``name=/absolute/file`` entries. Validated here (parse, every parent
    # directory, and any target file already present), so a bad destination
    # stops the server instead of failing the first secret-issuing call after
    # the provider already issued the value.
    destinations_raw = (source.get(ENV_SECRET_DESTINATIONS) or "").strip()
    secret_destinations: SecretDeliverySeam | None = None
    if destinations_raw:
        try:
            secret_destinations = SecretDeliverySeam.load(destinations_raw)
        except SecretDeliveryError as exc:
            raise SettingsError(f"{ENV_SECRET_DESTINATIONS}: {exc}") from exc

    default_destination = (
        source.get(ENV_SECRET_DEFAULT_DESTINATION) or ""
    ).strip() or None
    if default_destination is not None:
        configured_names = (
            secret_destinations.destinations if secret_destinations is not None else {}
        )
        if default_destination not in configured_names:
            configured = (
                ", ".join(secret_destinations.names())
                if secret_destinations is not None
                else "none"
            )
            raise SettingsError(
                f"{ENV_SECRET_DEFAULT_DESTINATION}={default_destination!r} is not one of "
                f"the configured destinations ({configured}); set "
                f"{ENV_SECRET_DESTINATIONS} to include it, or remove the default"
            )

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
        auth_method=auth_method,
        client_credentials=credentials,
        user_agent=user_agent,
        key=key,
        secret_sink=secret_sink,
        secret_destinations=secret_destinations,
        secret_default_destination=default_destination,
    )
