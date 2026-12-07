"""Fixed-origin ZITADEL v2 API client.

Everything here is shaped by one rule: **no caller-supplied URL ever reaches
the network**. Each operation in :mod:`zitadel_ops.operations` builds its path
from module constants and identifiers that were validated as numeric ZITADEL
ids. The HTTP client's ``base_url`` is the instance origin, so even a mistake
in path construction stays on the configured instance.

Additional constraints:

* Redirects are not followed (the bearer would go to the redirect target);
  a 3xx is reported as an error.
* Proxy environment variables are ignored, so no proxy sees the bearer.
* Responses are size-bounded, and error text is *sanitized*: ZITADEL's error
  bodies can quote request material, and this text ends up in a model's
  context. The caller gets the status, a short ``code``, and the message
  with emails, bearer-looking strings and key material removed.
* A write that fails at the transport layer after the request was sent is
  reported as ``ambiguous``; the tool layer then reads the target back rather
  than retrying blindly.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

import httpx

from .auth import TokenCache, TokenError, tls_verify
from .settings import ZitadelSettings

__all__ = [
    "AmbiguousWrite",
    "ZitadelAPIError",
    "ZitadelClient",
    "ZitadelTransportError",
    "sanitize",
]

#: Anything that looks like a bearer/assertion/JWT is replaced before error
#: text can leave this module.
_SECRET_SHAPES = (
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----", re.S),
)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")

#: Paths this client may call. REST-transcoded v2 routes start with ``/v2/``;
#: the resource services that are Connect-only in ZITADEL v4 are reached at
#: ``/<package>.<Service>/<Method>`` and are allowlisted by exact service name.
#: Both forms are fixed strings built in :mod:`zitadel_ops.operations`; no
#: caller-supplied URL ever reaches this list.
#:
#: There is deliberately no ``/admin/`` prefix. No operation uses the Admin
#: API (instance-wide administration, outside this server's scope), so
#: allowlisting it would only widen what a future mistake could reach.
#: ``/v2/`` needs no such reasoning: several implemented routes live there.
_REST_PREFIXES = ("/v2/", "/.well-known/")
_CONNECT_SERVICES = (
    "zitadel.project.v2.ProjectService",
    "zitadel.application.v2.ApplicationService",
    "zitadel.authorization.v2.AuthorizationService",
)
_PATH_SHAPE = re.compile(r"^/[A-Za-z0-9_./-]+$")


def sanitize(text: str, *, limit: int = 300, secrets: Sequence[str] = ()) -> str:
    """Remove secrets and personal data from provider text; bound its length.

    ``secrets`` are exact credential values (a client id or secret) that must
    never appear in output, whatever shape they have. The pattern-based rules
    catch JWTs, PEM blocks and emails; exact values catch a provider that
    quotes a client id in an error body.
    """
    if not isinstance(text, str):
        return ""
    cleaned = _CONTROL.sub(" ", text)
    # Longest first, so a value that contains another is replaced whole.
    for secret in sorted({s for s in secrets if isinstance(s, str) and s}, key=len, reverse=True):
        cleaned = cleaned.replace(secret, "<redacted>")
    for pattern in _SECRET_SHAPES:
        cleaned = pattern.sub("<redacted>", cleaned)
    cleaned = _EMAIL.sub("<email>", cleaned)
    cleaned = " ".join(cleaned.split())
    return cleaned[:limit]


def settings_secrets_for(settings: ZitadelSettings) -> tuple[str, ...]:
    """Credential values the client and server must never echo.

    Public name so the tool layer can scrub credential text it surfaces (for
    example the token-endpoint failure detail) the same way the HTTP client
    scrubs provider error bodies.
    """
    credentials = settings.client_credentials
    if credentials is None:
        return ()
    return (credentials.client_id, credentials.client_secret)


def _checked_path(path: str, *, operation: str) -> str:
    """Refuse anything that is not a known API route.

    This is what makes "no arbitrary URL" true even if a future handler is
    careless: the path must be absolute, contain only URL-safe characters, have
    no ``.``/``..`` segment, and start with a supported REST prefix or an
    allowlisted Connect service.
    """
    if not isinstance(path, str) or not _PATH_SHAPE.fullmatch(path):
        raise ZitadelTransportError(f"{operation}: refusing an unsupported API path")
    if ".." in path.split("/") or "//" in path:
        raise ZitadelTransportError(f"{operation}: refusing a path with a traversal segment")
    if path.startswith(_REST_PREFIXES):
        return path
    for service in _CONNECT_SERVICES:
        prefix = f"/{service}/"
        if path.startswith(prefix):
            method = path[len(prefix):]
            if method and "/" not in method:
                return path
    raise ZitadelTransportError(f"{operation}: refusing a path outside the supported API surface")


class ZitadelAPIError(RuntimeError):
    """A non-2xx response. Carries status and code; message is sanitized.

    ``message`` (``str(exc)``) embeds the provider's body for operations whose
    responses carry no credential. For the secret-returning operations the
    server never renders it, because a provider body is free text that could
    echo a just-issued secret; it shows a fixed sentence instead and passes
    ``status`` and :func:`zitadel_ops.operations.safe_error_code` as fields.
    """

    def __init__(self, status: int, *, operation: str, code: str | None, message: str = ""):
        text = f"{operation} failed with HTTP {status}"
        if code:
            text += f" ({sanitize(code, limit=64)})"
        if message:
            text += f": {message}"
        super().__init__(text)
        self.status = status
        self.operation = operation
        self.code = code


class ZitadelTransportError(RuntimeError):
    """The request never completed (connection, timeout, oversize body)."""


class AmbiguousWrite(RuntimeError):
    """A mutating request may or may not have been applied."""


@dataclass(frozen=True)
class Reply:
    status: int
    body: Any


def _error_parts(raw: bytes, *, secrets: Sequence[str] = ()) -> tuple[str | None, str]:
    try:
        payload = json.loads(raw)
    except ValueError:
        return None, ""
    if not isinstance(payload, Mapping):
        return None, ""
    code = payload.get("code") or payload.get("error")
    message = payload.get("message") or payload.get("error_description") or ""
    return (
        sanitize(code, limit=64, secrets=secrets) if isinstance(code, str) else None,
        sanitize(message, secrets=secrets) if isinstance(message, str) else "",
    )


class ZitadelClient:
    """Minimal, bounded client for one ZITADEL instance."""

    def __init__(
        self,
        settings: ZitadelSettings,
        *,
        transport: httpx.BaseTransport | None = None,
        token_cache: TokenCache | None = None,
    ) -> None:
        self._settings = settings
        self._secrets = settings_secrets_for(settings)
        self._tokens = token_cache or TokenCache(settings)
        self._http = httpx.Client(
            base_url=settings.api_origin,
            headers={"Accept": "application/json", "User-Agent": settings.user_agent},
            follow_redirects=False,
            # An env-configured proxy would observe the bearer token.
            trust_env=False,
            # An explicit bundle for a private CA; still no env-based trust.
            verify=tls_verify(settings.ca_bundle),
            timeout=httpx.Timeout(settings.request_timeout),
            transport=transport,
        )

    def close(self) -> None:
        self._http.close()
        self._tokens.close()

    def __enter__(self) -> "ZitadelClient":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- transport ---------------------------------------------------------

    def _read(self, response: httpx.Response, *, operation: str) -> bytes:
        chunks: list[bytes] = []
        total = 0
        try:
            for chunk in response.iter_bytes():
                total += len(chunk)
                if total > self._settings.max_response_bytes:
                    raise ZitadelTransportError(
                        f"{operation} response exceeded {self._settings.max_response_bytes} bytes"
                    )
                chunks.append(chunk)
        except httpx.HTTPError as exc:
            raise ZitadelTransportError(f"{operation} response could not be read") from exc
        return b"".join(chunks)

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        json_body: Mapping[str, Any] | None = None,
        operation: str,
        idempotent: bool = True,
        headers: Mapping[str, str] | None = None,
        _retry_auth: bool = True,
    ) -> Any:
        path = _checked_path(path, operation=operation)
        clean = {k: v for k, v in (params or {}).items() if v is not None}
        authorization = {"Authorization": f"Bearer {self._tokens.access_token()}"}
        try:
            response = self._http.request(
                method,
                path,
                params=clean or None,
                json=dict(json_body) if json_body is not None else None,
                headers={**authorization, **(headers or {})},
            )
        except (httpx.TimeoutException, httpx.ConnectError, httpx.ReadError) as exc:
            if not idempotent:
                raise AmbiguousWrite(
                    f"{operation} may have been applied: the connection failed after the "
                    "request was sent. Read the target back before retrying."
                ) from exc
            raise ZitadelTransportError(f"{operation} failed ({type(exc).__name__})") from exc
        except httpx.HTTPError as exc:
            raise ZitadelTransportError(f"{operation} failed ({type(exc).__name__})") from exc

        if response.status_code == 401 and _retry_auth:
            self._tokens.invalidate()
            return self.request(
                method,
                path,
                params=params,
                json_body=json_body,
                operation=operation,
                idempotent=idempotent,
                headers=headers,
                _retry_auth=False,
            )

        raw = self._read(response, operation=operation)
        if response.is_redirect:
            raise ZitadelAPIError(
                response.status_code,
                operation=operation,
                code="redirect_refused",
                message="redirects are not followed because the bearer would be forwarded",
            )
        if response.status_code >= 300:
            code, message = _error_parts(raw, secrets=self._secrets)
            raise ZitadelAPIError(response.status_code, operation=operation, code=code, message=message)
        if not raw:
            return None
        try:
            return json.loads(raw)
        except ValueError as exc:
            raise ZitadelTransportError(f"{operation} returned a non-JSON body") from exc

    # -- Connect (non-REST-transcoded v2 services) -------------------------

    def connect(
        self,
        service: str,
        method: str,
        body: Mapping[str, Any],
        *,
        operation: str,
        idempotent: bool = True,
    ) -> Any:
        """Call a Connect-only v2 service.

        ZITADEL v4 exposes project, application and authorization management as
        Connect services without ``google.api.http`` annotations; their path is
        ``/<package>.<Service>/<Method>`` and the unary JSON protocol needs
        ``Connect-Protocol-Version: 1``. There is no REST ``/v2/.../_search``
        transcoding for these (verified against the instance: those return 404,
        the Connect paths return 401 unauthenticated).
        """
        path = f"/{service}/{method}"
        payload = self.request(
            "POST",
            path,
            json_body=body,
            operation=operation,
            idempotent=idempotent,
            headers={"Connect-Protocol-Version": "1"},
        )
        if payload is None:
            return {}
        if not isinstance(payload, Mapping):
            raise ZitadelTransportError(f"{operation} did not return a JSON object")
        return payload

    # -- bounded listing ---------------------------------------------------

    def list_page(
        self,
        path: str,
        *,
        body: Mapping[str, Any],
        operation: str,
        result_field_labels: tuple[str, ...],
    ) -> tuple[list[dict[str, Any]], dict[str, Any], bool]:
        """One page of a POST ``/search``-style listing.

        ``result_field_labels`` is an ordered list of field names that have
        carried the result array across the v2 endpoints this server targets;
        the first present list wins. Returns ``(items, details, truncated)``.
        """
        payload = self.request("POST", path, json_body=body, operation=operation)
        if not isinstance(payload, Mapping):
            raise ZitadelTransportError(f"{operation} did not return a JSON object")
        items: list[dict[str, Any]] = []
        for label in result_field_labels:
            candidate = payload.get(label)
            if isinstance(candidate, list):
                items = [item for item in candidate if isinstance(item, dict)]
                break
        raw_details = payload.get("details")
        details: dict[str, Any] = raw_details if isinstance(raw_details, dict) else {}
        total = details.get("totalResult")
        truncated = isinstance(total, int) and not isinstance(total, bool) and total > len(items)
        return items, details, truncated
