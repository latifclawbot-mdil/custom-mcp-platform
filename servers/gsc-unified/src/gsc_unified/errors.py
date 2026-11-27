"""Error types, output redaction, and truncation for the unified server.

There is exactly one error vocabulary because the MCP caller sees exactly one
server. A call made through the read tools and a call made through the write
tools must be indistinguishable in shape on the wire: same envelope keys, same
stable codes, same redaction. The only difference is which codes can arise.

Where the two original servers differed, this module takes the *stricter*
behaviour, because a merged server must not weaken either half:

* it carries the union of both code sets — the write codes
  ``unexpected_redirect`` and ``ambiguous_outcome`` are new error outcomes
  rather than new privileges, and the read path can never produce them because
  it never sends a mutating verb;
* it truncates like the write server does (``MAX_MESSAGE_LEN`` /
  ``MAX_DETAIL_LEN``), because upstream text is untrusted on the read path too;
* redaction is byte-for-byte the write server's rules, which are a superset of
  the read server's.

Redaction runs on every ``GscError`` at construction, so no error can be
returned to a caller — or logged — before it has been scrubbed.
"""

from __future__ import annotations

import re
from typing import Any, Literal

ErrorCode = Literal[
    "not_configured",
    "site_not_allowed",
    "invalid_argument",
    "bad_request",
    "unauthorized",
    "not_found",
    "rate_limited",
    "upstream_error",
    "network_error",
    "invalid_response",
    "unexpected_redirect",
    "ambiguous_outcome",
]

ERROR_CODES: frozenset[str] = frozenset(
    [
        "not_configured",
        "site_not_allowed",
        "invalid_argument",
        "bad_request",
        "unauthorized",
        "not_found",
        "rate_limited",
        "upstream_error",
        "network_error",
        "invalid_response",
        "unexpected_redirect",
        "ambiguous_outcome",
    ]
)

#: Codes only the write half can produce. Kept explicit so a test can assert the
#: read half never emits one.
WRITE_ONLY_CODES: frozenset[str] = frozenset({"unexpected_redirect", "ambiguous_outcome"})

#: Hard caps on what an envelope may carry. An upstream message or header is
#: untrusted input; without a bound it is reflected verbatim into the calling
#: model's context, where size is a real (cost and prompt-injection) concern.
MAX_MESSAGE_LEN = 4096
MAX_DETAIL_LEN = 512


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    marker = "...[truncated]"
    if limit <= len(marker):
        return text[:limit]
    return text[: limit - len(marker)] + marker


# Ordered: longer, more specific patterns first so a URL is not half-eaten by
# the numeric rule before the URL rule sees it.
_URL_RE = re.compile(r"https?://[^\s\"'<>]+")
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN[^-]*PRIVATE KEY-----.*?(?:-----END[^-]*PRIVATE KEY-----|\Z)",
    re.DOTALL,
)
# A scheme word that carries a credential value: "Bearer <token>",
# "Basic <base64>". Matched as a whole, scheme word included, so the value
# cannot be left behind.
_AUTH_SCHEME_RE = re.compile(
    r"(?i)\b(?:bearer|basic|digest)\b[\s:=]+([^\s\"',;)]+)"
)
# Keywords that are unambiguously credential names -- they do not occur in
# ordinary prose -- so a value separated only by whitespace is still eaten. A
# copula ("is"/"was") is skipped, so "client_secret is s3cr3t" does not leave
# the secret behind after consuming the copula as if it were the value.
_STRONG_KV_RE = re.compile(
    r"(?i)\b(authorization|proxy-authorization|access_token|refresh_token|"
    r"id_token|client_secret|private_key|api[_-]?key|x-api-key)s?\b"
    r"[\s:=]+(?:\b(?:is|was|are|were)\b[\s:=]*)?([^\s\"',;)]+)?"
)
# Keywords that also appear in prose ("token budget", "secret manager"). Only
# an assigned value (":" or "=") is eaten, so such sentences stay readable.
_KV_SECRET_RE = re.compile(
    r"(?i)\b(secret|password|passwd|credential|token)s?\b[\s]*[:=][\s]*"
    r"([^\s\"',;)]+)?"
)
# OAuth/short-lived token shapes that carry their own unmistakable prefix.
_TOKEN_SHAPE_RE = re.compile(r"ya29\.[A-Za-z0-9._\-]+", re.IGNORECASE)
# 12+ digit runs and 4+ digit runs are account/property IDs and numeric tokens.
# Deliberately aggressive: a digit count is not worth leaking for.
_LONG_NUMERIC_RE = re.compile(r"\b\d[\d\-]{10,}\b|\b\d{4,}\b")


def redact(value: Any) -> str:
    """Strip credential-shaped and high-entropy material from ``value``.

    Returns ``""`` for ``None``. Never raises: redaction runs on the error path,
    where a second failure would mask the first.
    """
    if value is None:
        return ""
    if not isinstance(value, str):
        try:
            value = str(value)
        except Exception:  # pragma: no cover - objects with a broken __str__
            return "[unprintable]"

    out = _PRIVATE_KEY_RE.sub("[redacted-private-key]", value)
    out = _URL_RE.sub("[redacted-url]", out)
    out = _AUTH_SCHEME_RE.sub("[redacted-secret]", out)
    out = _TOKEN_SHAPE_RE.sub("[redacted-secret]", out)
    out = _STRONG_KV_RE.sub("[redacted-secret]", out)
    out = _KV_SECRET_RE.sub("[redacted-secret]", out)
    out = _LONG_NUMERIC_RE.sub("[redacted]", out)
    return out


def bounded(value: Any, limit: int, *, redact_first: bool = False) -> str:
    """Coerce ``value`` to ``str`` and truncate it to ``limit`` characters.

    Truncation is marked so a truncated value is not mistaken for the whole.
    Redaction, when requested, happens *before* truncation: truncating first
    could cut a token in half and leave the prefix of a secret behind, which
    the length rule would no longer recognise.
    """
    try:
        text = value if isinstance(value, str) else str(value)
    except Exception:  # pragma: no cover - objects with a broken __str__
        return ""
    if redact_first:
        text = redact(text)
    return _truncate(text, limit)


class GscError(Exception):
    """An error that is safe to return to the MCP caller.

    ``code`` is a stable identifier the caller can branch on; ``message`` is
    already redacted and bounded.
    """

    def __init__(
        self,
        code: ErrorCode,
        message: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        if code not in ERROR_CODES:
            raise ValueError(f"unknown error code: {code!r}")
        self.code = code
        self.message = _truncate(redact(message), MAX_MESSAGE_LEN)
        self.details = {
            k: _truncate(redact(v), MAX_DETAIL_LEN) for k, v in (details or {}).items()
        }
        super().__init__(f"{code}: {self.message}")

    def to_payload(self) -> dict[str, Any]:
        error: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.details:
            error["details"] = self.details
        return {"ok": False, "error": error}


class NotConfiguredError(GscError):
    def __init__(self, message: str) -> None:
        super().__init__("not_configured", message)


class SiteNotAllowedError(GscError):
    def __init__(self, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__("site_not_allowed", message, details)


class InvalidArgumentError(GscError):
    def __init__(self, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__("invalid_argument", message, details)


class AmbiguousOutcomeError(GscError):
    """A write may or may not have been applied upstream.

    Retrying automatically is exactly the wrong response: the effect is
    unknown, so a second request could duplicate or invert the first. The
    caller must reconcile state before deciding.
    """

    def __init__(self, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__("ambiguous_outcome", message, details)


class EmptyAllowlistError(NotConfiguredError):
    """Raised at startup when no property allowlist is configured.

    Subclasses :class:`NotConfiguredError` so callers that only know about the
    general case still catch it, while the entry points can catch this specific
    type to print a startup message and exit non-zero.
    """

    def __init__(self, message: str) -> None:
        super().__init__(message)


class CredentialError(NotConfiguredError):
    """Raised when a usable credential cannot be obtained.

    It is a :class:`NotConfiguredError` — and therefore maps to the
    ``not_configured`` code — because that is the actionable truth: the operator
    has a configuration to fix, and the error message says which variable to
    set. Messages carry provider error *types*, never file paths, principal
    addresses, or token material.
    """

    def __init__(self, message: str) -> None:
        super().__init__(message)


__all__ = [
    "AmbiguousOutcomeError",
    "CredentialError",
    "ERROR_CODES",
    "EmptyAllowlistError",
    "ErrorCode",
    "GscError",
    "InvalidArgumentError",
    "MAX_DETAIL_LEN",
    "MAX_MESSAGE_LEN",
    "NotConfiguredError",
    "SiteNotAllowedError",
    "WRITE_ONLY_CODES",
    "bounded",
    "redact",
]
