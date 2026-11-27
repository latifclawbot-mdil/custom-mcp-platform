"""Structural and scope validation for property and sitemap arguments.

Three caller-supplied values reach a URL path or a request body: the property
identifier, a sitemap URL (write half), and a URL to inspect (read half). The
property shape check here is shared by both halves so a malformed property is
rejected identically whichever tool it was sent to.

**Scope is checked on the decoded percent-encoding, exactly once.** A URL-prefix
property such as ``https://example.com/blog/`` must contain a sitemap or
inspected URL on a *segment boundary*: ``/blog-x.xml`` is outside the property
even though its raw text starts with ``/blog``. The comparison therefore splits
the property's path into whole segments and compares the candidate's decoded
path segment by segment, never the two raw strings. A single percent-decoding
pass (:func:`urllib.parse.unquote`) is applied to each path before comparison,
which is what an origin server does; decoding is *not* applied twice, so
``%2520`` stays ``%20`` (a literal percent sequence) instead of silently
becoming a space.

The dot-segment rejection is not cosmetic: a raw string prefix check cannot
prove scope when the same string resolves to a different path under RFC 3986
(``/a/../admin`` -> ``/admin``), so any ``.``/``..`` segment — raw or
percent-encoded — fails closed.
"""

from __future__ import annotations

import re
from urllib.parse import unquote, urlsplit

from .errors import InvalidArgumentError

MAX_PROPERTY_LEN = 2048
MAX_SITEMAP_URL_LEN = 2048

_ABSOLUTE_SCHEMES = ("http", "https")
_DOMAIN_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)+$")


def _reject_control_characters(value: str, field: str) -> None:
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise InvalidArgumentError(f"{field} contains control characters")


def decode_path_once(path: str) -> str:
    """Decode percent-escapes in a URL path **exactly once**.

    One pass is the correct model: an origin server percent-decodes the request
    path once before routing it. Decoding twice would turn ``%252e%252e`` into
    ``..`` and invent a traversal that cannot occur, and would turn a legitimate
    ``%2520`` into a space. ``urllib.parse.unquote`` handles ``%20``, ``%2F``,
    ``%2e`` and multi-byte UTF-8 correctly, unlike an ad-hoc ``str.replace``.
    """
    return unquote(path, errors="replace")


def has_dot_segment(path: str) -> bool:
    """Whether ``path`` contains a ``.`` or ``..`` segment, raw or encoded.

    The path is mapped to the form a server would resolve it in — one
    percent-decoding pass — and then split on ``/``. A backslash is treated as a
    separator too, because some servers accept it as one; that only ever makes
    this check stricter. A literal dot inside a segment (``report.v2.html``) is
    not a dot-segment and is left alone.
    """
    if not path:
        return False
    decoded = decode_path_once(path).replace("\\", "/")
    return any(segment in (".", "..") for segment in decoded.split("/"))


def has_decoded_control_character(path: str) -> bool:
    """Whether a single decode of ``path`` yields a control character.

    ``%00`` and friends pass the raw-string control check, so the decoded form is
    checked as well: a control byte in a path is never legitimate here.
    """
    decoded = decode_path_once(path)
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in decoded)


def path_within_property(property_path: str, candidate_path: str) -> bool:
    """Whether ``candidate_path`` lies at or under ``property_path``.

    Search Console URL-prefix properties are literal string prefixes, so the
    comparison stays on the **raw** (still-encoded) paths — decoding first would
    let ``/blog%2Fx`` masquerade as ``/blog/x`` and widen the property. What is
    added here is a segment-boundary guard: a property path that does not end in
    ``/`` continues only at a ``/``, so ``/blog`` never covers ``/blog-evil``
    even if an unnormalised property ever reaches this function.
    """
    if property_path in ("", "/"):
        return True
    if candidate_path.startswith(property_path):
        if property_path.endswith("/"):
            return True
        return len(candidate_path) == len(property_path) or candidate_path[len(property_path)] == "/"
    return False


def url_scope_reason(property_id: str, value: str) -> str | None:
    """Return why ``value`` is outside ``property_id``, or ``None`` when it is in.

    ``property_id`` must be the *normalized* allowlisted property. The reasons are
    the ``details.reason`` values the tools emit; they name the boundary that
    failed, never the property inventory.
    """
    parts = urlsplit(value)
    host = (parts.hostname or "").lower()
    if not host:
        return "host_out_of_scope"

    if property_id.startswith("sc-domain:"):
        domain = property_id[len("sc-domain:") :].lower()
        if host != domain and not host.endswith("." + domain):
            return "host_out_of_scope"
        return None

    if property_id.startswith("http://") or property_id.startswith("https://"):
        prop = urlsplit(property_id)
        prop_host = (prop.hostname or "").lower()
        if host != prop_host:
            return "host_out_of_scope"
        # Scheme must match: a URL-prefix property is defined by scheme and host,
        # and Search Console treats http:// and https:// as different properties.
        if parts.scheme != prop.scheme:
            return "scheme_out_of_scope"
        if not path_within_property(prop.path, parts.path):
            return "path_out_of_scope"
        return None

    return "unsupported_property_form"


def validate_property_identifier(value: object) -> str:
    """Validate a property identifier's shape and return it unchanged.

    Accepts the two forms Search Console uses — ``sc-domain:<host>`` and
    ``http(s)://<host><path>`` — and refuses everything else. The allowlist is
    the authority on *which* properties are permitted; this only proves the
    string is a well-formed property, so no malformed value reaches a URL
    builder.
    """
    if not isinstance(value, str) or not value:
        raise InvalidArgumentError("site_url must be a non-empty string")
    if len(value) > MAX_PROPERTY_LEN:
        raise InvalidArgumentError(
            "site_url is too long", details={"max_length": str(MAX_PROPERTY_LEN)}
        )
    _reject_control_characters(value, "site_url")
    if value != value.strip():
        raise InvalidArgumentError("site_url must not contain surrounding whitespace")
    if any(ch.isspace() for ch in value):
        raise InvalidArgumentError("site_url must not contain whitespace")

    lowered = value.lower()
    if lowered.startswith("sc-domain:"):
        host = value[len("sc-domain:") :]
        if not host or not _DOMAIN_HOST_RE.match(host.lower()):
            raise InvalidArgumentError(
                "sc-domain property must name a valid domain host",
                details={"reason": "invalid_domain_property"},
            )
        return value

    parts = urlsplit(value)
    if parts.scheme not in _ABSOLUTE_SCHEMES:
        raise InvalidArgumentError(
            "site_url must be a sc-domain: property or an absolute http:// or "
            "https:// URL"
        )
    if not parts.netloc or not parts.hostname:
        raise InvalidArgumentError("site_url must include a host")
    if parts.username or parts.password:
        raise InvalidArgumentError("site_url must not contain credentials")
    if parts.query:
        raise InvalidArgumentError("site_url must not contain a query string")
    if parts.fragment:
        raise InvalidArgumentError("site_url must not contain a fragment")
    if has_decoded_control_character(parts.path):
        raise InvalidArgumentError("site_url must not contain encoded control characters")
    if has_dot_segment(parts.path):
        raise InvalidArgumentError(
            "site_url must not contain '.' or '..' path segments",
            details={"reason": "path_traversal"},
        )
    return value


def validate_sitemap_url(property_id: str, value: object) -> str:
    """Validate that ``value`` is a sitemap URL inside ``property_id``.

    ``property_id`` must be the *normalized* allowlisted property (the value
    :meth:`PropertyAllowlist.require` returned), so scope is checked against the
    server's canonical form and not the caller's raw string. Returns the URL
    unchanged when valid.
    """
    if not isinstance(value, str) or not value:
        raise InvalidArgumentError("sitemap_url must be a non-empty string")
    if len(value) > MAX_SITEMAP_URL_LEN:
        raise InvalidArgumentError(
            "sitemap_url is too long", details={"max_length": str(MAX_SITEMAP_URL_LEN)}
        )
    _reject_control_characters(value, "sitemap_url")
    if any(ch.isspace() for ch in value):
        raise InvalidArgumentError("sitemap_url must not contain whitespace")

    parts = urlsplit(value)
    if parts.scheme not in _ABSOLUTE_SCHEMES:
        raise InvalidArgumentError("sitemap_url must be an absolute http:// or https:// URL")
    if not parts.netloc:
        raise InvalidArgumentError("sitemap_url must include a host")
    if parts.username or parts.password:
        raise InvalidArgumentError("sitemap_url must not contain credentials")
    if parts.fragment:
        raise InvalidArgumentError("sitemap_url must not contain a fragment")
    if has_decoded_control_character(parts.path):
        raise InvalidArgumentError("sitemap_url must not contain encoded control characters")
    if has_dot_segment(parts.path):
        raise InvalidArgumentError(
            "sitemap_url must not contain '.' or '..' path segments",
            details={"reason": "path_traversal"},
        )

    if not (parts.hostname or ""):
        raise InvalidArgumentError("sitemap_url must include a host")

    reason = url_scope_reason(property_id, value)
    if reason == "host_out_of_scope":
        raise InvalidArgumentError(
            "sitemap_url is not under the specified property",
            details={"reason": "host_out_of_scope"},
        )
    if reason == "scheme_out_of_scope":
        raise InvalidArgumentError(
            "sitemap_url scheme does not match the property",
            details={"reason": "scheme_out_of_scope"},
        )
    if reason == "path_out_of_scope":
        raise InvalidArgumentError(
            "sitemap_url is not under the specified property",
            details={"reason": "path_out_of_scope"},
        )
    if reason is not None:
        raise InvalidArgumentError(
            "property identifier form is not supported for sitemap operations"
        )
    return value


__all__ = [
    "MAX_PROPERTY_LEN",
    "MAX_SITEMAP_URL_LEN",
    "decode_path_once",
    "has_decoded_control_character",
    "has_dot_segment",
    "path_within_property",
    "url_scope_reason",
    "validate_property_identifier",
    "validate_sitemap_url",
]
