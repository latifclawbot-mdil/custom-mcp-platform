"""One canonical form for a call's arguments — shared by the server and the signer.

Why this module exists
----------------------
A write is approved by digest. If the digest were taken over the arguments as
they arrived (``" a, b "``) but the handler executed something else
(``["a", "b"]``), the approval would bind a *rendering*, not the call. The
plan, the approval and the execution must therefore be three views of one
value, and that value has to be computed once, before the digest is taken, on
both sides of the gate:

* the server normalises in ``dispatch`` and uses only the result for the plan,
  the digest, the approval check and the handler;
* the signer normalises the arguments file the same way, so the digest it
  signs is the digest the server recomputes.

What normalisation does — and does not — do
-------------------------------------------
It trims surrounding **ASCII** whitespace from every string, turns a list
argument's comma-separated string form into the list the handler would build,
and refuses shapes that cannot be normalised unambiguously (non-string list
items, empty list items, repeated list items, control characters, unknown
argument names).

There is exactly one exception, declared per operation in
:data:`PUBLIC_PEM_ARGUMENTS`: a public key PEM block is multi-line by definition,
so it is canonicalised by :func:`public_key_pem` instead of the generic string
rule. That function still refuses every character the generic rule refuses —
including a CR that is not part of a CRLF — and accepts only one ``PUBLIC KEY``
or ``RSA PUBLIC KEY`` block, never a private label. The exception is per
operation and per argument, so no other field gains a line break.

Only ASCII whitespace is trimmed because that is the only whitespace HTTP and
JSON users routinely add by accident, and because it is the only whitespace
whose removal the handler reproduces. ``str.strip`` would also remove
``U+00A0 NO-BREAK SPACE``, ``U+3000 IDEOGRAPHIC SPACE`` and the like, which are
*content* in exactly the fields this server writes (a Japanese name, a plate
number); silently deleting them would approve and execute a different name
from the one written. For the same reason a string that is empty after trimming
is refused, never dropped: an approval that silently removed a field the
operator wrote would not be the call they saw.

It never changes a value's meaning: ``"Ada"`` and ``" Ada "`` are the same name
to the handler, so they are one argument here; ``"Ada"`` and ``"ada"`` are not,
and are left alone. Case is never folded.

Refusing is always preferred to guessing: an input this module cannot
canonicalise is an error the caller sees, not a silently rewritten call.
"""

from __future__ import annotations

import base64
import binascii
import datetime as _dt
import re
import textwrap
from typing import Any, Callable, Mapping

__all__ = [
    "ArgumentError",
    "BOOLEAN_ARGUMENTS",
    "ENUM_ARGUMENTS",
    "ENUM_LIST_ARGUMENTS",
    "EXCLUSIVE_ARGUMENTS",
    "ID_PATTERN",
    "IDENTIFIER",
    "LIST_FIELDS",
    "PUBLIC_PEM_ARGUMENTS",
    "PUBLIC_PEM_MAX_BYTES",
    "REJECTED_CHARACTERS",
    "ROLE_KEY",
    "STRING_LIMITS",
    "URI_LIST_ARGUMENTS",
    "contains_control_characters",
    "normalize",
    "parse_timestamp",
    "public_key_pem",
    "role_key",
    "role_keys",
    "trim",
    "validate",
    "validate_enum_list",
    "validate_redirect_uris",
]

#: Operation name → argument names that accept a comma-separated string as well
#: as a list. The handler's own coercion (``_role_keys``) must agree with this;
#: a test asserts that the two produce the same list for the same input.
LIST_FIELDS: dict[str, frozenset[str]] = {
    "zitadel_create_authorization": frozenset({"role_keys"}),
    # Enum lists only: a comma is not a legal URI character in a redirect, so
    # redirect_uris is deliberately NOT here — it must be a JSON array, and a
    # string form is refused rather than split into a different set of URIs.
    "zitadel_create_oidc_application": frozenset({"response_types", "grant_types"}),
}

#: Operation → enum-valued argument → the values the pinned protos define.
#: Scoped per operation because ``auth_method_type`` means a different enum on
#: an API application (``API_AUTH_METHOD_TYPE_*``) than on an OIDC one
#: (``OIDC_AUTH_METHOD_TYPE_*``); one field-name-keyed table would conflate them.
_PRIVATE_LABELING_SETTINGS = frozenset(
    {
        "PRIVATE_LABELING_SETTING_UNSPECIFIED",
        "PRIVATE_LABELING_SETTING_ENFORCE_PROJECT_RESOURCE_OWNER_POLICY",
        "PRIVATE_LABELING_SETTING_ALLOW_LOGIN_USER_RESOURCE_OWNER_POLICY",
    }
)

ENUM_ARGUMENTS: dict[str, dict[str, frozenset[str]]] = {
    "zitadel_create_project": {"private_labeling_setting": _PRIVATE_LABELING_SETTINGS},
    "zitadel_update_project": {"private_labeling_setting": _PRIVATE_LABELING_SETTINGS},
    "zitadel_list_project_roles": {
        "match": frozenset(
            {
                "TEXT_FILTER_METHOD_EQUALS",
                "TEXT_FILTER_METHOD_EQUALS_IGNORE_CASE",
                "TEXT_FILTER_METHOD_STARTS_WITH",
                "TEXT_FILTER_METHOD_STARTS_WITH_IGNORE_CASE",
                "TEXT_FILTER_METHOD_CONTAINS",
                "TEXT_FILTER_METHOD_CONTAINS_IGNORE_CASE",
                "TEXT_FILTER_METHOD_ENDS_WITH",
                "TEXT_FILTER_METHOD_ENDS_WITH_IGNORE_CASE",
            }
        )
    },
    "zitadel_create_oidc_application": {
        "application_type": frozenset(
            {"OIDC_APP_TYPE_WEB", "OIDC_APP_TYPE_USER_AGENT", "OIDC_APP_TYPE_NATIVE"}
        ),
        "auth_method_type": frozenset(
            {
                "OIDC_AUTH_METHOD_TYPE_BASIC",
                "OIDC_AUTH_METHOD_TYPE_POST",
                "OIDC_AUTH_METHOD_TYPE_NONE",
                "OIDC_AUTH_METHOD_TYPE_PRIVATE_KEY_JWT",
            }
        ),
        "access_token_type": frozenset({"OIDC_TOKEN_TYPE_BEARER", "OIDC_TOKEN_TYPE_JWT"}),
    },
}

#: Operation → list-valued arguments whose items are enum names.
ENUM_LIST_ARGUMENTS: dict[str, dict[str, frozenset[str]]] = {
    "zitadel_create_oidc_application": {
        # OIDC_RESPONSE_TYPE_UNSPECIFIED is explicitly not allowed by the
        # proto's validate rule, so it is not in the accepted set.
        "response_types": frozenset(
            {
                "OIDC_RESPONSE_TYPE_CODE",
                "OIDC_RESPONSE_TYPE_ID_TOKEN",
                "OIDC_RESPONSE_TYPE_ID_TOKEN_TOKEN",
            }
        ),
        "grant_types": frozenset(
            {
                "OIDC_GRANT_TYPE_AUTHORIZATION_CODE",
                "OIDC_GRANT_TYPE_IMPLICIT",
                "OIDC_GRANT_TYPE_REFRESH_TOKEN",
                "OIDC_GRANT_TYPE_DEVICE_CODE",
                "OIDC_GRANT_TYPE_TOKEN_EXCHANGE",
            }
        ),
    }
}

#: Operation → list-valued arguments whose items are redirect URIs.
URI_LIST_ARGUMENTS: dict[str, frozenset[str]] = {
    "zitadel_create_oidc_application": frozenset(
        {"redirect_uris", "post_logout_redirect_uris"}
    )
}

#: Operation → string-valued argument → the maximum length the pinned proto
#: allows. Checked before a plan so a signed approval can never be minted for a
#: value the provider would reject (and so a JSON object in a string slot is
#: refused before it can be canonicalised into anything).
STRING_LIMITS: dict[str, dict[str, int]] = {
    "zitadel_create_project": {"name": 200},
    "zitadel_update_project": {"name": 200},
    "zitadel_add_project_role": {"display_name": 200, "group": 200},
    "zitadel_list_project_roles": {"role_key": 200, "display_name": 200},
    "zitadel_create_oidc_application": {"name": 200},
}

#: Operation → argument pairs that are alternatives, not a conjunction. The
#: pinned protos model these as a ``oneof``; sending both would make the
#: instance pick one and silently ignore the other, so it is refused here.
EXCLUSIVE_ARGUMENTS: dict[str, tuple[tuple[str, str], ...]] = {
    "zitadel_list_project_roles": (("role_key", "display_name"),),
}

#: Trimmed from the ends of every string, and the only whitespace that may
#: separate the items of a comma-separated list. Deliberately ASCII: Python's
#: ``\s``/``str.strip`` also match U+00A0, U+2000–U+200A, U+3000, ... which are
#: meaningful inside the names and descriptions this server writes.
_ASCII_WHITESPACE = " \t\n\r\v\f"


def trim(value: str) -> str:
    """Strip ASCII whitespace only; leave every other character untouched."""
    return value.strip(_ASCII_WHITESPACE)


# -- characters that must never reach a plan or a request -------------------
#
# The plan is line-oriented JSON shown to a human. A string carrying a line
# break, a tab, or a Unicode line/paragraph separator (U+0085 NEL, U+2028,
# U+2029) can make the plan render as lines that are not the argument, so
# they are refused rather than trimmed (an inner break cannot be trimmed away).
# The C0 block (except tab, which is trimmed when it only pads a value) and DEL
# cover escape sequences and NULs.

#: The always-refused characters, as a regex character class. Tab is handled
#: separately: it is trimmed at the edges but refused inside a string.
REJECTED_CHARACTERS = re.compile(
    "[\\x00-\\x08\\x0a-\\x1f\\x7f-\\x9f\\u2028\\u2029\\ufeff"
    # Invisible format characters. Each can make the plan a human reads render
    # differently from the argument that is sent: bidi overrides and isolates
    # reorder text, marks and zero-width characters hide boundaries, and a soft
    # hyphen adds a line-break opportunity that is not in the value.
    "\\u00ad\\u061c\\u200b\\u200e\\u200f\\u202a-\\u202e\\u2060-\\u2069"
    # Lone surrogates (D800-DFFF) cannot be encoded to UTF-8: httpx would raise
    # mid-request, after the approval nonce was spent, and the write outcome
    # would be unknown. Refuse them with the rest of the unprintables.
    "\\ud800-\\udfff]"
)
_CONTROL_NAMES: dict[str, str] = {
    "\t": "U+0009 TAB",
    "\n": "U+000A LINE FEED",
    "\x0b": "U+000B LINE TABULATION",
    "\x0c": "U+000C FORM FEED",
    "\r": "U+000D CARRIAGE RETURN",
    "\x85": "U+0085 NEXT LINE",
    "\u2028": "U+2028 LINE SEPARATOR",
    "\u2029": "U+2029 PARAGRAPH SEPARATOR",
    "\ufeff": "U+FEFF ZERO WIDTH NO-BREAK SPACE",
}


class ArgumentError(RuntimeError):
    """An argument cannot be canonicalised. The message is safe to show.

    ``field`` names the argument (or its dotted path) that was refused, when
    known, so the server can say *which* value is invalid without echoing it.
    """

    def __init__(self, message: str, *, field: str | None = None) -> None:
        super().__init__(message)
        self.field = field


def _rejected_character(value: str) -> str | None:
    """The first character of ``value`` this module refuses, if any."""
    if "\t" in value.strip(_ASCII_WHITESPACE):
        # Tab is allowed as padding, never as content.
        return "\t"
    match = REJECTED_CHARACTERS.search(value)
    return match.group(0) if match else None


def contains_control_characters(value: Any) -> bool:
    """True if any string in ``value`` carries a refused character.

    Handlers strip surrounding whitespace but not inner control characters. A
    carriage return or escape sequence inside an argument would let the plan a
    human reads render differently from the string that is sent, so it is
    refused rather than trimmed.
    """
    if isinstance(value, str):
        return _rejected_character(value) is not None
    if isinstance(value, Mapping):
        return any(contains_control_characters(item) for item in value.values())
    if isinstance(value, (list, tuple)):
        return any(contains_control_characters(item) for item in value)
    return False


def _refuse_characters(value: str, *, field: str) -> str:
    bad = _rejected_character(value)
    if bad is not None:
        name = _CONTROL_NAMES.get(bad) or f"U+{ord(bad):04X}"
        raise ArgumentError(
            f"{field} must not contain control characters or line breaks ({name})",
            field=field,
        )
    return value


def _canonical_list(field: str, value: Any) -> list[str]:
    if isinstance(value, str):
        value = value.split(",")
    if not isinstance(value, (list, tuple)):
        raise ArgumentError(
            f"{field} must be a list of strings (or a comma-separated string)", field=field
        )
    cleaned: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ArgumentError(f"{field} must be a list of strings", field=field)
        item = _refuse_characters(trim(item), field=field)
        if not item:
            raise ArgumentError(f"{field} must not contain an empty value", field=field)
        if item in cleaned:
            # Refused, not deduplicated: an approval that silently dropped a
            # value the operator wrote would not be the call they saw.
            raise ArgumentError(f"{field} must not repeat a value ({item!r})", field=field)
        cleaned.append(item)
    return cleaned


def _canonical_value(value: Any, *, field: str) -> Any:
    if isinstance(value, str):
        value = _refuse_characters(value, field=field)
        trimmed = trim(value)
        if not trimmed and value:
            # " " -> "" would otherwise drop a field the caller supplied, or
            # turn a *required* value into a "missing" one only after the
            # whitespace-only checks ran. Refusing is the honest answer.
            raise ArgumentError(
                f"{field} must not be empty or whitespace-only", field=field
            )
        return trimmed
    if isinstance(value, Mapping):
        return {
            str(key): _canonical_value(item, field=f"{field}.{key}") for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_canonical_value(item, field=f"{field}[{index}]") for index, item in enumerate(value)]
    # int/bool/None keep their value; a float or other scalar is left for the
    # operation's own validator to accept or refuse.
    return value


#: Operation → arguments that carry a PEM block. A public key is public
#: material — it is sent to the instance by design and encrypted in transit — so
#: it is the one place a multi-line value is legal. Scoped per operation like
#: every other rule table here. :func:`public_key_pem` is the only
#: authority on what the block may contain, and
#: :func:`~zitadel_ops.operations._public_key_argument` runs the same one on the
#: canonical text before the request body is built.
PUBLIC_PEM_ARGUMENTS: dict[str, frozenset[str]] = {
    # ``zitadel_create_machine_key`` with a detached public key: ZITADEL keeps
    # only the public half and issues no private key, so nothing is written to
    # a secret destination.
    "zitadel_create_machine_key": frozenset({"public_key"}),
}

#: Largest decoded public key accepted, matching the handler's own bound.
PUBLIC_PEM_MAX_BYTES = 8192
#: One base64 body line: the RFC 4648 alphabet (a PEM body may carry ``^`` in
#: place of ``+`` on mainframes), padding only at the end, at most 76 columns as
#: RFC 7468 allows. Nothing else — no ``-``, so a second armouring line can never
#: hide inside the body.
_PEM_BODY_LINE = re.compile(r"[A-Za-z0-9+/^]{1,76}={0,2}")
_PEM_BEGIN_LINE = re.compile(r"-----BEGIN (?P<label>[A-Z0-9 ]{1,64})-----")
_PEM_END_LINE = re.compile(r"-----END (?P<label>[A-Z0-9 ]{1,64})-----")
#: The one structural character a PEM block *needs*: the line break. It is
#: allowed for this value only, and only as LF or CRLF between lines. A CR not
#: followed by LF, a bare control character and every other entry of
#: :data:`REJECTED_CHARACTERS` still refuse the value.
_PEM_STRUCTURAL_NEWLINES = re.compile(r"\r?\n")


def _pem_lines(text: str) -> list[str]:
    """The block's lines, CRLF folded and surrounding blanks removed."""
    return [line.strip(" \t") for line in text.replace("\r\n", "\n").split("\n")]


def _pem_labels(lines: list[str]) -> list[str]:
    """Every ``BEGIN``/``END`` label among ``lines``, in order.

    Used only to say *what* was refused (``PRIVATE KEY``, ``CERTIFICATE``, a
    second block) — a label is the armouring word, never key material, so
    naming it is safe.
    """
    labels: list[str] = []
    for line in lines:
        for pattern in (_PEM_BEGIN_LINE, _PEM_END_LINE):
            match = pattern.fullmatch(line)
            if match is not None:
                labels.append(match.group("label"))
    return labels


def public_key_pem(value: Any, *, field: str = "public_key") -> str:
    """Validate and canonicalise a public key PEM block.

    The accepted shape is exactly one armoured block — ``PUBLIC KEY``
    (SubjectPublicKeyInfo) or ``RSA PUBLIC KEY`` (PKCS#1) — with base64 body
    lines, surrounded by no more than blank space. The result is rendered with
    LF line endings, a 64-column body and a single trailing newline, so every
    spelling of the same key becomes one argument (one digest) and the bytes
    sent are the bytes the digest bound.

    Refused, with a message that names the field and never echoes the value:

    * a private key of any kind, by label, before its body is examined;
    * any other PEM label (a certificate, parameters), a second block, or
      BEGIN/END lines that do not match;
    * control characters, line/paragraph separators, BOM, bidi overrides and
      the other invisible format characters :data:`REJECTED_CHARACTERS`
      refuses (LF and CRLF between lines are the only breaks allowed);
    * a body that is not one canonical base64 string, or is larger than 8192
      bytes once decoded.
    """
    if not isinstance(value, str):
        raise ArgumentError(f"{field} must be a PEM string", field=field)
    bad = REJECTED_CHARACTERS.search(_PEM_STRUCTURAL_NEWLINES.sub("", value))
    if bad is not None:
        name = _CONTROL_NAMES.get(bad.group(0)) or f"U+{ord(bad.group(0)):04X}"
        raise ArgumentError(
            f"{field} must not contain control characters or line breaks ({name}); "
            "a PEM public key uses lines ending in LF",
            field=field,
        )
    lines = _pem_lines(value)
    # Blank space before and after the block is what a paste adds; it is dropped.
    while lines and not lines[0]:
        lines.pop(0)
    while lines and not lines[-1]:
        lines.pop()
    if len(lines) < 3:
        raise ArgumentError(
            f"{field} must be a PEM public key block ('-----BEGIN PUBLIC KEY-----' … "
            "'-----END PUBLIC KEY-----'); base64 encoding is done by this server",
            field=field,
        )
    begin = _PEM_BEGIN_LINE.fullmatch(lines[0])
    end = _PEM_END_LINE.fullmatch(lines[-1])
    if begin is None or end is None:
        labels = sorted(set(_pem_labels(lines)))
        raise ArgumentError(
            f"{field} must start with a '-----BEGIN …-----' line and end with the "
            "matching '-----END …-----' line"
            + (f"; got labels {', '.join(labels)}" if labels else ""),
            field=field,
        )
    label = begin.group("label")
    closing = end.group("label")
    extra = [
        line
        for line in lines[1:-1]
        if _PEM_BEGIN_LINE.fullmatch(line) or _PEM_END_LINE.fullmatch(line)
    ]
    if extra or label != closing:
        labels = sorted(set(_pem_labels([lines[0], *extra, lines[-1]])))
        raise ArgumentError(
            f"{field} must be exactly one PEM block; found labels "
            f"{', '.join(labels)} - a second armouring line (a private key, another "
            "key, or a chain) is inside or adjacent to this block",
            field=field,
        )
    if "PRIVATE" in label:
        # By label, before the body is looked at: the refusal never depends on
        # the key material and never quotes it.
        raise ArgumentError(
            f"{field} must be the PUBLIC half only; a private key must never be sent "
            "to the instance",
            field=field,
        )
    if label not in ("PUBLIC KEY", "RSA PUBLIC KEY"):
        raise ArgumentError(
            f"{field} must be a 'PUBLIC KEY' or 'RSA PUBLIC KEY' PEM block "
            f"(got '{label}'); only a detached public key is accepted here",
            field=field,
        )
    body_lines = lines[1:-1]
    for line in body_lines:
        if not line:
            raise ArgumentError(
                f"{field} must not contain a blank line inside the PEM block", field=field
            )
        if not _PEM_BODY_LINE.fullmatch(line):
            if line.startswith("-----"):
                raise ArgumentError(
                    f"{field} must be exactly one PEM block; a second armouring line "
                    f"('{label}') was found inside it",
                    field=field,
                )
            raise ArgumentError(
                f"{field} is not valid base64 PEM content: each body line is 1..76 "
                "characters of base64 with no spaces inside a line",
                field=field,
            )
    body = "".join(body_lines)
    standard = body.replace("^", "+")
    try:
        raw = base64.b64decode(standard, validate=True)
    except (binascii.Error, ValueError):
        raise ArgumentError(f"{field} is not valid base64 PEM content", field=field) from None
    if not raw:
        raise ArgumentError(f"{field} carries an empty PEM body", field=field)
    if base64.b64encode(raw).decode("ascii") != standard:
        # Only one encoding of these bytes is canonical: padding omissions and
        # non-zero trailing bits would otherwise make two spellings, two digests.
        raise ArgumentError(f"{field} is not canonical base64 PEM content", field=field)
    if len(raw) > PUBLIC_PEM_MAX_BYTES:
        raise ArgumentError(
            f"{field} is larger than {PUBLIC_PEM_MAX_BYTES} bytes", field=field
        )
    rendered = [f"-----BEGIN {label}-----", *textwrap.wrap(standard, 64), f"-----END {label}-----"]
    return "\n".join(rendered) + "\n"


def normalize(
    operation: str,
    arguments: Mapping[str, Any],
    *,
    accepted: frozenset[str] | None = None,
) -> dict[str, Any]:
    """Return the single canonical form of ``arguments`` for ``operation``.

    ``accepted`` is the operation's declared argument set. When it is given, an
    undeclared name is refused instead of being carried into a digest that
    would then not match the call; ``None`` (the signer's case) normalises
    generically and leaves the name check to the server.
    """
    if not isinstance(arguments, Mapping):
        raise ArgumentError("arguments must be an object")
    list_fields = LIST_FIELDS.get(operation, frozenset())
    pem_fields = PUBLIC_PEM_ARGUMENTS.get(operation, frozenset())
    canonical: dict[str, Any] = {}
    for key, value in arguments.items():
        if key == "approval":
            # Never part of a digest, and an approved call carries no token.
            continue
        if not isinstance(key, str) or not key:
            raise ArgumentError("argument names must be non-empty strings")
        if accepted is not None and key not in accepted:
            raise ArgumentError(f"unknown argument {key!r}", field=key)
        if value is None:
            continue
        if key in list_fields:
            canonical[key] = _canonical_list(key, value)
        elif key in pem_fields and isinstance(value, str):
            # A PEM block is multi-line by definition, so the general rule
            # (refuse inner line breaks) would make the one accepted form
            # unreachable. Its own parser validates the block, renders one
            # fixed line-ending style and refuses a private key.
            canonical[key] = public_key_pem(value, field=key)
        else:
            canonical[key] = _canonical_value(value, field=key)
    if "expiration_date" in canonical:
        # One rendering for plan, digest and body: ``2027-01-01T00:00:00.000Z``
        # and ``2027-01-01T00:00:00Z`` are the same instant, so they must be one
        # argument or an approver would sign a string the body does not carry.
        try:
            canonical["expiration_date"] = canonical_timestamp(canonical["expiration_date"])
        except ArgumentError:
            # Leave the refusal to validate()/the handler so the field is named
            # once, with the same message in the plan path and the execution path.
            pass
    return canonical


# -- types and formats an operation cares about -----------------------------
#
# These are the *handler's* rules, lifted out of the handlers so the server can
# apply them to the canonical arguments **before** it prints a plan or spends
# an approval nonce. The signer applies the same rules, so an approval is never
# issued for a call the server would refuse. A handler calls them again: that
# second call is the authority (it runs against the values actually sent), and
# a test asserts the two layers agree.

#: ZITADEL ids are numeric (instance, org, user, project). Anything else is
#: refused before it is interpolated into a URL path.
ID_PATTERN = re.compile(r"^[0-9]{1,200}$")
_ID = ID_PATTERN
#: Project grantees are addressed by numeric org id; a role key is a short
#: token ZITADEL accepts in tokens, so it is constrained to a safe charset.
ROLE_KEY = re.compile(r"^[A-Za-z0-9._:-]{1,200}$")
_IDENTIFIER_FIELD = re.compile(r"(^|^.*\.)([a-z0-9]+_id|userID)$")

_ARGUMENT_TYPES: dict[str, str] = {
    "mark_email_verified": "boolean",
    "offset": "integer",
    "page_size": "integer",
}

#: Boolean arguments per operation. Scoped by operation for the same reason as
#: :data:`ENUM_ARGUMENTS`: ``auth_method_type``-style names collide across tools,
#: and a blanket field-name table would apply one tool's type rule to another's
#: argument of the same name.
BOOLEAN_ARGUMENTS: dict[str, frozenset[str]] = {
    "zitadel_create_project": frozenset(
        {"project_role_assertion", "authorization_required", "project_access_required"}
    ),
    "zitadel_update_project": frozenset(
        {"project_role_assertion", "authorization_required", "project_access_required"}
    ),
    "zitadel_create_oidc_application": frozenset(
        {
            "development_mode",
            "access_token_role_assertion",
            "id_token_role_assertion",
        }
    ),
}

_INTEGER_RANGES: dict[str, tuple[int, int]] = {
    "offset": (0, 1_000_000),
    "page_size": (1, 1000),
}

_ID_ARGUMENTS: dict[str, str] = {
    "user_id": "user_id",
    "project_id": "project_id",
    "organization_id": "organization_id",
    "application_id": "application_id",
}

#: Arguments carrying a ``google.protobuf.Timestamp`` for a provider that insists
#: the value be present and in the future (``AddKeyRequest.expiration_date``,
#: ``AddPersonalAccessTokenRequest.expiration_date``: ``timestamp.required``).
#: They are validated here *and* by the handler, so a malformed date is refused
#: before a plan is printed or an approval nonce is spent.
_TIMESTAMP_ARGUMENTS: dict[str, str] = {
    "expiration_date": "expiration_date",
}

#: The only timestamp form accepted: RFC 3339 in UTC, which is exactly what the
#: protojson mapping for ``google.protobuf.Timestamp`` renders and what ZITADEL's
#: own API examples show (``2027-01-01T00:00:00Z``). A local offset would make
#: the plan show a value whose meaning depends on who reads it.
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$")


def parse_timestamp(value: Any, *, field: str = "expiration_date", now: _dt.datetime | None = None) -> _dt.datetime:
    """Parse an RFC 3339 UTC timestamp; refuse anything else, past included.

    Returns a timezone-aware UTC ``datetime``. The rules a handler applies:
    the exact shape above, a real calendar instant, and strictly in the future
    (a key or PAT issued already expired would be a silent no-op). No upper
    bound is imposed beyond the calendar: the plan shows the exact date, and a
    deployment that wants a rotation horizon can enforce it at the gateway.
    """
    if not isinstance(value, str):
        raise ArgumentError(f"{field} must be an RFC 3339 UTC string (for example 2027-01-01T00:00:00Z)", field=field)
    text = trim(value)
    if not _TIMESTAMP.fullmatch(text):
        raise ArgumentError(
            f"{field} must be an RFC 3339 UTC timestamp with a trailing Z (for example 2027-01-01T00:00:00Z)",
            field=field,
        )
    try:
        parsed = _dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise ArgumentError(f"{field} is not a real calendar instant", field=field) from None
    if parsed.tzinfo is None:  # pragma: no cover - the Z suffix guarantees tz
        raise ArgumentError(f"{field} must carry a UTC offset", field=field)
    reference = now or _dt.datetime.now(_dt.timezone.utc)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=_dt.timezone.utc)
    if parsed <= reference:
        raise ArgumentError(f"{field} must be in the future; the provider rejects an already-expired expiry", field=field)
    return parsed.astimezone(_dt.timezone.utc)


def canonical_timestamp(value: Any, *, field: str = "expiration_date", now: _dt.datetime | None = None) -> str:
    """The one rendering of a timestamp that the plan, digest and body share.

    Sub-second precision is kept when it is present (``.500Z`` and ``.5Z`` are
    the same instant and render identically), because dropping it would execute
    a slightly different expiry from the one the plan showed.
    """
    parsed = parse_timestamp(value, field=field, now=now)
    if parsed.microsecond:
        return parsed.isoformat(timespec="microseconds").replace("+00:00", "Z")
    return parsed.strftime("%Y-%m-%dT%H:%M:%SZ")


def _identifier_paths(operation: str, arguments: Mapping[str, Any]) -> list[tuple[str, Any]]:
    """Every ``*_id`` leaf anywhere in the canonical arguments.

    A shallow copy of the operation's generic rule: an id field is numeric by
    the provider's own contract, at any depth (the handlers read them at the
    top level, but the plan must not carry a different claim than the digest).
    """
    del operation  # one rule for every operation; kept for a future exception list
    found: list[tuple[str, Any]] = []

    def walk(value: Any, path: str) -> None:
        if isinstance(value, Mapping):
            for key, item in value.items():
                child = f"{path}.{key}" if path else str(key)
                walk(item, child)
        elif isinstance(value, list):
            for index, item in enumerate(value):
                walk(item, f"{path}[{index}]")
        elif path and _IDENTIFIER_FIELD.fullmatch(path.rsplit("[", 1)[0]):
            found.append((path, value))

    walk(arguments, "")
    return found


def role_key(value: Any, *, field: str = "role_key") -> str:
    """Validate one role key against the role-key charset (ZITADEL's contract)."""
    if not isinstance(value, str):
        raise ArgumentError(f"{field} must be a string", field=field)
    key = trim(value)
    if not ROLE_KEY.fullmatch(key):
        raise ArgumentError(
            f"{field} must be 1..200 characters of [A-Za-z0-9._:-]", field=field
        )
    return key


def validate_enum_list(field: str, value: Any, allowed: frozenset[str]) -> None:
    """Every item of ``value`` must be one of ``allowed`` (proto enum names)."""
    items = value
    if isinstance(items, str):
        items = items.split(",")
    if not isinstance(items, (list, tuple)) or not items:
        raise ArgumentError(
            f"{field} must be a non-empty list of enum names (or a comma-separated string)",
            field=field,
        )
    for index, item in enumerate(items):
        if not isinstance(item, str):
            raise ArgumentError(f"{field} must be a list of strings", field=field)
        item = trim(item)
        if not item:
            raise ArgumentError(f"{field} must not contain an empty value", field=field)
        if item not in allowed:
            # The refused value is not echoed: an enum name is short and could
            # itself be attacker-chosen text placed on a plan a human reads.
            raise ArgumentError(
                f"{field}[{index}] is not a value this API accepts for {field}; "
                f"accepted: {', '.join(sorted(allowed))}",
                field=field,
            )


#: A redirect URI: ``scheme://rest`` or a native-app custom scheme
#: (``com.example.app:/callback``), no whitespace, no control characters,
#: bounded length. The scheme must be a registered-RFC-3986 shape.
_REDIRECT_URI = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]{1,31}:[^\s]{0,1999}$")


def validate_redirect_uris(field: str, value: Any) -> None:
    """Every redirect URI must be an absolute URI with a scheme ZITADEL accepts.

    A JSON array is required. A comma-separated string is refused rather than
    split: a comma is a legal character inside a URI, so splitting it would
    send a different set of URIs than the caller wrote — and the digest would
    bind the string while the request carried the pieces.
    """
    items = value
    if isinstance(items, str):
        raise ArgumentError(f"{field} must be a list of URIs, not a string", field=field)
    if not isinstance(items, (list, tuple)) or not items:
        raise ArgumentError(f"{field} must be a non-empty list of URIs", field=field)
    if len(items) > 20:
        raise ArgumentError(f"{field} must contain at most 20 URIs", field=field)
    for index, item in enumerate(items):
        if not isinstance(item, str):
            raise ArgumentError(f"{field} must be a list of strings", field=field)
        uri = trim(item)
        if not _REDIRECT_URI.fullmatch(uri):
            raise ArgumentError(
                f"{field}[{index}] must be an absolute URI with a scheme "
                "(for example https://app.example.org/callback)",
                field=field,
            )


def validate(operation: str, arguments: Mapping[str, Any]) -> None:
    """Apply the operation-independent value rules to canonical ``arguments``.

    Raises :class:`ArgumentError` (with ``field``) for a value the handler
    would refuse. This is what the server runs before a plan, the digest and
    the nonce, and what the signer runs before it signs; it is not a substitute
    for the handler's own check, which still runs on the values that are sent.

    The enum, enum-list and redirect-URI tables are keyed by operation because
    the same argument name can mean a different enum on a different tool.
    """
    for field, kind in _ARGUMENT_TYPES.items():
        value = arguments.get(field)
        if value is None:
            continue
        if kind == "boolean":
            if not isinstance(value, bool):
                raise ArgumentError(f"{field} must be a boolean", field=field)
        elif kind == "integer":
            if not isinstance(value, int) or isinstance(value, bool):
                raise ArgumentError(f"{field} must be an integer", field=field)
            minimum, maximum = _INTEGER_RANGES[field]
            if value < minimum or value > maximum:
                raise ArgumentError(
                    f"{field} must be between {minimum} and {maximum}", field=field
                )
    for field in _ID_ARGUMENTS:
        value = arguments.get(field)
        if value is None:
            continue
        if not isinstance(value, str) or not _ID.fullmatch(value):
            raise ArgumentError(
                f"{field} must be a numeric ZITADEL id", field=field
            )
    for path, value in _identifier_paths(operation, arguments):
        if path in _ID_ARGUMENTS:
            continue
        if not isinstance(value, str) or not _ID.fullmatch(value):
            raise ArgumentError(f"{path} must be a numeric ZITADEL id", field=path)
    for field in _TIMESTAMP_ARGUMENTS:
        value = arguments.get(field)
        if value is None:
            continue
        parse_timestamp(value, field=field)
    if "role_keys" in arguments:
        role_keys(arguments["role_keys"], field="role_keys")
    for field, limit in STRING_LIMITS.get(operation, {}).items():
        value = arguments.get(field)
        if value is None:
            continue
        if not isinstance(value, str):
            raise ArgumentError(f"{field} must be a string", field=field)
        if len(value) > limit:
            raise ArgumentError(f"{field} must be at most {limit} characters", field=field)
    for left, right in EXCLUSIVE_ARGUMENTS.get(operation, ()):
        if arguments.get(left) is not None and arguments.get(right) is not None:
            raise ArgumentError(
                f"{left} and {right} are alternative filters; set only one",
                field=left,
            )
    if "role_key" in arguments:
        role_key(arguments["role_key"], field="role_key")
    for field, allowed in ENUM_ARGUMENTS.get(operation, {}).items():
        value = arguments.get(field)
        if value is None:
            continue
        if not isinstance(value, str) or value not in allowed:
            raise ArgumentError(
                f"{field} must be one of {', '.join(sorted(allowed))}", field=field
            )
    for field, allowed in ENUM_LIST_ARGUMENTS.get(operation, {}).items():
        if field in arguments:
            validate_enum_list(field, arguments[field], allowed)
    for field in BOOLEAN_ARGUMENTS.get(operation, frozenset()):
        value = arguments.get(field)
        if value is None:
            continue
        if not isinstance(value, bool):
            raise ArgumentError(f"{field} must be a boolean", field=field)
    for field in URI_LIST_ARGUMENTS.get(operation, frozenset()):
        if field in arguments:
            validate_redirect_uris(field, arguments[field])
    for field in PUBLIC_PEM_ARGUMENTS.get(operation, frozenset()):
        value = arguments.get(field)
        if value is None:
            continue
        if not isinstance(value, str):
            raise ArgumentError(f"{field} must be a PEM string", field=field)
        # Re-validated on the canonical text: the handler runs this rule again
        # on the value it sends, and the signer runs it before signing.
        public_key_pem(value, field=field)


RoleKeys = Callable[[Any], list[str]]


def role_keys(value: Any, *, field: str = "role_keys") -> list[str]:
    """Coerce and validate role keys — the one rule for plan, signer and handler."""
    items = value.split(",") if isinstance(value, str) else value
    if not isinstance(items, (list, tuple)) or not items:
        raise ArgumentError(
            f"{field} must be a non-empty list of role keys (or a comma-separated string)",
            field=field,
        )
    cleaned: list[str] = []
    for item in items:
        if not isinstance(item, str):
            raise ArgumentError("role_keys must be a list of strings", field=field)
        key = trim(item)
        if not ROLE_KEY.fullmatch(key):
            raise ArgumentError(
                f"each role key must be 1..200 characters of [A-Za-z0-9._:-] (invalid: {item!r})",
                field=field,
            )
        if key in cleaned:
            raise ArgumentError("role_keys must not repeat a key", field=field)
        cleaned.append(key)
    if len(cleaned) > 50:
        raise ArgumentError("at most 50 role keys per authorization", field=field)
    return cleaned


#: Documented in one place so the signer's refusal text and the server's are
#: not two descriptions of different rules.
IDENTIFIER = "numeric ZITADEL id (1..200 digits)"
