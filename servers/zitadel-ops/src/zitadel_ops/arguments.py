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

import re
from typing import Any, Callable, Mapping

__all__ = [
    "ArgumentError",
    "ID_PATTERN",
    "IDENTIFIER",
    "LIST_FIELDS",
    "REJECTED_CHARACTERS",
    "ROLE_KEY",
    "contains_control_characters",
    "normalize",
    "role_keys",
    "trim",
    "validate",
]

#: Operation name → argument names that accept a comma-separated string as well
#: as a list. The handler's own coercion (``_role_keys``) must agree with this;
#: a test asserts that the two produce the same list for the same input.
LIST_FIELDS: dict[str, frozenset[str]] = {
    "zitadel_create_authorization": frozenset({"role_keys"}),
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
        canonical[key] = _canonical_list(key, value) if key in list_fields else _canonical_value(value, field=key)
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


def validate(operation: str, arguments: Mapping[str, Any]) -> None:
    """Apply the operation-independent value rules to canonical ``arguments``.

    Raises :class:`ArgumentError` (with ``field``) for a value the handler
    would refuse. This is what the server runs before a plan, the digest and
    the nonce, and what the signer runs before it signs; it is not a substitute
    for the handler's own check, which still runs on the values that are sent.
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
    if "role_keys" in arguments:
        role_keys(arguments["role_keys"], field="role_keys")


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
