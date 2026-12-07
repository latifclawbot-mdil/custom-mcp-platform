"""Typed tool implementations over the fixed ZITADEL v2 API surface.

Each operation declares its name, its effect, the exact arguments it accepts,
and whether it is irreversible. Unknown arguments are a call-time error, never
silently dropped: the MCP SDK builds its argument model from the generated
signature and would otherwise ignore a misspelt ``email``.

Request bodies follow the published protobuf contracts at the pinned release
(``zitadel/zitadel`` tag ``v4.20.5``):

* ``proto/zitadel/user/v2/user_service.proto`` and ``org/v2``,
  ``settings/v2`` — REST-transcoded routes under ``/v2/...`` with
  lowerCamelCase JSON fields.
* ``proto/zitadel/project/v2/project_service.proto``,
  ``application/v2/application_service.proto``,
  ``authorization/v2/authorization_service.proto`` — **Connect** services with
  no ``google.api.http`` annotation. Their path is
  ``/<package>.<Service>/<Method>`` (e.g.
  ``/zitadel.project.v2.ProjectService/ListProjects``) and the JSON body uses
  the field names as declared. The older REST guesses
  ``/v2/projects/_search`` and ``/v2/users/{id}/grants/_search`` do **not**
  exist (404 on the target instance); they are not used.

Docs: https://zitadel.com/docs/apis/v2 and the per-service reference pages.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence

from .arguments import (
    ID_PATTERN,
    LIST_FIELDS,
    ArgumentError,
    public_key_pem,
    canonical_timestamp,
    normalize,
    parse_timestamp,
    role_key,
    role_keys,
    trim,
    validate,
    validate_redirect_uris,
)
from .auth import ZITADEL_API_AUDIENCE_SCOPE
from .client import ZitadelAPIError, ZitadelClient, ZitadelTransportError
from .delivery import DeliveryTarget, resolve_target
from .errors import OperationError, SecretDeliveryError
from .gate import (
    PERMITTED_DELETES,
    SECRET_RETURNING_OPERATIONS,
    Effect,
    disabled_tool_reasons,
    load_gate,
    returns_secret,
)
from .secret_delivery import ENV_SECRET_DESTINATIONS

__all__ = [
    "MAX_ITEMS_IN_RESULT",
    "NO_PROVIDER_TEXT",
    "OperationError",
    "SecretDeliveryError",
    "ToolResult",
    "build_registry",
    "normalize_arguments",
    "plan_warnings",
    "safe_error_code",
    "validate_arguments",
    "validate_id",
]

MAX_ITEMS_IN_RESULT = 100
MAX_TEXT_LENGTH = 200
#: ZITADEL ids are numeric (instance, org, user, project). The rule lives in
#: :mod:`zitadel_ops.arguments` so the signer and the server share it.
_ID = ID_PATTERN
_EMAIL_LOCAL = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}$")
_TEXT_QUERY_METHODS = frozenset(
    {
        "TEXT_QUERY_METHOD_EQUALS",
        "TEXT_QUERY_METHOD_EQUALS_IGNORE_CASE",
        "TEXT_QUERY_METHOD_STARTS_WITH",
        "TEXT_QUERY_METHOD_STARTS_WITH_IGNORE_CASE",
        "TEXT_QUERY_METHOD_CONTAINS",
        "TEXT_QUERY_METHOD_CONTAINS_IGNORE_CASE",
        "TEXT_QUERY_METHOD_ENDS_WITH",
        "TEXT_QUERY_METHOD_ENDS_WITH_IGNORE_CASE",
    }
)
_USER_STATES = frozenset(
    {
        "USER_STATE_UNSPECIFIED",
        "USER_STATE_ACTIVE",
        "USER_STATE_INACTIVE",
        "USER_STATE_DELETED",
        "USER_STATE_LOCKED",
        "USER_STATE_INITIAL",
    }
)
_GENDERS = frozenset({"GENDER_UNSPECIFIED", "GENDER_FEMALE", "GENDER_MALE", "GENDER_DIVERSE"})
_ACCESS_TOKEN_TYPES = frozenset({"ACCESS_TOKEN_TYPE_BEARER", "ACCESS_TOKEN_TYPE_JWT"})
_API_AUTH_METHOD_TYPES = frozenset({"API_AUTH_METHOD_TYPE_BASIC", "API_AUTH_METHOD_TYPE_PRIVATE_KEY_JWT"})
_LANGUAGE = re.compile(r"^[a-zA-Z]{2,3}(-[a-zA-Z0-9]{2,8}){0,3}$")
_PASSWORD_MIN = 12
_PASSWORD_MAX = 200

PROJECT_SERVICE = "zitadel.project.v2.ProjectService"
APPLICATION_SERVICE = "zitadel.application.v2.ApplicationService"
AUTHORIZATION_SERVICE = "zitadel.authorization.v2.AuthorizationService"

#: ``zitadel.project.v2.PrivateLabelingSetting`` (v4.20.5). UNSPECIFIED is 0 and
#: is a real value: "the setting is not stated", which the instance treats as
#: the default. It is not in :data:`zitadel_ops.arguments.ENUM_ARGUMENTS`
#: because that table validates *values the caller may pass*; this tuple names
#: the enum for the internal default.
_PROJECT_NAME_MAX = 200
_ROLE_GROUP_MAX = 200
_REDIRECT_URI_MAX_ITEMS = 20
_OIDC_APPLICATION_TYPES = frozenset({"OIDC_APP_TYPE_WEB", "OIDC_APP_TYPE_USER_AGENT", "OIDC_APP_TYPE_NATIVE"})
_OIDC_AUTH_METHODS = frozenset(
    {
        "OIDC_AUTH_METHOD_TYPE_BASIC",
        "OIDC_AUTH_METHOD_TYPE_POST",
        "OIDC_AUTH_METHOD_TYPE_NONE",
        "OIDC_AUTH_METHOD_TYPE_PRIVATE_KEY_JWT",
    }
)
#: The two auth methods for which ZITADEL issues a client secret once.
_OIDC_SECRET_METHODS = frozenset({"OIDC_AUTH_METHOD_TYPE_BASIC", "OIDC_AUTH_METHOD_TYPE_POST"})


# ``OperationError`` and ``SecretDeliveryError`` live in :mod:`zitadel_ops.errors`
# so the provider-neutral delivery seam can raise the same types without
# importing this module. They are re-exported from here for callers that
# imported them from ``zitadel_ops.operations`` before the split.


#: Provider error codes are identifiers. Anything else in that field is
#: provider free text and is dropped rather than echoed.
_SAFE_ERROR_CODE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

#: The only sentence a secret-returning operation may show for a provider
#: failure. It names no free text from the response; callers get status and code
#: as structured fields.
#: What follows a delivery failure in a secret-returning operation. The two
#: outcomes are opposite, so the sentence is chosen from the error's verdict: a
#: committed delivery means the credential is at the destination (no further
#: credential is needed), an uncommitted one means it may be nowhere (inspect the
#: destination before re-running, because a re-run replaces whatever it holds).
_DELIVERY_ADVICE = (
    " Check the destination file reported above before re-running: issuing another "
    "credential would replace whatever the destination holds, and a value that was not "
    "delivered cannot be retrieved from ZITADEL."
)
_DELIVERY_ADVICE_COMMITTED = (
    " The destination file reported above holds the new credential: use it as it is. "
    "No further credential is needed."
)


def _delivery_advice(exc: SecretDeliveryError) -> str:
    """The sentence the caller needs, chosen from the delivery verdict."""
    return _DELIVERY_ADVICE_COMMITTED if exc.committed else _DELIVERY_ADVICE

NO_PROVIDER_TEXT = (
    "{operation} failed with HTTP {status}; the provider's error text is not "
    "reproduced because this operation may have issued a secret. Check the "
    "instance before retrying."
)


def safe_error_code(code: Any) -> str | None:
    """Return ``code`` only if it is an identifier-shaped value.

    A provider ``code`` field is normally something like ``invalid_argument``,
    but nothing stops an instance or a proxy from putting a message (or an echo
    of the request) there. Only identifier-shaped values survive; everything
    else becomes ``None`` rather than a string a model would read.
    """
    if isinstance(code, str) and _SAFE_ERROR_CODE.fullmatch(code):
        return code
    return None


@dataclass(frozen=True)
class ToolResult:
    payload: Any

    def as_text(self) -> str:
        return json.dumps(self.payload, indent=2, default=str)


@dataclass(frozen=True)
class Operation:
    name: str
    effect: Effect
    summary: str
    description: str
    accepted: frozenset[str]
    required: frozenset[str]
    handler: Callable[[ZitadelClient, Mapping[str, Any]], ToolResult]
    non_idempotent: bool = False
    irreversible: bool = False
    #: Extra list-valued arguments beyond :data:`zitadel_ops.arguments.LIST_FIELDS`.
    #: The tools/call middleware uses this to tell a list slot from a scalar one
    #: (a JSON array in a string slot is refused before the SDK stringifies it);
    #: canonicalisation itself stays in :mod:`zitadel_ops.arguments`.
    _list_arguments: frozenset[str] = frozenset()
    #: A statement the plan must carry whenever this write is planned (e.g.
    #: "this overwrites existing state"). Never part of the digest.
    plan_warning: str | None = None
    #: A string argument naming an operator-configured destination. It is
    #: validated as a name only; resolution (and the "not configured" refusal)
    #: happens in :mod:`zitadel_ops.delivery`, so a caller can never supply a
    #: path.
    _destination_arguments: frozenset[str] = frozenset()
    #: A boolean-valued argument other than the server-wide ``dry_run``: coerced
    #: nowhere, refused unless it is a real JSON boolean.
    _bool_arguments: frozenset[str] = frozenset()

    def unknown_arguments(self, arguments: Mapping[str, Any]) -> list[str]:
        return sorted(k for k in arguments if k not in self.accepted and k != "approval")

    @property
    def list_arguments(self) -> frozenset[str]:
        """Argument list fields accepting a comma-separated string too.

        Read from :data:`zitadel_ops.arguments.LIST_FIELDS` so the server, the
        signer and the handler cannot hold three different opinions about what
        a list argument is.
        """
        return LIST_FIELDS.get(self.name, frozenset()) | self._list_arguments


# -- argument canonicalisation ---------------------------------------------


def normalize_arguments(operation: "Operation", arguments: Mapping[str, Any]) -> dict[str, Any]:
    """The one canonical form of a call's arguments, computed **before** the digest.

    The plan a human approves, the digest the approver signs, and the values the
    handler executes are the same mapping, because dispatch normalises once
    (:mod:`zitadel_ops.arguments`) and then only ever uses the result. Two
    inputs that would execute identically (``" a, b "`` and ``["a", "b"]``;
    ``" 42 "`` and ``"42"``) therefore share one digest, and no approval can be
    issued for a rendering that differs from what runs. A shape that cannot be
    canonicalised unambiguously is refused here: :class:`OperationError` means
    nothing is sent and nothing is signed.
    """
    try:
        return normalize(operation.name, arguments, accepted=operation.accepted)
    except ArgumentError as exc:
        raise OperationError(str(exc), field=exc.field) from exc


def validate_arguments(operation: "Operation", arguments: Mapping[str, Any]) -> None:
    """Refuse a canonical call the handler would reject — before plan, sign, nonce.

    :func:`normalize_arguments` fixes the *form* of a value; this applies the
    operation's own rules on top (an id is numeric, a boolean argument is a
    boolean, a role key matches the role-key charset). The server runs it
    before it prints a plan or spends an approval nonce, and the signer runs it
    before it signs, so an approval cannot be minted for a call that would be
    refused at execution. Raises :class:`OperationError` with ``field`` set.

    ``destination`` is checked here for *shape* only (a string — whether it
    names a *configured* destination is resolved later, by
    :mod:`zitadel_ops.delivery`), so a non-string destination is refused before
    a plan is printed rather than after the provider has issued a secret.
    """
    for field in sorted(operation._bool_arguments):
        value = arguments.get(field)
        if value is not None and not isinstance(value, bool):
            raise OperationError(f"{field} must be a boolean", field=field)
    for field in sorted(operation._destination_arguments):
        value = arguments.get(field)
        if value is not None and not isinstance(value, str):
            raise OperationError(f"{field} must be a destination name", field=field)
    try:
        validate(operation.name, arguments)
    except ArgumentError as exc:
        raise OperationError(str(exc), field=exc.field) from exc


def plan_warnings(operation: "Operation", arguments: Mapping[str, Any]) -> list[str]:
    """Statements a plan must carry in addition to the effect classification."""
    del arguments
    if operation.plan_warning:
        return [operation.plan_warning]
    return []


# -- argument validation ----------------------------------------------------


def validate_id(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(trim(value)):
        raise OperationError(f"{field} must be a numeric ZITADEL id")
    return trim(value)


def _require_str(arguments: Mapping[str, Any], field: str, *, max_length: int = MAX_TEXT_LENGTH) -> str:
    value = arguments.get(field)
    if not isinstance(value, str) or not trim(value):
        raise OperationError(f"{field} must be a non-empty string", field=field)
    value = trim(value)
    if len(value) > max_length:
        raise OperationError(f"{field} must be at most {max_length} characters", field=field)
    return value


def _optional_str(arguments: Mapping[str, Any], field: str, *, max_length: int = MAX_TEXT_LENGTH) -> str | None:
    value = arguments.get(field)
    if value is None:
        return None
    if not isinstance(value, str):
        raise OperationError(f"{field} must be a string", field=field)
    value = trim(value)
    if not value:
        return None
    if len(value) > max_length:
        raise OperationError(f"{field} must be at most {max_length} characters", field=field)
    return value


def _optional_int(arguments: Mapping[str, Any], field: str, *, minimum: int, maximum: int) -> int | None:
    value = arguments.get(field)
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool):
        raise OperationError(f"{field} must be an integer")
    if value < minimum or value > maximum:
        raise OperationError(f"{field} must be between {minimum} and {maximum}")
    return value


def _enum(arguments: Mapping[str, Any], field: str, allowed: frozenset[str]) -> str | None:
    value = arguments.get(field)
    if value is None:
        return None
    if not isinstance(value, str) or value not in allowed:
        raise OperationError(f"{field} must be one of {', '.join(sorted(allowed))}")
    return value


def validate_email(value: Any) -> str:
    if not isinstance(value, str):
        raise OperationError("email must be a string")
    value = trim(value)
    if len(value) > 320 or value.count("@") != 1:
        raise OperationError("email must be a single address")
    local, _, domain = value.rpartition("@")
    if not _EMAIL_LOCAL.fullmatch(local) or "." not in domain or any(c.isspace() for c in domain):
        raise OperationError("email is not a plausible single address")
    return value


def _pagination(client: ZitadelClient, arguments: Mapping[str, Any]) -> dict[str, Any]:
    limit = client._settings.clamp_page_size(_optional_int(arguments, "page_size", minimum=1, maximum=1000))
    offset = _optional_int(arguments, "offset", minimum=0, maximum=1_000_000) or 0
    return {"offset": offset, "limit": limit}


def _bounded(client: ZitadelClient, items: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    del client
    return list(items[:MAX_ITEMS_IN_RESULT])


def _page(client: ZitadelClient, arguments: Mapping[str, Any]) -> dict[str, int]:
    """``filter.v2.PaginationRequest`` (offset/limit/asc)."""
    return {
        "offset": _optional_int(arguments, "offset", minimum=0, maximum=1_000_000) or 0,
        "limit": client._settings.clamp_page_size(_optional_int(arguments, "page_size", minimum=1, maximum=1000)),
    }


def _require_id_from_response(value: Any, *, field: str, operation: str) -> str:
    """Validate a provider-returned id *before* it is interpolated into a path.

    A compromised or misbehaving instance could return ``"../oauth"`` here;
    without this check that string would be assembled into the next request's
    path. Numeric-only is exactly what read back previously relied on the
    caller's input for.
    """
    if not isinstance(value, str) or not _ID.fullmatch(trim(value)):
        raise OperationError(f"{operation} returned an invalid {field} ({type(value).__name__}); refusing to use it")
    return trim(value)


# -- projections: what the model sees --------------------------------------
#
# ZITADEL's read models are large and partly sensitive. Projections keep the
# identity fields an operator asks about, drop nothing they need to act, and
# never include a secret-bearing field (keys, secrets, tokens) because the
# endpoints this server reads do not return them in the first place — the
# projections make that explicit rather than incidental.


def project_user(user: Mapping[str, Any]) -> dict[str, Any]:
    details = user.get("details")
    details = details if isinstance(details, dict) else {}
    human = user.get("human")
    human = human if isinstance(human, dict) else {}
    machine = user.get("machine")
    machine = machine if isinstance(machine, dict) else {}
    profile = human.get("profile")
    profile = profile if isinstance(profile, dict) else {}
    email = human.get("email")
    email = email if isinstance(email, dict) else {}
    out: dict[str, Any] = {
        "userId": user.get("userId"),
        "state": user.get("state"),
        "username": user.get("username"),
        "type": "human" if human else ("machine" if machine else None),
        "resourceOwner": details.get("resourceOwner"),
        "creationDate": details.get("creationDate"),
        "changeDate": details.get("changeDate"),
    }
    if human:
        out["human"] = {
            "givenName": profile.get("givenName"),
            "familyName": profile.get("familyName"),
            "displayName": profile.get("displayName"),
            "email": email.get("email"),
            "emailVerified": email.get("isVerified"),
            "preferredLoginName": human.get("preferredLoginName"),
        }
    if machine:
        out["machine"] = {
            "name": machine.get("name"),
            "description": machine.get("description"),
            "hasSecret": machine.get("hasSecret"),
        }
    return out


def project_organization(org: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "id": org.get("id"),
        "name": org.get("name"),
        "state": org.get("state"),
        "primaryDomain": org.get("primaryDomain"),
    }


def read_organization(client: ZitadelClient, organization_id: str, *, operation: str) -> dict[str, Any] | None:
    """Read one organization back by id, or ``None`` when the instance has no such org.

    ``OrgService`` has no ``GetOrganization``; the v2 read is
    ``ListOrganizations`` with an ``idQuery`` (``org/v2/query.proto:
    OrganizationIDQuery`` → ``SearchQuery.id_query``), which is what the Console
    itself uses. Rows are then filtered again here on ``id``, because a listing
    call that ignores a filter would otherwise let a verification claim name an
    organization the caller never created.

    ``organization_id`` must already be a validated numeric id (the caller checks
    it, and provider-returned ids are checked before they reach this function).
    """
    payload = client.request(
        "POST",
        "/v2/organizations/_search",
        json_body={
            "query": {"offset": 0, "limit": 10},
            "queries": [{"idQuery": {"id": organization_id}}],
        },
        operation=operation,
    )
    if not isinstance(payload, Mapping):
        return None
    for row in payload.get("result") or []:
        if isinstance(row, Mapping) and str(row.get("id")) == organization_id:
            return project_organization(row)
    return None


def _page_field(payload: Mapping[str, Any]) -> dict[str, Any]:
    pagination = payload.get("pagination")
    return dict(pagination) if isinstance(pagination, Mapping) else {}


def _truncated(total: Any, returned: int) -> bool:
    return (isinstance(total, int) and not isinstance(total, bool) and total > returned) or (
        returned > MAX_ITEMS_IN_RESULT
    )


# -- reads ------------------------------------------------------------------


def whoami(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """Identify the configured credential and prove it works, without printing it.

    The service user id is *configuration*, not part of either credential: for
    ``private_key_jwt`` it is the assertion's subject, for
    ``client_credentials`` it is an optional identity hint. A client id may be
    opaque, so this never uses it as a user id — with no configured user id the
    answer says so instead of guessing.
    """
    del arguments
    settings = client._settings
    payload: Any = None
    lookup = "not_configured"
    if settings.user_id:
        payload = client.request("GET", f"/v2/users/{settings.user_id}", operation="zitadel_whoami")
        lookup = "ok"
    credentials = settings.client_credentials
    key = settings.key
    return ToolResult(
        {
            "instance": settings.api_origin,
            "authenticationMethod": settings.auth_method,
            "serviceUserId": settings.user_id,
            "serviceUserLookup": lookup,
            "keyId": settings.key_id,
            "keyFingerprint": key.fingerprint if key else None,
            "clientIdFingerprint": credentials.fingerprint if credentials else None,
            # What the credential actually proves: a signed assertion for this
            # origin, or a client-credentials grant to it, and a token that asks
            # for the ZITADEL API audience.
            "assertionAudience": settings.assertion_audience if key else None,
            "tokenScopes": ["openid", ZITADEL_API_AUDIENCE_SCOPE],
            "user": (
                project_user(payload.get("user", {}))
                if isinstance(payload, Mapping)
                else None
            ),
        }
    )


def health(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """Unauthenticated reachability probe of the instance's OIDC discovery document."""
    settings = client._settings
    payload = client.request(
        "GET", "/.well-known/openid-configuration", operation="zitadel_health"
    )
    issuer = payload.get("issuer") if isinstance(payload, Mapping) else None
    matches = isinstance(issuer, str) and issuer.strip("/").lower() == settings.api_origin.lower()
    return ToolResult(
        {
            "configuredOrigin": settings.api_origin,
            "issuer": issuer,
            "issuerMatchesConfiguredOrigin": matches,
            "note": (
                "If issuerMatchesConfiguredOrigin is false, the instance is configured with a "
                "different external domain; nothing is inferred about it."
            ),
        }
    )


def list_users(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    queries: list[dict[str, Any]] = []
    email = _optional_str(arguments, "email", max_length=320)
    if email is not None:
        queries.append(
            {
                "emailQuery": {
                    "emailAddress": validate_email(email),
                    "method": _enum(arguments, "match", _TEXT_QUERY_METHODS) or "TEXT_QUERY_METHOD_EQUALS",
                }
            }
        )
    username = _optional_str(arguments, "username")
    if username is not None:
        queries.append(
            {
                "userNameQuery": {
                    "userName": username,
                    "method": _enum(arguments, "match", _TEXT_QUERY_METHODS) or "TEXT_QUERY_METHOD_EQUALS",
                }
            }
        )
    organization_id = arguments.get("organization_id")
    if organization_id is not None:
        queries.append({"organizationIdQuery": {"organizationId": validate_id(organization_id, "organization_id")}})
    state = _enum(arguments, "state", _USER_STATES)
    if state is not None:
        queries.append({"stateQuery": {"state": state}})
    body: dict[str, Any] = {"query": _pagination(client, arguments)}
    if queries:
        body["queries"] = queries
    items, details, truncated = client.list_page(
        "/v2/users", body=body, operation="zitadel_list_users", result_field_labels=("result",)
    )
    return ToolResult(
        {
            "totalResult": details.get("totalResult"),
            "returned": min(len(items), MAX_ITEMS_IN_RESULT),
            "truncated": truncated or len(items) > MAX_ITEMS_IN_RESULT,
            "users": [project_user(item) for item in _bounded(client, items)],
        }
    )


def get_user(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    user_id = validate_id(arguments.get("user_id"), "user_id")
    payload = client.request("GET", f"/v2/users/{user_id}", operation="zitadel_get_user")
    user = payload.get("user") if isinstance(payload, Mapping) else None
    if not isinstance(user, Mapping):
        raise OperationError("instance returned no user object")
    return ToolResult(project_user(user))


def list_user_authorizations(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """Role assignments (authorizations) for one user.

    ``zitadel.authorization.v2.AuthorizationService/ListAuthorizations`` is a
    Connect service: ``POST /zitadel.authorization.v2.AuthorizationService/ListAuthorizations``
    with ``{pagination, filters: [{inUserIds: {ids: [userId]}}]}`` and a
    ``{pagination, authorizations}`` response. The provider returns the project,
    organization and granted roles per authorization.
    """
    user_id = validate_id(arguments.get("user_id"), "user_id")
    body = {
        "pagination": {"offset": 0, "limit": client._settings.clamp_page_size(_optional_int(arguments, "page_size", minimum=1, maximum=1000))},
        "filters": [{"inUserIds": {"ids": [user_id]}}],
    }
    payload = client.connect(
        AUTHORIZATION_SERVICE,
        "ListAuthorizations",
        body,
        operation="zitadel_list_user_authorizations",
    )
    items = [item for item in payload.get("authorizations") or [] if isinstance(item, Mapping)]
    pagination = payload.get("pagination") if isinstance(payload.get("pagination"), Mapping) else {}
    grants = [
        {
            "authorizationId": g.get("id"),
            "projectId": (g.get("project") or {}).get("id"),
            "projectName": (g.get("project") or {}).get("name"),
            "organizationId": (g.get("organization") or {}).get("id"),
            "roleKeys": [r.get("key") for r in (g.get("roles") or []) if isinstance(r, Mapping)],
            "state": g.get("state"),
        }
        for g in _bounded(client, items)
    ]
    total = pagination.get("totalResult")
    return ToolResult(
        {
            "totalResult": total,
            "truncated": (isinstance(total, int) and not isinstance(total, bool) and total > len(items))
            or len(items) > MAX_ITEMS_IN_RESULT,
            "authorizations": grants,
        }
    )


def list_organizations(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    queries: list[dict[str, Any]] = []
    name = _optional_str(arguments, "name")
    if name is not None:
        queries.append(
            {
                "nameQuery": {
                    "name": name,
                    "method": _enum(arguments, "match", _TEXT_QUERY_METHODS) or "TEXT_QUERY_METHOD_EQUALS",
                }
            }
        )
    body: dict[str, Any] = {"query": _pagination(client, arguments)}
    if queries:
        body["queries"] = queries
    items, details, truncated = client.list_page(
        "/v2/organizations/_search",
        body=body,
        operation="zitadel_list_organizations",
        result_field_labels=("result",),
    )
    return ToolResult(
        {
            "totalResult": details.get("totalResult"),
            "truncated": truncated or len(items) > MAX_ITEMS_IN_RESULT,
            "organizations": [project_organization(org) for org in _bounded(client, items)],
        }
    )


def get_default_organization(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """The instance's default organization, which receives new users when none is named."""
    payload = client.request("GET", "/v2/settings", operation="zitadel_get_default_organization")
    if not isinstance(payload, Mapping):
        raise OperationError("instance returned no settings object")
    return ToolResult(
        {
            "defaultOrganizationId": payload.get("defaultOrganizationId") or payload.get("defaultOrgId"),
            "defaultLanguage": payload.get("defaultLanguage"),
        }
    )


def list_projects(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """List projects via ``ProjectService/ListProjects`` (Connect).

    Body: ``{pagination: {offset, limit}, filters: [{organizationIdFilter:
    {organizationId}}]}``; response ``{pagination: {totalResult,
    appliedLimit}, projects: [{projectId, organizationId, name, state,
    grantedOrganizationId}]}``.
    """
    organization_id = arguments.get("organization_id")
    body: dict[str, Any] = {
        "pagination": _page(client, arguments),
    }
    if organization_id is not None:
        body["filters"] = [
            {"organizationIdFilter": {"organizationId": validate_id(organization_id, "organization_id")}}
        ]
    payload = client.connect(
        PROJECT_SERVICE,
        "ListProjects",
        body,
        operation="zitadel_list_projects",
    )
    items = [item for item in payload.get("projects") or [] if isinstance(item, Mapping)]
    pagination = payload.get("pagination") if isinstance(payload.get("pagination"), Mapping) else {}
    total = pagination.get("totalResult")
    return ToolResult(
        {
            "totalResult": total,
            "truncated": (isinstance(total, int) and not isinstance(total, bool) and total > len(items))
            or len(items) > MAX_ITEMS_IN_RESULT,
            "projects": [
                {
                    "projectId": p.get("projectId"),
                    "name": p.get("name"),
                    "organizationId": p.get("organizationId"),
                    "state": p.get("state"),
                    "grantedOrganizationId": p.get("grantedOrganizationId"),
                }
                for p in _bounded(client, items)
            ],
        }
    )


def project_project(project: Mapping[str, Any]) -> dict[str, Any]:
    """Identity and settings fields of a v4.20.5 ``Project``.

    The proto's ``Project`` has no secret-bearing member; this projection is
    still explicit rather than ``dict(project)`` so a provider that adds one
    later cannot leak it through a read tool by default.
    """
    return {
        "projectId": project.get("projectId"),
        "organizationId": project.get("organizationId"),
        "name": project.get("name"),
        "state": project.get("state"),
        "projectRoleAssertion": project.get("projectRoleAssertion"),
        "authorizationRequired": project.get("authorizationRequired"),
        "projectAccessRequired": project.get("projectAccessRequired"),
        "privateLabelingSetting": project.get("privateLabelingSetting"),
        "creationDate": project.get("creationDate"),
        "changeDate": project.get("changeDate"),
        "grantedOrganizationId": project.get("grantedOrganizationId"),
        "grantedOrganizationName": project.get("grantedOrganizationName"),
    }


def _project_settings(arguments: Mapping[str, Any]) -> dict[str, Any]:
    """The optional ``CreateProject``/``UpdateProject`` settings, camelCased.

    Only keys the caller supplied are included. That is what makes
    ``UpdateProject`` an update rather than a reset: every field in
    ``UpdateProjectRequest`` is ``optional`` in v4.20.5, and an omitted one
    means "leave unchanged".
    """
    body: dict[str, Any] = {}
    for source, target in (
        ("project_role_assertion", "projectRoleAssertion"),
        ("authorization_required", "authorizationRequired"),
        ("project_access_required", "projectAccessRequired"),
    ):
        value = arguments.get(source)
        if value is not None:
            if not isinstance(value, bool):
                raise OperationError(f"{source} must be a boolean")
            body[target] = value
    labeling = _enum(
        arguments,
        "private_labeling_setting",
        frozenset(
            {
                "PRIVATE_LABELING_SETTING_UNSPECIFIED",
                "PRIVATE_LABELING_SETTING_ENFORCE_PROJECT_RESOURCE_OWNER_POLICY",
                "PRIVATE_LABELING_SETTING_ALLOW_LOGIN_USER_RESOURCE_OWNER_POLICY",
            }
        ),
    )
    if labeling is not None:
        body["privateLabelingSetting"] = labeling
    return body


def _verify_project(
    client: ZitadelClient,
    project_id: str,
    expected: Mapping[str, Any],
    *,
    operation: str,
) -> tuple[bool, str, dict[str, Any] | None]:
    """Read a project back and compare the fields this call set.

    Best effort **after** the provider write: a failed read-back must not turn
    a created/updated project into an error the caller would retry. The result
    says plainly whether the write was confirmed, and every field that did not
    match, without echoing provider text.
    """
    try:
        payload = client.connect(
            PROJECT_SERVICE, "GetProject", {"projectId": project_id}, operation=operation
        )
    except (ZitadelAPIError, ZitadelTransportError) as exc:
        status = getattr(exc, "status", None)
        return (
            False,
            f"read-back unavailable ({type(exc).__name__}{f' {status}' if status else ''})",
            None,
        )
    project = payload.get("project") if isinstance(payload, Mapping) else None
    if not isinstance(project, Mapping):
        return False, "read-back returned no project object", None
    mismatched = sorted(key for key, value in expected.items() if project.get(key) != value)
    projected = project_project(project)
    if mismatched:
        return False, f"read-back does not match: {', '.join(mismatched)}", projected
    return True, "GetProject read-back matched " + ", ".join(sorted(expected)), projected


def create_project(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """Create a project in one organization.

    ``ProjectService/CreateProject`` (Connect) with
    ``{organizationId, name, projectRoleAssertion?, authorizationRequired?,
    projectAccessRequired?, privateLabelingSetting?}``; response
    ``{projectId, creationDate}``. No project id is accepted from the caller:
    ZITADEL generates one, and the returned id is validated as numeric before
    it is used in the read-back path.
    """
    organization_id = validate_id(arguments.get("organization_id"), "organization_id")
    name = _require_str(arguments, "name", max_length=_PROJECT_NAME_MAX)
    body: dict[str, Any] = {"organizationId": organization_id, "name": name}
    body.update(_project_settings(arguments))
    payload = client.connect(
        PROJECT_SERVICE,
        "CreateProject",
        body,
        operation="zitadel_create_project",
        idempotent=False,
    )
    project_id = _require_id_from_response(
        payload.get("projectId") if isinstance(payload, Mapping) else None,
        field="project id",
        operation="CreateProject",
    )
    expected = dict(body)
    verified, verification, project = _verify_project(
        client, project_id, expected, operation="zitadel_create_project"
    )
    return ToolResult(
        {
            "projectId": project_id,
            "organizationId": organization_id,
            "name": name,
            "creationDate": payload.get("creationDate") if isinstance(payload, Mapping) else None,
            "verified": verified,
            "verification": verification,
            "project": project,
        }
    )


def update_project(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """Change a project's name and/or its role/authorization settings.

    ``ProjectService/UpdateProject`` (Connect) with ``{projectId, name?,
    projectRoleAssertion?, authorizationRequired?, projectAccessRequired?,
    privateLabelingSetting?}``; response ``{changeDate}``. Only supplied fields
    are sent, so an omitted setting is left as it is — never reset to false.
    """
    project_id = validate_id(arguments.get("project_id"), "project_id")
    changes: dict[str, Any] = {}
    name = _optional_str(arguments, "name", max_length=_PROJECT_NAME_MAX)
    if name is not None:
        changes["name"] = name
    changes.update(_project_settings(arguments))
    if not changes:
        raise OperationError(
            "at least one of name, project_role_assertion, authorization_required, "
            "project_access_required, private_labeling_setting must be set"
        )
    body = {"projectId": project_id, **changes}
    payload = client.connect(
        PROJECT_SERVICE,
        "UpdateProject",
        body,
        operation="zitadel_update_project",
        idempotent=True,
    )
    verified, verification, project = _verify_project(
        client, project_id, changes, operation="zitadel_update_project"
    )
    return ToolResult(
        {
            "projectId": project_id,
            "changeDate": payload.get("changeDate") if isinstance(payload, Mapping) else None,
            "changes": changes,
            "verified": verified,
            "verification": verification,
            "project": project,
        }
    )


def add_project_role(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """Add one role to a project.

    ``ProjectService/AddProjectRole`` (Connect) with ``{projectId, roleKey,
    displayName, group?}``; response ``{creationDate}`` — it carries no role id,
    so the only evidence of success is a ``ListProjectRoles`` read-back filtered
    by the key. The key must be unique within the project; a repeat is the
    provider's 409, reported as a provider error, not as a success.
    """
    project_id = validate_id(arguments.get("project_id"), "project_id")
    key = _role_key(arguments.get("role_key"))
    display_name = _require_str(arguments, "display_name", max_length=_PROJECT_NAME_MAX)
    group = _optional_str(arguments, "group", max_length=_ROLE_GROUP_MAX)
    body: dict[str, Any] = {
        "projectId": project_id,
        "roleKey": key,
        "displayName": display_name,
    }
    if group is not None:
        body["group"] = group
    payload = client.connect(
        PROJECT_SERVICE,
        "AddProjectRole",
        body,
        operation="zitadel_add_project_role",
        idempotent=False,
    )
    verified, verification, role = _verify_project_role(
        client, project_id, key, display_name, group
    )
    return ToolResult(
        {
            "projectId": project_id,
            "roleKey": key,
            "displayName": display_name,
            "group": group,
            "creationDate": payload.get("creationDate") if isinstance(payload, Mapping) else None,
            "verified": verified,
            "verification": verification,
            "role": role,
        }
    )


def _role_key(value: Any) -> str:
    try:
        return role_key(value)
    except ArgumentError as exc:
        raise OperationError(str(exc), field="role_key") from exc


def _verify_project_role(
    client: ZitadelClient,
    project_id: str,
    key: str,
    display_name: str,
    group: str | None,
) -> tuple[bool, str, dict[str, Any] | None]:
    try:
        payload = client.connect(
            PROJECT_SERVICE,
            "ListProjectRoles",
            {
                "projectId": project_id,
                "filters": [
                    {
                        "roleKeyFilter": {
                            "key": key,
                            "method": "TEXT_FILTER_METHOD_EQUALS",
                        }
                    }
                ],
            },
            operation="zitadel_add_project_role",
        )
    except (ZitadelAPIError, ZitadelTransportError) as exc:
        status = getattr(exc, "status", None)
        return (
            False,
            f"read-back unavailable ({type(exc).__name__}{f' {status}' if status else ''})",
            None,
        )
    roles = payload.get("projectRoles") if isinstance(payload, Mapping) else None
    match = next(
        (r for r in (roles or []) if isinstance(r, Mapping) and r.get("key") == key), None
    )
    if match is None:
        return False, "read-back did not return the role that was just added", None
    projected = project_role(match)
    if projected["displayName"] != display_name:
        return False, "read-back display name does not match the request", projected
    if group is not None and projected["group"] != group:
        return False, "read-back group does not match the request", projected
    return True, "ListProjectRoles read-back returned the role with the requested key", projected


def project_role(role: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "projectId": role.get("projectId"),
        "key": role.get("key"),
        "displayName": role.get("displayName"),
        "group": role.get("group"),
        "creationDate": role.get("creationDate"),
        "changeDate": role.get("changeDate"),
    }


def list_project_roles(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """List one project's roles, optionally filtered by key or display name.

    ``ProjectService/ListProjectRoles`` (Connect) with ``{projectId,
    pagination, filters: [{roleKeyFilter: {key, method}} |
    {displayNameFilter: {displayName, method}}]}``; response ``{pagination,
    projectRoles}``. ``role_key`` and ``display_name`` are mutually exclusive
    because ``ProjectRoleSearchFilter`` is a oneof in v4.20.5.
    """
    project_id = validate_id(arguments.get("project_id"), "project_id")
    body: dict[str, Any] = {"projectId": project_id, "pagination": _page(client, arguments)}
    key = _optional_str(arguments, "role_key", max_length=_PROJECT_NAME_MAX)
    display_name = _optional_str(arguments, "display_name", max_length=_PROJECT_NAME_MAX)
    if key is not None and display_name is not None:
        raise OperationError("role_key and display_name are alternative filters; set only one")
    method = _enum(
        arguments,
        "match",
        frozenset(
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
        ),
    )
    if key is not None:
        body["filters"] = [
            {"roleKeyFilter": {"key": key, "method": method or "TEXT_FILTER_METHOD_EQUALS"}}
        ]
    elif display_name is not None:
        body["filters"] = [
            {
                "displayNameFilter": {
                    "displayName": display_name,
                    "method": method or "TEXT_FILTER_METHOD_EQUALS",
                }
            }
        ]
    payload = client.connect(
        PROJECT_SERVICE, "ListProjectRoles", body, operation="zitadel_list_project_roles"
    )
    items = [item for item in payload.get("projectRoles") or [] if isinstance(item, Mapping)]
    pagination = payload.get("pagination") if isinstance(payload.get("pagination"), Mapping) else {}
    total = pagination.get("totalResult")
    return ToolResult(
        {
            "projectId": project_id,
            "totalResult": total,
            "truncated": (isinstance(total, int) and not isinstance(total, bool) and total > len(items))
            or len(items) > MAX_ITEMS_IN_RESULT,
            "roles": [project_role(role) for role in _bounded(client, items)],
        }
    )


def list_applications(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """List one project's applications via ``ApplicationService/ListApplications``.

    Body: ``{pagination, filters: [{projectIdFilter: {projectId}}]}``; response
    ``{pagination, applications: [{applicationId, projectId, name, state,
    apiConfiguration|oidcConfiguration|samlConfiguration}]}``. Every
    configuration is an exhaustive ``oneof`` in the pinned proto
    (``application/v2/application.proto``), so exactly one is set and each
    carries the application's ``clientId``.

    Client IDs are returned for both API and OIDC applications (an operator
    needs them; they are public, not secrets); SAML applications have none.
    Secrets are never returned — a ``clientSecret`` only ever exists in a
    create/generate response (see the provisioning writes).
    """
    project_id = validate_id(arguments.get("project_id"), "project_id")
    body: dict[str, Any] = {
        "pagination": _page(client, arguments),
        "filters": [{"projectIdFilter": {"projectId": project_id}}],
    }
    payload = client.connect(
        APPLICATION_SERVICE,
        "ListApplications",
        body,
        operation="zitadel_list_applications",
    )
    items = [item for item in payload.get("applications") or [] if isinstance(item, Mapping)]
    pagination = payload.get("pagination") if isinstance(payload.get("pagination"), Mapping) else {}
    total = pagination.get("totalResult")
    applications = []
    for app in _bounded(client, items):
        row: dict[str, Any] = {
            "applicationId": app.get("applicationId"),
            "name": app.get("name"),
            "type": _application_type(app),
        }
        if isinstance(app.get("apiConfiguration"), Mapping):
            api = app["apiConfiguration"]
            row["clientId"] = api.get("clientId")
            row["authMethodType"] = api.get("authMethodType")
        elif isinstance(app.get("oidcConfiguration"), Mapping):
            # OIDC applications carry the clientId too, and an operator
            # provisioning a Relying Party needs it from the listing. Only the
            # id is projected: the echoed configuration may also hold a
            # clientSecret on some responses, which must never reach a result.
            oidc = app["oidcConfiguration"]
            client_id = oidc.get("clientId")
            row["clientId"] = client_id if isinstance(client_id, str) and client_id else None
        applications.append(row)
    return ToolResult(
        {
            "projectId": project_id,
            "totalResult": total,
            "truncated": (isinstance(total, int) and not isinstance(total, bool) and total > len(items))
            or len(items) > MAX_ITEMS_IN_RESULT,
            "applications": applications,
        }
    )


def _application_type(app: Mapping[str, Any]) -> str | None:
    for key, label in (("apiConfiguration", "API"), ("oidcConfiguration", "OIDC"), ("samlConfiguration", "SAML")):
        value = app.get(key)
        if isinstance(value, Mapping) and value:
            return label
    return None


#: The v2 credential search endpoints are instance-wide (no ``{user_id}`` in the
#: path); scoping is a ``userIdFilter`` in the body. Sending the wrong shape here
#: would return *every* key or PAT the service account can read, so the body is
#: built in one place and asserted in tests.
_KEYS_SEARCH = "/v2/users/keys/search"
_PATS_SEARCH = "/v2/users/pats/search"


def _credential_search_body(client: ZitadelClient, user_id: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "pagination": {
            "offset": _optional_int(arguments, "offset", minimum=0, maximum=1_000_000) or 0,
            "limit": client._settings.clamp_page_size(
                _optional_int(arguments, "page_size", minimum=1, maximum=1000)
            ),
        },
        "filters": [{"userIdFilter": {"id": user_id}}],
    }


def _credential_page(
    client: ZitadelClient,
    *,
    path: str,
    user_id: str,
    arguments: Mapping[str, Any],
    operation: str,
) -> tuple[list[Mapping[str, Any]], dict[str, Any]]:
    payload = client.request(
        "POST",
        path,
        json_body=_credential_search_body(client, user_id, arguments),
        operation=operation,
    )
    if not isinstance(payload, Mapping):
        raise ZitadelTransportError(f"{operation} did not return a JSON object")
    items = [item for item in payload.get("result") or [] if isinstance(item, Mapping)]
    return items, _page_field(payload)


def project_machine_key(key: Mapping[str, Any]) -> dict[str, Any]:
    """A key's metadata only — never ``keyContent`` (which the list never carries)."""
    return {
        "keyId": key.get("id"),
        "userId": key.get("userId"),
        "organizationId": key.get("organizationId"),
        "creationDate": key.get("creationDate"),
        "changeDate": key.get("changeDate"),
        "expirationDate": key.get("expirationDate"),
    }


def project_personal_access_token(token: Mapping[str, Any]) -> dict[str, Any]:
    """A PAT's metadata only — never ``token`` (which the list never carries)."""
    return {
        "tokenId": token.get("id"),
        "userId": token.get("userId"),
        "organizationId": token.get("organizationId"),
        "creationDate": token.get("creationDate"),
        "changeDate": token.get("changeDate"),
        "expirationDate": token.get("expirationDate"),
    }


def list_machine_keys(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """List a machine user's keys (metadata only).

    ``UserService/ListKeys`` → ``POST /v2/users/keys/search`` with
    ``{pagination: {offset, limit}, filters: [{userIdFilter: {id}}]}`` and a
    ``{pagination: {totalResult, appliedLimit}, result: [Key]}`` response
    (``proto/zitadel/user/v2/user_service.proto`` and ``user/v2/key.proto`` at
    v4.20.5). The response never carries key material, and the projection makes
    that explicit.
    """
    user_id = validate_id(arguments.get("user_id"), "user_id")
    items, page = _credential_page(
        client,
        path=_KEYS_SEARCH,
        user_id=user_id,
        arguments=arguments,
        operation="zitadel_list_machine_keys",
    )
    total = page.get("totalResult")
    return ToolResult(
        {
            "userId": user_id,
            "totalResult": total,
            "truncated": _truncated(total, len(items)),
            "keys": [project_machine_key(key) for key in _bounded(client, items)],
        }
    )


def list_personal_access_tokens(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """List a machine user's personal access tokens (metadata only).

    ``UserService/ListPersonalAccessTokens`` → ``POST /v2/users/pats/search``
    with the same pagination + ``userIdFilter`` shape as keys, answering
    ``{pagination, result: [PersonalAccessToken]}``
    (``user/v2/pat.proto`` at v4.20.5). The token value is never in a listing.
    """
    user_id = validate_id(arguments.get("user_id"), "user_id")
    items, page = _credential_page(
        client,
        path=_PATS_SEARCH,
        user_id=user_id,
        arguments=arguments,
        operation="zitadel_list_personal_access_tokens",
    )
    total = page.get("totalResult")
    return ToolResult(
        {
            "userId": user_id,
            "totalResult": total,
            "truncated": _truncated(total, len(items)),
            "personalAccessTokens": [
                project_personal_access_token(token) for token in _bounded(client, items)
            ],
        }
    )


# -- writes -----------------------------------------------------------------


def _safe_organization_readback(
    client: ZitadelClient, organization_id: str, name: str, *, operation: str
) -> tuple[bool, str, dict[str, Any] | None]:
    """Read an organization back; never turn a completed create into an error.

    The create/rename already happened, so a read-back failure must be reported
    as ``verified: false`` with the reason, not raised: raising would invite the
    caller to retry and create a second organization or repeat a rename.
    """
    try:
        organization = read_organization(client, organization_id, operation=operation)
    except (ZitadelAPIError, ZitadelTransportError) as exc:
        status = getattr(exc, "status", None)
        return False, f"read-back unavailable ({type(exc).__name__}{f' {status}' if status else ''})", None
    except Exception as exc:  # noqa: BLE001 - the write is already a fact
        return False, f"read-back failed unexpectedly ({type(exc).__name__})", None
    if organization is None:
        return False, "read-back did not return the organization", None
    if organization.get("name") != name:
        return False, "read-back name does not match the requested name", organization
    return True, "ListOrganizations idQuery read-back matched the name", organization


def create_organization(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """Create an organization (``OrgService/AddOrganization``).

    ``POST /v2/organizations`` with ``{name}``; the proto
    (``proto/zitadel/org/v2/org_service.proto`` at v4.20.5) declares
    ``success_code: 201`` and the response ``{details, organizationId,
    createdAdmins}``. The id is provider-generated — ``organization_id`` is an
    optional request field this server deliberately does not expose, because a
    caller-chosen id is an extra identifier to validate for no benefit.

    No admin users are created: ``admins`` accepts a user id or a full human-user
    payload, and creating human identities from an organization call would put a
    second, unplanned write behind one approval. Create the organization, then
    grant roles with ``zitadel_create_authorization``.
    """
    name = _require_str(arguments, "name")
    payload = client.request(
        "POST",
        "/v2/organizations",
        json_body={"name": name},
        operation="zitadel_create_organization",
        idempotent=False,
    )
    if not isinstance(payload, Mapping):
        raise OperationError("instance returned no organization object for the created organization")
    organization_id = _require_id_from_response(
        payload.get("organizationId"), field="organization id", operation="AddOrganization"
    )
    verified, verification, organization = _safe_organization_readback(
        client, organization_id, name, operation="zitadel_create_organization"
    )
    details = payload.get("details") if isinstance(payload.get("details"), Mapping) else {}
    return ToolResult(
        {
            "organizationId": organization_id,
            "name": name,
            "creationDate": details.get("creationDate") if isinstance(details, Mapping) else None,
            "verified": verified,
            "verification": verification,
            "organization": organization,
        }
    )


def update_organization_name(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """Rename an organization (``OrgService/UpdateOrganization``).

    ``POST /v2/organizations/{organization_id}`` with ``{name}`` — the proto
    declares POST, not PATCH/PUT — answering ``{changeDate}``.

    The proto documents the side effect: the name generates the organization's
    default domain, so a rename changes that domain and, where the domain is the
    login suffix, users' login names. That is a plan warning, because an approver
    reading "rename" may not expect logins to move.
    """
    organization_id = validate_id(arguments.get("organization_id"), "organization_id")
    name = _require_str(arguments, "name")
    payload = client.request(
        "POST",
        f"/v2/organizations/{organization_id}",
        json_body={"name": name},
        operation="zitadel_update_organization_name",
        idempotent=True,
    )
    verified, verification, organization = _safe_organization_readback(
        client, organization_id, name, operation="zitadel_update_organization_name"
    )
    change_date = payload.get("changeDate") if isinstance(payload, Mapping) else None
    return ToolResult(
        {
            "organizationId": organization_id,
            "name": name,
            "changeDate": change_date,
            "verified": verified,
            "verification": verification,
            "organization": organization,
        }
    )


def create_human_user(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    email = validate_email(arguments.get("email"))
    given = _require_str(arguments, "given_name")
    family = _require_str(arguments, "family_name")
    username = _optional_str(arguments, "username")
    display = _optional_str(arguments, "display_name")
    language = _optional_str(arguments, "preferred_language", max_length=35)
    if language is not None and not _LANGUAGE.fullmatch(language):
        raise OperationError("preferred_language must be a BCP 47 language tag (for example 'en' or 'de-CH')")
    gender = _enum(arguments, "gender", _GENDERS)
    organization_id = arguments.get("organization_id")
    mark_verified = arguments.get("mark_email_verified", False)
    if not isinstance(mark_verified, bool):
        raise OperationError("mark_email_verified must be a boolean")

    human: dict[str, Any] = {
        "profile": {"givenName": given, "familyName": family},
        "email": {"email": email},
    }
    if display:
        human["profile"]["displayName"] = display
    if language:
        human["profile"]["preferredLanguage"] = language
    if gender:
        human["profile"]["gender"] = gender
    if mark_verified:
        # Only an operator claiming the address should do this; it is a
        # separate argument so the approval plan shows it.
        human["email"]["isVerified"] = True
    else:
        human["email"]["sendCode"] = {}

    body: dict[str, Any] = {"human": human}
    if username:
        body["username"] = username
    if organization_id is not None:
        # CreateUser scopes the new user with organizationId, an explicit
        # choice: no assumption that the caller is privileged in the default org.
        body["organizationId"] = validate_id(organization_id, "organization_id")

    payload = client.request(
        "POST",
        "/v2/users/new",
        json_body=body,
        operation="zitadel_create_human_user",
        idempotent=False,
    )
    if not isinstance(payload, Mapping) or not payload.get("id"):
        raise OperationError("instance returned no user id for the created user")
    # Validate before the id is interpolated into the read-back path.
    created_id = _require_id_from_response(payload["id"], field="user id", operation="CreateUser")
    readback = client.request("GET", f"/v2/users/{created_id}", operation="zitadel_create_human_user")
    user = readback.get("user") if isinstance(readback, Mapping) else None
    return ToolResult(
        {
            "userId": created_id,
            "creationDate": payload.get("creationDate"),
            "verificationEmailSent": not mark_verified,
            "user": project_user(user) if isinstance(user, Mapping) else None,
        }
    )


def create_machine_user(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """Create a machine (service) user — the identity half of an M2M account.

    ``CreateUser`` with ``machine: {name, description?, accessTokenType?}`` on
    ``POST /v2/users/new``. No credential is created here: a secret (this
    server), a key, or a personal access token are separate calls, so a plan
    and its approval name exactly one sensitive artefact at a time.
    """
    name = _require_str(arguments, "name")
    description = _optional_str(arguments, "description", max_length=500)
    username = _optional_str(arguments, "username")
    organization_id = arguments.get("organization_id")
    access_token_type = _enum(arguments, "access_token_type", _ACCESS_TOKEN_TYPES)

    machine: dict[str, Any] = {"name": name}
    if description:
        machine["description"] = description
    if access_token_type:
        machine["accessTokenType"] = access_token_type

    body: dict[str, Any] = {"machine": machine}
    if username:
        body["username"] = username
    if organization_id is not None:
        body["organizationId"] = validate_id(organization_id, "organization_id")

    payload = client.request(
        "POST",
        "/v2/users/new",
        json_body=body,
        operation="zitadel_create_machine_user",
        idempotent=False,
    )
    if not isinstance(payload, Mapping) or not payload.get("id"):
        raise OperationError("instance returned no user id for the created service account")
    created_id = _require_id_from_response(payload["id"], field="user id", operation="CreateUser")
    readback = client.request("GET", f"/v2/users/{created_id}", operation="zitadel_create_machine_user")
    user = readback.get("user") if isinstance(readback, Mapping) else None
    return ToolResult(
        {
            "userId": created_id,
            "creationDate": payload.get("creationDate"),
            "user": project_user(user) if isinstance(user, Mapping) else None,
            "nextStep": (
                "No credential exists yet. Call zitadel_create_personal_access_token or "
                "zitadel_create_machine_key for a one-shot credential delivered to the secret "
                "sink, or zitadel_add_machine_secret for a client secret."
            ),
        }
    )


def _delivery_plan(
    settings: Any, arguments: Mapping[str, Any]
) -> tuple[DeliveryTarget, bool]:
    """Resolve and preflight a destination **before** the provider is called.

    A destination that is not configured, already holds a file and was not told
    to replace it, or is in an unsafe state is refused here: no credential is
    issued, so nothing is lost and the caller can fix the configuration. The
    returned target is reused for the write so the two cannot disagree.

    Raises :class:`DeliveryConfigError` (an ``OperationError`` subclass), which
    the server maps to a configuration refusal with no provider-effect flags.
    """
    target = resolve_target(settings, arguments.get("destination"))
    replace = arguments.get("replace") is True
    target.preflight(replace=replace)
    return target, replace


def add_machine_secret(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """Generate a client secret for an existing machine user.

    ``AddSecret`` → ``POST /v2/users/{user_id}/secret`` with an empty body.
    The response carries ``clientSecret`` **once**; ZITADEL cannot return it
    again. The value is written to the resolved destination (a named,
    operator-configured file, or the legacy sink) and only that file's path,
    size and fingerprint enter the tool result — never the value.

    ``AddSecretRequest`` in the pinned protos has no field that discards the
    user's existing secret, so calling it on a machine user that already has
    one replaces it. The plan warns about that; the result reports whether a
    secret already existed when the call was made.
    """
    user_id = validate_id(arguments.get("user_id"), "user_id")
    target, replace = _delivery_plan(client._settings, arguments)
    current = client.request("GET", f"/v2/users/{user_id}", operation="zitadel_add_machine_secret")
    user = current.get("user") if isinstance(current, Mapping) else {}
    if not isinstance(user, Mapping) or not user.get("machine"):
        # Generating a secret for a human user would create an unusable artefact.
        raise OperationError("user is not a machine user; a client secret applies only to service accounts")
    replaced_existing = user["machine"].get("hasSecret") is True
    payload = client.request(
        "POST",
        f"/v2/users/{user_id}/secret",
        json_body={},
        operation="zitadel_add_machine_secret",
        idempotent=False,
    )
    if not isinstance(payload, Mapping) or not isinstance(payload.get("clientSecret"), str) or not payload["clientSecret"]:
        raise OperationError("instance returned no client secret; nothing was stored and it cannot be retrieved again")
    secret = payload["clientSecret"]
    try:
        delivery = target.store(
            label=f"machine-secret-{user_id}", value=secret, replace=replace
        )
    except SecretDeliveryError as exc:
        raise SecretDeliveryError.after_provider_write(
            f"ZITADEL issued a client secret for user {user_id}, but it could not be "
            f"delivered to destination {target.name!r} ({exc})."
            + _delivery_advice(exc)
            + " Any previous secret for this user is no longer valid.",
            exc,
        ) from None
    return ToolResult(
        {
            "userId": user_id,
            "clientId": user.get("username"),
            **delivery,
            "creationDate": payload.get("creationDate"),
            "secretIsShownOnce": True,
            "secretReturnedInResponse": False,
            "replacedExistingSecret": replaced_existing,
            "handling": (
                "The client secret was written to secretFile by this server and is NOT "
                "included in this response. ZITADEL will not show it again. This server "
                "has not confirmed that the destination's consumer has read or loaded "
                "it; check the consumer before assuming the credential is in use. It is "
                "never written to the server audit log."
                + (
                    " Any secret this service account held before is no longer valid."
                    if replaced_existing
                    else ""
                )
            ),
        }
    )


def _require_machine_user(client: ZitadelClient, user_id: str, *, operation: str) -> Mapping[str, Any]:
    """Read ``user_id`` and refuse unless it is a machine user.

    ZITADEL itself refuses a key or PAT for a human user (``user.write`` on a
    user type that cannot authenticate with one), but the refusal arrives after
    the approval was spent and as provider text. Catching it here turns it into
    an ``invalid_request`` that names the reason and costs no provider write.
    A failed read is *not* treated as "not a machine user": it propagates, because
    an unreachable instance is not evidence about the user.
    """
    current = client.request("GET", f"/v2/users/{user_id}", operation=operation)
    user = current.get("user") if isinstance(current, Mapping) else None
    if not isinstance(user, Mapping):
        raise OperationError("instance returned no user object", field="user_id")
    if not user.get("machine"):
        raise OperationError(
            "user is not a machine user; keys and personal access tokens apply only to "
            "service accounts",
            field="user_id",
        )
    return user


def _require_expiration(arguments: Mapping[str, Any]) -> str:
    """The canonical expiry, or a refusal naming ``expiration_date``."""
    value = arguments.get("expiration_date")
    if value is None:
        raise OperationError(
            "expiration_date is required: the provider requires an expiry for a key or "
            "personal access token (an RFC 3339 UTC timestamp such as 2027-01-01T00:00:00Z)",
            field="expiration_date",
        )
    try:
        return canonical_timestamp(value)
    except ArgumentError as exc:
        raise OperationError(str(exc), field=exc.field) from None


def _existing_key_ids(client: ZitadelClient, user_id: str) -> set[str] | None:
    """Key ids the user already has, or ``None`` if the read failed.

    ``AddKey`` generates the key id itself and has no "keep any existing key"
    flag: each call adds a key. The result says how many other keys the account
    held so a caller that expected one key can rotate the extra out — but a
    failed listing must not turn a successful creation into an error.
    """
    try:
        payload = client.request(
            "POST",
            _KEYS_SEARCH,
            json_body={
                "pagination": {"offset": 0, "limit": 1000},
                "filters": [{"userIdFilter": {"id": user_id}}],
            },
            operation="zitadel_create_machine_key",
        )
    except (ZitadelAPIError, ZitadelTransportError):
        return None
    if not isinstance(payload, Mapping):
        return None
    return {
        str(row.get("id"))
        for row in payload.get("result") or []
        if isinstance(row, Mapping) and row.get("id") is not None
    }


def _decode_key_content(value: Any) -> str | None:
    """Decode ``AddKeyResponse.key_content`` (``bytes`` → base64 in protojson).

    Returns the UTF-8 text of the key document. A value that is not base64 is
    treated as a provider that sent the document already decoded — the two
    cannot be confused, because ``{`` is not in the base64 alphabet. ``None``
    means the value was empty or decoded to bytes that are not UTF-8; the caller
    refuses rather than delivering something a consumer cannot parse.
    """
    if not isinstance(value, str) or not value:
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return value
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _verify_credential_present(
    client: ZitadelClient,
    *,
    path: str,
    user_id: str,
    credential_id: str,
    operation: str,
) -> tuple[bool, str]:
    """Confirm the new key/PAT id appears in the user's listing.

    Best effort *after* the credential was delivered: a read failure must not
    turn a successful issue into an error the caller would retry (which would
    mint a second credential). It reports ``verified: false`` with the reason.
    """
    try:
        payload = client.request(
            "POST",
            path,
            json_body={
                "pagination": {"offset": 0, "limit": 1000},
                "filters": [{"userIdFilter": {"id": user_id}}],
            },
            operation=operation,
        )
    except (ZitadelAPIError, ZitadelTransportError) as exc:
        status = getattr(exc, "status", None)
        return False, f"read-back unavailable ({type(exc).__name__}{f' {status}' if status else ''})"
    except Exception as exc:  # noqa: BLE001 - the credential is already issued and delivered
        return False, f"read-back failed unexpectedly ({type(exc).__name__})"
    if not isinstance(payload, Mapping):
        return False, "read-back returned no listing object"
    found = any(
        isinstance(row, Mapping) and str(row.get("id")) == credential_id
        for row in payload.get("result") or []
    )
    if not found:
        return False, "read-back did not list the new credential"
    return True, "listing read-back included the new credential id"


def create_machine_key(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """Issue a key for a machine user; the key document goes to the sink only.

    ``UserService/AddKey`` → ``POST /v2/users/{user_id}/keys`` with
    ``{userId, expirationDate, publicKey?}`` and a
    ``{creationDate, keyId, keyContent}`` response
    (``proto/zitadel/user/v2/user_service.proto`` + ``user/v2/key.proto`` at
    v4.20.5). ``expiration_date`` is ``timestamp.required`` in the proto, so it
    is a required argument here.

    ``keyContent`` is a ZITADEL service-account key document (a JSON object whose
    ``key`` field is an RSA private key) that ZITADEL will never show again. It
    is written to the configured secret sink as one file and the result carries
    only the file name, size and fingerprint.

    ``public_key`` is accepted as a DETACHED PUBLIC key (PEM): exactly one
    ``PUBLIC KEY`` (SubjectPublicKeyInfo) or ``RSA PUBLIC KEY`` (PKCS#1) block,
    validated and canonicalised by :func:`zitadel_ops.arguments.public_key_pem`
    — the same rule the server and the signer apply before a plan or an
    approval. The proto field is ``bytes``: JSON carries it base64-encoded, and
    that encoding is done here so a caller never has to. Supplying it means
    ZITADEL keeps only the public half and issues no private key, so nothing is
    written to the sink. What the response's ``keyContent`` carries in that case
    is not stated by the pinned protos; it is never returned or stored either
    way, only checked for presence.
    """
    user_id = validate_id(arguments.get("user_id"), "user_id")
    expiration = _require_expiration(arguments)
    public_key = _public_key_argument(arguments.get("public_key"))
    # Resolve and preflight the destination before the provider is asked to
    # issue anything — but only when a private half will actually be issued: a
    # caller-supplied public key writes nothing, so demanding a destination for
    # it would refuse a call that has no secret.
    target: DeliveryTarget | None = None
    replace = False
    if public_key is None:
        target, replace = _delivery_plan(client._settings, arguments)
    # Read the user first: a human user is refused here, before any write.
    _require_machine_user(client, user_id, operation="zitadel_create_machine_key")
    existing = _existing_key_ids(client, user_id)

    body: dict[str, Any] = {"userId": user_id, "expirationDate": expiration}
    if public_key is not None:
        body["publicKey"] = base64.b64encode(public_key).decode("ascii")
    payload = client.request(
        "POST",
        f"/v2/users/{user_id}/keys",
        json_body=body,
        operation="zitadel_create_machine_key",
        idempotent=False,
    )
    if not isinstance(payload, Mapping):
        raise OperationError("instance returned no key object; a key may or may not have been created")
    key_id = _require_id_from_response(payload.get("keyId"), field="key id", operation="AddKey")

    if public_key is not None:
        # Nothing secret: ZITADEL generated no private half. Report the id and
        # say plainly that the caller keeps the private key.
        verified, verification = _verify_credential_present(
            client,
            path=_KEYS_SEARCH,
            user_id=user_id,
            credential_id=key_id,
            operation="zitadel_create_machine_key",
        )
        return ToolResult(
            {
                "userId": user_id,
                "keyId": key_id,
                "creationDate": payload.get("creationDate"),
                "expirationDate": expiration,
                "publicKeySupplied": True,
                "secretReturnedInResponse": False,
                "verified": verified,
                "verification": verification,
                "handling": (
                    "The public key was supplied by the caller, so ZITADEL holds no private "
                    "key for it and no secret was issued. Keep the matching private key where "
                    "the client that will sign assertions can read it."
                ),
            }
        )

    content = payload.get("keyContent")
    document = _decode_key_content(content)
    if document is None:
        raise OperationError(
            f"ZITADEL created key {key_id} but returned no usable key document; the key exists "
            "and its private half cannot be retrieved again. Remove it and issue a new one.",
            field="keyContent",
        )
    assert target is not None, "a private key is issued implies a resolved destination"
    try:
        delivery = target.store(
            label=f"machine-key-{user_id}-{key_id}", value=document, replace=replace
        )
    except SecretDeliveryError as exc:
        raise SecretDeliveryError.after_provider_write(
            f"ZITADEL created key {key_id} for user {user_id}, but the key document could not "
            f"be delivered to destination {target.name!r} ({exc})."
            + _delivery_advice(exc),
            exc,
        ) from None
    verified, verification = _verify_credential_present(
        client,
        path=_KEYS_SEARCH,
        user_id=user_id,
        credential_id=key_id,
        operation="zitadel_create_machine_key",
    )
    return ToolResult(
        {
            "userId": user_id,
            "keyId": key_id,
            "creationDate": payload.get("creationDate"),
            "expirationDate": expiration,
            **delivery,
            "secretIsShownOnce": True,
            "secretReturnedInResponse": False,
            "publicKeySupplied": False,
            "keysBeforeCreation": len(existing) if existing is not None else None,
            "verified": verified,
            "verification": verification,
            "handling": (
                "The key document was written to secretFile by this server and is NOT included "
                "in this response. ZITADEL will not show it again: move it into the consumer's "
                "secret store and delete the file. It is never written to the server audit log."
                + (
                    " This account already held other keys; issuing this one did not revoke them."
                    if existing
                    else ""
                )
            ),
        }
    )


def _public_key_argument(value: Any) -> bytes | None:
    """Validate a caller-supplied detached public key (PEM) for ``AddKey``.

    The rule is the one the server and the signer apply before a plan or an
    approval (:func:`zitadel_ops.arguments.public_key_pem`), called again here on the
    value that is actually sent: exactly one ``PUBLIC KEY`` (SubjectPublicKeyInfo)
    or ``RSA PUBLIC KEY`` (PKCS#1) block, base64 body, no private label, at most
    8192 decoded bytes. The text is re-rendered canonically (LF, 64-column
    body, one trailing newline) so the bytes sent are the bytes the digest
    bound. The refusal never quotes the value.
    """
    if value is None:
        return None
    if not isinstance(value, str) or not trim(value):
        raise OperationError("public_key must be a PEM string", field="public_key")
    try:
        text = public_key_pem(value, field="public_key")
    except ArgumentError as exc:
        raise OperationError(str(exc), field="public_key") from None
    body = "".join(line for line in text.splitlines() if not line.startswith("-----"))
    raw = base64.b64decode(body, validate=True)
    return text.encode("utf-8")


def _existing_pat_ids(client: ZitadelClient, user_id: str) -> set[str] | None:
    """PAT ids the user already has, or ``None`` if the read failed (see keys)."""
    try:
        payload = client.request(
            "POST",
            _PATS_SEARCH,
            json_body={
                "pagination": {"offset": 0, "limit": 1000},
                "filters": [{"userIdFilter": {"id": user_id}}],
            },
            operation="zitadel_create_personal_access_token",
        )
    except (ZitadelAPIError, ZitadelTransportError):
        return None
    if not isinstance(payload, Mapping):
        return None
    return {
        str(row.get("id"))
        for row in payload.get("result") or []
        if isinstance(row, Mapping) and row.get("id") is not None
    }


def create_personal_access_token(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """Issue a PAT for a machine user; the token goes to the sink only.

    ``UserService/AddPersonalAccessToken`` → ``POST /v2/users/{user_id}/pats``
    with ``{userId, expirationDate}`` and a ``{creationDate, tokenId, token}``
    response (``user_service.proto`` + ``user/v2/pat.proto`` at v4.20.5).
    ``expiration_date`` is ``timestamp.required`` in the proto. ``token`` is a
    bearer credential ZITADEL shows once, so it is written to the sink and never
    enters the result.
    """
    user_id = validate_id(arguments.get("user_id"), "user_id")
    expiration = _require_expiration(arguments)
    target, replace = _delivery_plan(client._settings, arguments)
    _require_machine_user(client, user_id, operation="zitadel_create_personal_access_token")
    existing = _existing_pat_ids(client, user_id)

    payload = client.request(
        "POST",
        f"/v2/users/{user_id}/pats",
        json_body={"userId": user_id, "expirationDate": expiration},
        operation="zitadel_create_personal_access_token",
        idempotent=False,
    )
    if not isinstance(payload, Mapping):
        raise OperationError(
            "instance returned no token object; a personal access token may or may not have been created"
        )
    token_id = _require_id_from_response(
        payload.get("tokenId"), field="token id", operation="AddPersonalAccessToken"
    )
    token = payload.get("token")
    if not isinstance(token, str) or not token:
        raise OperationError(
            f"ZITADEL created personal access token {token_id} but returned no token value; "
            "the token exists and cannot be retrieved again. Remove it and issue a new one.",
            field="token",
        )
    try:
        delivery = target.store(
            label=f"machine-pat-{user_id}-{token_id}", value=token, replace=replace
        )
    except SecretDeliveryError as exc:
        raise SecretDeliveryError.after_provider_write(
            f"ZITADEL created personal access token {token_id} for user {user_id}, but the "
            f"token could not be delivered to destination {target.name!r} ({exc})."
            + _delivery_advice(exc),
            exc,
        ) from None
    verified, verification = _verify_credential_present(
        client,
        path=_PATS_SEARCH,
        user_id=user_id,
        credential_id=token_id,
        operation="zitadel_create_personal_access_token",
    )
    return ToolResult(
        {
            "userId": user_id,
            "tokenId": token_id,
            "creationDate": payload.get("creationDate"),
            "expirationDate": expiration,
            **delivery,
            "secretIsShownOnce": True,
            "secretReturnedInResponse": False,
            "tokensBeforeCreation": len(existing) if existing is not None else None,
            "verified": verified,
            "verification": verification,
            "handling": (
                "The personal access token was written to secretFile by this server and is NOT "
                "included in this response. ZITADEL will not show it again: move it into the "
                "consumer's secret store and delete the file. It is never written to the server "
                "audit log."
                + (
                    " This account already held other tokens; this call did not revoke them."
                    if existing
                    else ""
                )
            ),
        }
    )


def create_api_application(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """Create an API application (OAuth2 client) in a project.

    ``ApplicationService/CreateApplication`` (Connect) with
    ``{projectId, name, apiConfiguration: {authMethodType}}``. With
    ``API_AUTH_METHOD_TYPE_BASIC`` the response carries ``clientId`` and
    ``clientSecret`` once; with ``API_AUTH_METHOD_TYPE_PRIVATE_KEY_JWT`` only
    ``clientId`` (the consumer signs its own JWT).
    """
    project_id = validate_id(arguments.get("project_id"), "project_id")
    name = _require_str(arguments, "name")
    auth_method = _enum(arguments, "auth_method_type", _API_AUTH_METHOD_TYPES) or "API_AUTH_METHOD_TYPE_BASIC"
    # Only a BASIC application makes ZITADEL issue a secret, so only that case
    # reserves a destination; refusing a created application because of a
    # delivery slot it would never use would be wrong.
    delivery_target: tuple[DeliveryTarget | None, bool] = (
        _delivery_plan(client._settings, arguments)
        if auth_method == "API_AUTH_METHOD_TYPE_BASIC"
        else (None, False)
    )
    body = {
        "projectId": project_id,
        "name": name,
        "apiConfiguration": {"authMethodType": auth_method},
    }
    payload = client.connect(
        APPLICATION_SERVICE,
        "CreateApplication",
        body,
        operation="zitadel_create_api_application",
        idempotent=False,
    )
    application_id = _require_id_from_response(
        payload.get("applicationId"), field="application id", operation="CreateApplication"
    )
    api = payload.get("apiConfiguration") if isinstance(payload.get("apiConfiguration"), Mapping) else {}
    client_id = api.get("clientId")
    client_secret = api.get("clientSecret")
    # DELIVER THE SECRET FIRST. The read-back below is an extra provider round
    # trip, and anything that throws there would destroy the only copy of a
    # credential ZITADEL will never show again. Nothing between here and the
    # destination write may raise for a reason that loses the value.
    delivery: dict[str, Any] | None = None
    if isinstance(client_secret, str) and client_secret:
        target, replace = delivery_target
        assert target is not None, "a client secret implies a resolved destination"
        try:
            delivery = target.store(
                label=f"application-secret-{application_id}",
                value=client_secret,
                replace=replace,
            )
        except SecretDeliveryError as exc:
            raise SecretDeliveryError.after_provider_write(
                f"ZITADEL created application {application_id} and issued a client secret, "
                f"but it could not be delivered to destination {target.name!r} ({exc})."
                + _delivery_advice(exc)
                + " The application exists.",
                exc,
            ) from None
    try:
        verified, verification = _verify_application(client, application_id, project_id, name)
    except Exception as exc:  # noqa: BLE001 - the create and the secret are already facts
        verified, verification = _unexpected_readback_failure(exc)
    result: dict[str, Any] = {
        "applicationId": application_id,
        "projectId": project_id,
        "name": name,
        "authMethodType": auth_method,
        "clientId": client_id if isinstance(client_id, str) and client_id else None,
        "creationDate": payload.get("creationDate"),
        "verified": verified,
        "verification": verification,
    }
    if delivery is not None:
        result.update(delivery)
        result["secretIsShownOnce"] = True
        result["secretReturnedInResponse"] = False
        result["handling"] = (
            "The client secret was written to secretFile by this server and is NOT included "
            "in this response. Store it now; it cannot be retrieved again (it can be rotated "
            "with zitadel_generate_application_secret). It is never written to the server "
            "audit log."
        )
    return ToolResult(result)


def generate_application_secret(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """Rotate the client secret of an API/OIDC application.

    ``GenerateClientSecret`` → ``POST
    /zitadel.application.v2.ApplicationService/GenerateClientSecret`` with
    ``{applicationId, projectId}``. Used for rotation: the previous secret stops
    working.
    """
    application_id = validate_id(arguments.get("application_id"), "application_id")
    project_id = validate_id(arguments.get("project_id"), "project_id")
    target, replace = _delivery_plan(client._settings, arguments)
    payload = client.connect(
        APPLICATION_SERVICE,
        "GenerateClientSecret",
        {"applicationId": application_id, "projectId": project_id},
        operation="zitadel_generate_application_secret",
        idempotent=False,
    )
    secret = payload.get("clientSecret")
    if not isinstance(secret, str) or not secret:
        raise OperationError("instance returned no client secret; the previous one may still be active")
    try:
        delivery = target.store(
            label=f"application-secret-{application_id}", value=secret, replace=replace
        )
    except SecretDeliveryError as exc:
        raise SecretDeliveryError.after_provider_write(
            f"ZITADEL rotated the client secret for application {application_id}, but it "
            f"could not be delivered to destination {target.name!r} ({exc})."
            + _delivery_advice(exc)
            + " The previous secret is already revoked.",
            exc,
        ) from None
    return ToolResult(
        {
            "applicationId": application_id,
            "projectId": project_id,
            **delivery,
            "creationDate": payload.get("creationDate"),
            "secretIsShownOnce": True,
            "secretReturnedInResponse": False,
            "previousSecretRevoked": True,
            "handling": (
                "The new secret was written to secretFile by this server and is NOT included "
                "in this response. It replaces the old one, which no longer works. It cannot "
                "be retrieved again. This server has not confirmed that the destination's "
                "consumer has read or reloaded it; the consumer may still hold the revoked "
                "secret until it does. It is never written to the server audit log."
            ),
        }
    )


def _unexpected_readback_failure(exc: BaseException) -> tuple[bool, str]:
    """A read-back raised something the provider-error branch does not expect.

    The create and (with ``BASIC``) the secret delivery are already done, so the
    caller must get a result that says the application exists and the secret is
    where it was delivered — not an error that invites a retry creating a second
    application. No exception text is reproduced: it may carry provider output.
    """
    return (
        False,
        f"read-back failed unexpectedly ({type(exc).__name__}); the application was "
        "created and any client secret was delivered to the secret sink",
    )


def _verify_application(
    client: ZitadelClient, application_id: str, project_id: str, name: str
) -> tuple[bool, str]:
    """Read the application back; a create is only "verified" if it is there.

    The read-back is best effort *after* a successful create: a failed read
    must not turn a created application (and an already-issued secret) into an
    error the caller would retry. The result says plainly whether it was
    confirmed.
    """
    try:
        payload = client.connect(
            APPLICATION_SERVICE,
            "GetApplication",
            {"applicationId": application_id},
            operation="zitadel_create_api_application",
        )
    except (ZitadelAPIError, ZitadelTransportError) as exc:
        status = getattr(exc, "status", None)
        return False, f"read-back unavailable ({type(exc).__name__}{f' {status}' if status else ''})"
    app = payload.get("application") if isinstance(payload, Mapping) else None
    if not isinstance(app, Mapping):
        return False, "read-back returned no application object"
    if app.get("projectId") != project_id or app.get("name") != name:
        return False, "read-back does not match the created project/name"
    return True, "GetApplication read-back matched projectId and name"


def _uri_list(arguments: Mapping[str, Any], field: str, *, required: bool) -> list[str] | None:
    """A redirect-URI list: a JSON array of absolute URIs, never a split string."""
    value = arguments.get(field)
    if value is None:
        if required:
            raise OperationError(f"{field} must be a non-empty list of URIs", field=field)
        return None
    if isinstance(value, list) and not value and not required:
        # An explicit empty list is meaningful: it clears the field.
        return []
    try:
        validate_redirect_uris(field, value)
    except ArgumentError as exc:
        raise OperationError(str(exc), field=field) from exc
    return [trim(item) for item in value]  # type: ignore[union-attr]


def create_oidc_application(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """Create an OIDC application (a web/SPA/native OAuth2 client) in a project.

    ``ApplicationService/CreateApplication`` (Connect) with
    ``{projectId, name, oidcConfiguration: {redirectUris, responseTypes,
    grantTypes, applicationType, authMethodType, postLogoutRedirectUris?,
    developmentMode?, accessTokenType?}}`` — the v4.20.5
    ``CreateOIDCApplicationRequest``, **not** the v1 ``OIDCConfig`` (which has
    ``devMode`` and a different ``applicationType``/``authMethodType`` enum).

    With ``OIDC_AUTH_METHOD_TYPE_BASIC`` or ``OIDC_AUTH_METHOD_TYPE_POST`` the
    response carries ``clientSecret`` once. It is written to the secret sink
    **before** the read-back (see :func:`create_api_application` for why), and
    the result carries the file, never the value. A provider error body is never
    reproduced, because one may echo a secret that was just issued.

    ZITADEL checks the combination (a native app may not use a client secret, a
    public client must be ``NONE``, response and grant types must line up with
    the application type). This tool does not re-implement that matrix: a
    combination the instance refuses comes back as its own 4xx with the status
    forwarded.
    """
    project_id = validate_id(arguments.get("project_id"), "project_id")
    name = _require_str(arguments, "name", max_length=_PROJECT_NAME_MAX)
    redirect_uris = _uri_list(arguments, "redirect_uris", required=True)
    application_type = _enum(arguments, "application_type", _OIDC_APPLICATION_TYPES) or "OIDC_APP_TYPE_WEB"
    auth_method = _enum(arguments, "auth_method_type", _OIDC_AUTH_METHODS) or "OIDC_AUTH_METHOD_TYPE_BASIC"
    access_token_type = _enum(
        arguments, "access_token_type", frozenset({"OIDC_TOKEN_TYPE_BEARER", "OIDC_TOKEN_TYPE_JWT"})
    )
    # The proto's own rule: response_type UNSPECIFIED is rejected
    # (``not_in: [0]``), so the default must be a real type.
    response_types = _enum_list(arguments.get("response_types"), "response_types") or [
        "OIDC_RESPONSE_TYPE_CODE"
    ]
    # OIDCGrantType 0 is AUTHORIZATION_CODE, a real type, so "unset" and
    # "authorization_code" are indistinguishable on the wire: default to it.
    grant_types = _enum_list(arguments.get("grant_types"), "grant_types") or [
        "OIDC_GRANT_TYPE_AUTHORIZATION_CODE"
    ]
    oidc: dict[str, Any] = {
        "redirectUris": redirect_uris,
        "responseTypes": response_types,
        "grantTypes": grant_types,
        "applicationType": application_type,
        "authMethodType": auth_method,
        # OIDCVersion has exactly one value (OIDC_VERSION_1_0 = 0), which
        # proto3 omits on the wire; sending it explicitly is the same value.
    }
    post_logout = _uri_list(arguments, "post_logout_redirect_uris", required=False)
    if post_logout is not None:
        oidc["postLogoutRedirectUris"] = post_logout
    development_mode = arguments.get("development_mode")
    if development_mode is not None:
        if not isinstance(development_mode, bool):
            raise OperationError("development_mode must be a boolean", field="development_mode")
        oidc["developmentMode"] = development_mode
    if access_token_type is not None:
        oidc["accessTokenType"] = access_token_type
    for source, oidc_field in (
        ("access_token_role_assertion", "accessTokenRoleAssertion"),
        ("id_token_role_assertion", "idTokenRoleAssertion"),
    ):
        value = arguments.get(source)
        if value is not None:
            if not isinstance(value, bool):
                raise OperationError(f"{source} must be a boolean", field=source)
            oidc[oidc_field] = value

    body = {"projectId": project_id, "name": name, "oidcConfiguration": oidc}
    # BASIC and POST make ZITADEL issue a client secret once; NONE and
    # PRIVATE_KEY_JWT do not, so only the secret-issuing methods reserve a
    # destination. Resolved before the provider call, so a bad destination
    # refuses the call instead of losing a credential ZITADEL just issued.
    delivery_target: tuple[DeliveryTarget | None, bool] = (
        _delivery_plan(client._settings, arguments)
        if auth_method in _OIDC_SECRET_METHODS
        else (None, False)
    )
    payload = client.connect(
        APPLICATION_SERVICE,
        "CreateApplication",
        body,
        operation="zitadel_create_oidc_application",
        idempotent=False,
    )
    if not isinstance(payload, Mapping):
        raise OperationError("instance returned no application id for the created OIDC application")
    application_id = _require_id_from_response(
        payload.get("applicationId"), field="application id", operation="CreateApplication"
    )
    configuration = payload.get("oidcConfiguration")
    configuration = configuration if isinstance(configuration, Mapping) else {}
    client_id = configuration.get("clientId") if isinstance(configuration.get("clientId"), str) else None
    client_secret = configuration.get("clientSecret")
    # The secret first: the read-back below is an extra provider round trip and
    # must not be able to destroy the only copy of a once-only credential.
    delivery: dict[str, Any] | None = None
    if isinstance(client_secret, str) and client_secret:
        target, replace = delivery_target
        assert target is not None, "a client secret implies a resolved destination"
        try:
            delivery = target.store(
                label=f"oidc-application-secret-{application_id}",
                value=client_secret,
                replace=replace,
            )
        except SecretDeliveryError as exc:
            raise SecretDeliveryError.after_provider_write(
                f"ZITADEL created OIDC application {application_id} and issued a client secret, "
                f"but it could not be delivered to destination {target.name!r} ({exc})."
                + _delivery_advice(exc)
                + " The application exists.",
                exc,
            ) from None
    try:
        verified, verification = _verify_oidc_application(
            client, application_id, project_id, name, client_id
        )
    except Exception as exc:  # noqa: BLE001 - the create and the secret are already facts
        verified, verification = _unexpected_readback_failure(exc)
    result: dict[str, Any] = {
        "applicationId": application_id,
        "projectId": project_id,
        "name": name,
        "type": "OIDC",
        "applicationType": application_type,
        "authMethodType": auth_method,
        "redirectUris": redirect_uris,
        "responseTypes": response_types,
        "grantTypes": grant_types,
        "clientId": client_id,
        "nonCompliant": configuration.get("nonCompliant"),
        "creationDate": payload.get("creationDate"),
        "verified": verified,
        "verification": verification,
    }
    if delivery is not None:
        result.update(delivery)
        result["secretIsShownOnce"] = True
        result["secretReturnedInResponse"] = False
        result["handling"] = (
            "The client secret was written to secretFile by this server and is NOT included "
            "in this response. Store it now; it cannot be retrieved again (it can be rotated "
            "with zitadel_generate_application_secret). It is never written to the server "
            "audit log."
        )
    elif auth_method in _OIDC_SECRET_METHODS:
        # A client_secret method that returned no secret is a provider anomaly,
        # not a success with an empty credential: say so rather than let the
        # caller believe a secret exists somewhere.
        result["secretIssued"] = False
        result["warning"] = (
            "ZITADEL returned no client secret for this client_secret auth method. The "
            "application exists but has no usable credential; rotate with "
            "zitadel_generate_application_secret."
        )
    return ToolResult(result)


def _verify_oidc_application(
    client: ZitadelClient,
    application_id: str,
    project_id: str,
    name: str,
    client_id: str | None,
) -> tuple[bool, str]:
    try:
        payload = client.connect(
            APPLICATION_SERVICE,
            "GetApplication",
            {"applicationId": application_id},
            operation="zitadel_create_oidc_application",
        )
    except (ZitadelAPIError, ZitadelTransportError) as exc:
        status = getattr(exc, "status", None)
        return False, f"read-back unavailable ({type(exc).__name__}{f' {status}' if status else ''})"
    app = payload.get("application") if isinstance(payload, Mapping) else None
    if not isinstance(app, Mapping):
        return False, "read-back returned no application object"
    configuration = app.get("oidcConfiguration")
    if not isinstance(configuration, Mapping):
        return False, "read-back has no oidcConfiguration; the application is not an OIDC application"
    if app.get("projectId") != project_id or app.get("name") != name:
        return False, "read-back does not match the created project/name"
    read_client_id = configuration.get("clientId")
    if client_id and read_client_id and read_client_id != client_id:
        return False, "read-back client id does not match the create response"
    return True, "GetApplication read-back matched projectId, name and type"


def _enum_list(value: Any, field: str) -> list[str] | None:
    """Canonical enum list (list or comma-separated string), already validated."""
    if value is None:
        return None
    items = value.split(",") if isinstance(value, str) else list(value)
    return [trim(item) for item in items]


def create_authorization(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """Grant a user roles on a project (an "authorization" / role assignment).

    ``AuthorizationService/CreateAuthorization`` (Connect) with ``{userId,
    projectId, organizationId, roleKeys}``. This is what makes a freshly
    created service account able to call an API, so it is required for M2M
    provisioning; it is an escalation primitive, so it is approval-gated like
    every write.
    """
    user_id = validate_id(arguments.get("user_id"), "user_id")
    project_id = validate_id(arguments.get("project_id"), "project_id")
    organization_id = validate_id(arguments.get("organization_id"), "organization_id")
    role_keys = _role_keys(arguments.get("role_keys"))
    payload = client.connect(
        AUTHORIZATION_SERVICE,
        "CreateAuthorization",
        {
            "userId": user_id,
            "projectId": project_id,
            "organizationId": organization_id,
            "roleKeys": role_keys,
        },
        operation="zitadel_create_authorization",
        idempotent=False,
    )
    authorization_id = _require_id_from_response(
        payload.get("id"), field="authorization id", operation="CreateAuthorization"
    )
    return ToolResult(
        {
            "authorizationId": authorization_id,
            "userId": user_id,
            "projectId": project_id,
            "organizationId": organization_id,
            "roleKeys": role_keys,
            "creationDate": payload.get("creationDate"),
        }
    )


def _role_keys(value: Any) -> list[str]:
    """The handler's role-key coercion — literally the rule the server and signer use."""
    try:
        return role_keys(value)
    except ArgumentError as exc:
        raise OperationError(str(exc)) from exc


def deactivate_user(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    return _set_user_state(client, arguments, action="deactivate", expected="USER_STATE_INACTIVE")


def reactivate_user(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    return _set_user_state(client, arguments, action="reactivate", expected="USER_STATE_ACTIVE")


def _set_user_state(client: ZitadelClient, arguments: Mapping[str, Any], *, action: str, expected: str) -> ToolResult:
    user_id = validate_id(arguments.get("user_id"), "user_id")
    # A safety read: deactivating a machine user can take a service offline, and
    # the service account acting will have permissions in many orgs it does not
    # administer. Reads happen before any write so the operator sees the type.
    current = client.request("GET", f"/v2/users/{user_id}", operation=f"zitadel_{action}_user")
    user = current.get("user") if isinstance(current, Mapping) else {}
    if not isinstance(user, Mapping):
        raise OperationError("instance returned no user object")
    before = user.get("state")
    client.request(
        "POST",
        f"/v2/users/{user_id}/{action}",
        json_body={},
        operation=f"zitadel_{action}_user",
        idempotent=True,
    )
    after_payload = client.request("GET", f"/v2/users/{user_id}", operation=f"zitadel_{action}_user")
    after_user = after_payload.get("user") if isinstance(after_payload, Mapping) else {}
    after = after_user.get("state") if isinstance(after_user, Mapping) else None
    return ToolResult(
        {
            "userId": user_id,
            "action": action,
            "stateBefore": before,
            "stateAfter": after,
            "verified": after == expected,
        }
    )


def update_human_profile(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    user_id = validate_id(arguments.get("user_id"), "user_id")
    profile_body: dict[str, Any] = {}
    for source, target in (("given_name", "givenName"), ("family_name", "familyName"), ("display_name", "displayName")):
        value = _optional_str(arguments, source)
        if value is not None:
            profile_body[target] = value
    if not profile_body:
        raise OperationError("at least one of given_name, family_name, display_name must be set")
    client.request(
        "PATCH",
        f"/v2/users/{user_id}",
        json_body={"human": {"profile": profile_body}},
        operation="zitadel_update_human_profile",
        idempotent=True,
    )
    readback = client.request("GET", f"/v2/users/{user_id}", operation="zitadel_update_human_profile")
    user = readback.get("user") if isinstance(readback, Mapping) else None
    return ToolResult({"userId": user_id, "user": project_user(user) if isinstance(user, Mapping) else None})


def delete_user(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """Delete a user, and only report success when the deletion is verified.

    ``DeleteUser`` → ``DELETE /v2/users/{user_id}`` (200 + ``details``; 404 when
    the id does not exist). A follow-up ``GET`` returning 404 is evidence of
    deletion **only if** the DELETE itself returned a success status: a 404 on
    the read-back after a 200 delete means the user is gone (ZITADEL removes
    the read model), while a 404 to the delete is "no such user" and must not
    be reported as "deleted". A 403/other error on either call is reported as
    the provider's error, never as a successful deletion.
    """
    user_id = validate_id(arguments.get("user_id"), "user_id")
    current = client.request("GET", f"/v2/users/{user_id}", operation="zitadel_delete_user")
    user = current.get("user") if isinstance(current, Mapping) else {}
    if not isinstance(user, Mapping):
        raise OperationError("instance returned no user object")
    before = user.get("state")
    if before == "USER_STATE_DELETED":
        raise OperationError("user is already deleted; nothing to do")

    # The delete itself. A ZitadelAPIError (403, 404, 5xx) propagates as a
    # provider error and the caller sees nothing that claims success.
    delete_reply = client.request(
        "DELETE", f"/v2/users/{user_id}", operation="zitadel_delete_user", idempotent=True
    )

    # Verification. Only a 404 after a successful delete means "gone";
    # anything else (still present, still in a non-deleted state, or a read
    # error the client raises) means the deletion is *not* verified.
    after: str | None = None
    removed = False
    try:
        after_payload = client.request("GET", f"/v2/users/{user_id}", operation="zitadel_delete_user")
    except ZitadelAPIError as exc:
        if exc.status == 404:
            removed = True
            after = "not_found"
        else:
            raise
    else:
        after_user = after_payload.get("user") if isinstance(after_payload, Mapping) else {}
        after = after_user.get("state") if isinstance(after_user, Mapping) else None
        removed = after == "USER_STATE_DELETED"

    if not removed:
        raise OperationError(
            "delete was accepted by the instance but the user is still readable "
            f"(state {after!r}); deletion is NOT verified"
        )
    return ToolResult(
        {
            "userId": user_id,
            "deleted": True,
            "verified": True,
            "verification": "404 on read-back after a successful delete" if after == "not_found" else "state USER_STATE_DELETED on read-back",
            "stateBefore": before,
            "stateAfter": after,
            "providerResponse": _delete_response_shape(delete_reply),
            "irreversible": True,
        }
    )


def _delete_response_shape(reply: Any) -> dict[str, Any]:
    """What ZITADEL answered to the DELETE (no free-form body echoed back)."""
    if reply is None:
        return {"body": "empty"}
    if isinstance(reply, Mapping):
        details = reply.get("details")
        sequence = details.get("sequence") if isinstance(details, Mapping) else None
        return {"body": "object", "sequence": sequence if isinstance(sequence, (int, str)) else None}
    return {"body": type(reply).__name__}


def list_capabilities(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """What this server implements, and what it deliberately does not.

    Built from the live registry so the answer cannot drift from the tools that
    actually exist. The active ``GateConfig`` arrives out-of-band in
    ``arguments["__server_context"]`` (the server's own dispatch puts it there,
    and strips it from what it passes on), so the report describes the server
    that is running rather than the process environment at call time.
    """
    from .gate import DENIED_OPERATIONS, IRREVERSIBLE_OPERATIONS

    arguments = arguments or {}
    context = arguments.get("__server_context") or {}
    gate = context.get("gate") or load_gate()
    sink = client._settings.secret_sink
    destinations = getattr(client._settings, "secret_destinations", None)
    secret_sink = client._settings.delivers_secrets
    delivery_report: dict[str, Any] = {
        "deliveryMechanism": (
            "named-file"
            if destinations is not None
            else ("sink-directory" if sink is not None else "none-disabled")
        ),
        "defaultDestination": getattr(client._settings, "secret_default_destination", None),
        "destinations": (
            destinations.describe()["destinations"] if destinations is not None else []
        ),
        "consumerAcknowledged": False,
    }
    if destinations is None and sink is None:
        delivery_report["note"] = (
            "Secret-returning tools are disabled: without a destination their "
            "provider-created plaintext would have to enter the MCP response. Set "
            "ZITADEL_MCP_SECRET_DESTINATIONS (a named file per consumer) or the legacy "
            "ZITADEL_MCP_SECRET_SINK_DIR to enable them."
        )
    elif destinations is not None and sink is not None:
        from .delivery import _sink_inside_conflict

        conflict = _sink_inside_conflict(destinations, sink)
        if conflict is not None:
            delivery_report["configurationError"] = (
                f"destination {conflict!r} is inside the legacy secret sink directory "
                f"({sink.describe()}); secret-returning calls are refused until one of "
                "the two is moved"
            )
    policy_text = {
        "signed": "each write needs a token signed outside this server",
        "agent": (
            "agent-directed: writes execute on the first call; the calling agent decides "
            "whether to plan first with dry_run"
        ),
        "none": "read-only: no writes are served",
    }[gate.approval]
    return ToolResult(
        {
            "instance": client._settings.api_origin,
            "mode": gate.mode,
            "approvalMechanism": gate.approval,
            "approvalPolicy": policy_text,
            "reads": sorted(op.name for op in REGISTRY if op.effect == "read"),
            "writes": sorted(op.name for op in REGISTRY if op.effect == "write"),
            "writesAdvertised": gate.serves_writes,
            "disabledTools": disabled_tool_reasons(gate, secret_sink=secret_sink),
            "secretSink": (
                {"configured": True, "directory": sink.describe()}
                if sink is not None
                else {
                    "configured": False,
                    "note": (
                        "The legacy secret sink is not configured. Named destinations "
                        "(ZITADEL_MCP_SECRET_DESTINATIONS) may still be; see "
                        "secretDelivery."
                    ),
                }
            ),
            "secretDelivery": delivery_report,
            "secretReturningWrites": sorted(SECRET_RETURNING_OPERATIONS),
            "m2mProvisioning": [
                "zitadel_create_machine_user",
                "zitadel_add_machine_secret",
                "zitadel_create_machine_key",
                "zitadel_create_personal_access_token",
                "zitadel_create_api_application",
                "zitadel_generate_application_secret",
                "zitadel_create_authorization",
            ],
            "webClientProvisioning": [
                "zitadel_create_project",
                "zitadel_add_project_role",
                "zitadel_create_oidc_application",
                "zitadel_create_authorization",
            ],
            "irreversibleWrites": sorted(IRREVERSIBLE_OPERATIONS),
            "implementedDeletes": ["zitadel_delete_user"],
            "notImplemented": {
                "deletes": sorted(DENIED_OPERATIONS),
                "note": (
                    "These ZITADEL delete operations exist upstream and are NOT implemented "
                    "here. Absence of a tool is the control; there is no generic passthrough."
                ),
            },
            "unsupportedUpstreamActions": [
                "deactivate/activate/delete organizations, domains, metadata and organization settings "
                "(create and rename are implemented)",
                "remove/update project roles (add and list are implemented; the key is immutable)",
                "create/update/delete project grants",
                "update/activate/deactivate/delete applications (create: API and OIDC; secret rotation)",
                "SAML application creation",
                "update/deactivate/delete role assignments (create is implemented)",
                "machine key and personal access token revocation (creation and listing are implemented)",
                "set/reset passwords, email or phone changes, MFA factors, IdP links, passkeys",
                "instance settings writes (security policy, branding, login policy)",
                "reading audit events, sessions, user metadata, identity providers, projects by id",
            ],
        }
    )


# Registry ------------------------------------------------------------------


def _op(
    name: str,
    effect: Effect,
    summary: str,
    description: str,
    accepted: list[str],
    required: list[str],
    handler: Callable[[ZitadelClient, Mapping[str, Any]], ToolResult],
    *,
    non_idempotent: bool = False,
    irreversible: bool = False,
    plan_warning: str | None = None,
    list_arguments: Sequence[str] = (),
    destination_arguments: Sequence[str] = (),
    bool_arguments: Sequence[str] = (),
) -> Operation:
    return Operation(
        name=name,
        effect=effect,
        summary=summary,
        description=description,
        accepted=frozenset(accepted),
        required=frozenset(required),
        handler=handler,
        non_idempotent=non_idempotent,
        irreversible=irreversible,
        _list_arguments=frozenset(list_arguments),
        _destination_arguments=frozenset(destination_arguments),
        _bool_arguments=frozenset(bool_arguments),
        plan_warning=plan_warning,
    )


_PAGING = ["offset", "page_size"]


REGISTRY: tuple[Operation, ...] = (
    _op(
        "zitadel_whoami",
        "read",
        "Identify the service account and instance.",
        "Returns the configured instance origin, the authentication method, the service "
        "user id when one is configured (and that user's projection), and a short fingerprint "
        "of the loaded credential — never the key, client id or secret. "
        "Use it to confirm which credential a deployment is using.",
        [],
        [],
        whoami,
    ),
    _op(
        "zitadel_health",
        "read",
        "Check that the instance answers.",
        "Fetches the instance's OIDC discovery document (unauthenticated) and reports whether "
        "its issuer matches ZITADEL_BASE_URL.",
        [],
        [],
        health,
    ),
    _op(
        "zitadel_list_capabilities",
        "read",
        "List what this server can and cannot do.",
        "Enumerates the implemented tools by effect class and the ZITADEL operations this "
        "server deliberately does not implement, so a caller never has to guess.",
        [],
        [],
        list_capabilities,
    ),
    _op(
        "zitadel_list_users",
        "read",
        "Search users.",
        "Lists users with optional exact/prefix/contains filters on email or username, an "
        "organization filter and a state filter. Returns identity fields only.",
        ["email", "username", "match", "organization_id", "state", *_PAGING],
        [],
        list_users,
    ),
    _op(
        "zitadel_get_user",
        "read",
        "Get one user by id.",
        "Returns the projected identity of one user, including state and login names.",
        ["user_id"],
        ["user_id"],
        get_user,
    ),
    _op(
        "zitadel_list_user_authorizations",
        "read",
        "List a user's project role grants.",
        "Returns the role assignments (authorizations) of one user with project and role keys, "
        "via zitadel.authorization.v2.AuthorizationService/ListAuthorizations.",
        ["user_id", "page_size"],
        ["user_id"],
        list_user_authorizations,
    ),
    _op(
        "zitadel_list_applications",
        "read",
        "List a project's applications and client IDs.",
        "Lists the API/OIDC/SAML applications of one project with their client IDs (never "
        "secrets) via zitadel.application.v2.ApplicationService/ListApplications. An OIDC "
        "application's clientId is included, so a provisioned Relying Party's id can be read "
        "back; SAML applications have no client id.",
        ["project_id", "offset", "page_size"],
        ["project_id"],
        list_applications,
    ),
    _op(
        "zitadel_list_machine_keys",
        "read",
        "List a service account's keys (metadata only).",
        "Lists the key IDs, organization, creation and expiry of a machine user's keys via "
        "zitadel.user.v2.UserService/ListKeys (POST /v2/users/keys/search, filtered by user id). "
        "Never returns key material: the key document exists only in the create response and is "
        "written to the secret sink.",
        ["user_id", "offset", "page_size"],
        ["user_id"],
        list_machine_keys,
    ),
    _op(
        "zitadel_list_personal_access_tokens",
        "read",
        "List a service account's personal access tokens (metadata only).",
        "Lists the token IDs, organization, creation and expiry of a machine user's personal "
        "access tokens via zitadel.user.v2.UserService/ListPersonalAccessTokens "
        "(POST /v2/users/pats/search, filtered by user id). Never returns the token value.",
        ["user_id", "offset", "page_size"],
        ["user_id"],
        list_personal_access_tokens,
    ),
    _op(
        "zitadel_list_organizations",
        "read",
        "Search organizations.",
        "Lists organizations, optionally filtered by exact name or a text-match method.",
        ["name", "match", *_PAGING],
        [],
        list_organizations,
    ),
    _op(
        "zitadel_get_default_organization",
        "read",
        "Read the instance's default organization.",
        "Returns the default organization id and default language from the instance settings "
        "(requires policy.read).",
        [],
        [],
        get_default_organization,
    ),
    _op(
        "zitadel_list_projects",
        "read",
        "List projects.",
        "Lists projects with pagination, optionally restricted to one organization, via "
        "zitadel.project.v2.ProjectService/ListProjects. Read-only: projects are not modified.",
        ["organization_id", "offset", "page_size"],
        [],
        list_projects,
    ),
    _op(
        "zitadel_list_project_roles",
        "read",
        "List a project's roles.",
        "Lists the roles of one project via zitadel.project.v2.ProjectService/ListProjectRoles, "
        "optionally filtered by role key or display name with an exact/prefix/contains match. "
        "Page size is capped by the deployment.",
        ["project_id", "role_key", "display_name", "match", "offset", "page_size"],
        ["project_id"],
        list_project_roles,
    ),
    _op(
        "zitadel_create_project",
        "write",
        "Create a project.",
        "Creates a project in an organization via zitadel.project.v2.ProjectService/CreateProject "
        "with a name and optional role-assertion, authorization-required, project-access-required "
        "and private-labeling settings. ZITADEL generates the project id (the caller cannot choose "
        "it) and it is read back to confirm the settings took effect. Creating a project changes "
        "nothing that exists; it is a new, empty vessel for applications and roles.",
        [
            "organization_id",
            "name",
            "project_role_assertion",
            "authorization_required",
            "project_access_required",
            "private_labeling_setting",
        ],
        ["organization_id", "name"],
        create_project,
        non_idempotent=True,
    ),
    _op(
        "zitadel_update_project",
        "write",
        "Update a project's name or settings.",
        "Changes the name and/or the role-assertion, authorization-required, project-access-required "
        "and private-labeling settings of an existing project via "
        "zitadel.project.v2.ProjectService/UpdateProject. Only the settings you supply are sent; an "
        "omitted setting is left unchanged (it is not reset to false). Read back to confirm.",
        [
            "project_id",
            "name",
            "project_role_assertion",
            "authorization_required",
            "project_access_required",
            "private_labeling_setting",
        ],
        ["project_id"],
        update_project,
        plan_warning=(
            "This overwrites the settings it names on an existing project. Turning on "
            "authorization_required or project_access_required changes who can log in to every "
            "application of this project; a user or organization without a grant is then refused. "
            "Settings you do not supply are left as they are."
        ),
    ),
    _op(
        "zitadel_add_project_role",
        "write",
        "Add a role to a project.",
        "Adds one role (key, display name, optional group) to a project via "
        "zitadel.project.v2.ProjectService/AddProjectRole. The key is unique within the project and "
        "cannot be changed later; a repeat key is refused by ZITADEL. Read back with "
        "ListProjectRoles to confirm. Granting the role to a user is a separate authorization call.",
        ["project_id", "role_key", "display_name", "group"],
        ["project_id", "role_key", "display_name"],
        add_project_role,
        non_idempotent=True,
    ),
    _op(
        "zitadel_create_organization",
        "write",
        "Create an organization.",
        "Creates a new organization with the given unique name via "
        "zitadel.org.v2.OrganizationService/AddOrganization (POST /v2/organizations). No admin "
        "users are created; grant roles afterwards with zitadel_create_authorization. The id is "
        "generated by ZITADEL and read back to verify the create.",
        ["name"],
        ["name"],
        create_organization,
        non_idempotent=True,
    ),
    _op(
        "zitadel_update_organization_name",
        "write",
        "Rename an organization.",
        "Changes an organization's name via zitadel.org.v2.OrganizationService/UpdateOrganization "
        "(POST /v2/organizations/{organization_id}). WARNING: the name generates the "
        "organization's default domain, so its default domain and, where that domain is the login "
        "suffix, its users' login names change with it. The name is read back to verify the "
        "change.",
        ["organization_id", "name"],
        ["organization_id", "name"],
        update_organization_name,
        plan_warning=(
            "RenameOrganization changes the organization's default domain (derived from the "
            "name) and, where that domain is the login suffix, its users' login names. Roles, "
            "projects and applications are not affected."
        ),
    ),
    _op(
        "zitadel_create_machine_user",
        "write",
        "Create a service account (machine user).",
        "Creates a machine user with a name and optional description in a named organization. "
        "No credential is created: call zitadel_create_personal_access_token or "
        "zitadel_create_machine_key next (each writes its one-shot credential to the secret "
        "sink), or zitadel_add_machine_secret for a client secret. This is the first step of M2M "
        "provisioning.",
        ["name", "description", "username", "organization_id", "access_token_type"],
        ["name"],
        create_machine_user,
        non_idempotent=True,
    ),
    _op(
        "zitadel_add_machine_secret",
        "write",
        "Generate a client secret for a service account (shown once).",
        "Calls AddSecret and writes the generated client secret ONE TIME to the server's "
        "configured secret destination; the response contains the file path and a fingerprint, "
        "never the value. ZITADEL cannot show it again. If the service account already has a "
        "client secret, it is REPLACED and stops working (AddSecretRequest has no discard "
        "switch). Refused for human users. Available only when the deployment configures "
        "ZITADEL_MCP_SECRET_DESTINATIONS or ZITADEL_MCP_SECRET_SINK_DIR. `destination` names one "
        "of the operator-configured destinations (never a path); `replace: true` is required to "
        "overwrite a destination file that already exists.",
        ["user_id", "destination", "replace"],
        ["user_id"],
        add_machine_secret,
        non_idempotent=True,
        destination_arguments=["destination"],
        bool_arguments=["replace"],
        plan_warning=(
            "AddSecret cannot ask ZITADEL to keep the existing credential: if this service "
            "account already has a client secret, it is overwritten and stops working. Use "
            "zitadel_generate_application_secret for API applications; if you only wanted to "
            "confirm the existing secret, do not approve this call."
        ),
    ),
    _op(
        "zitadel_create_machine_key",
        "write",
        "Issue a key for a service account (key file written once to the sink).",
        "Calls zitadel.user.v2.UserService/AddKey (POST /v2/users/{user_id}/keys) with a required "
        "expiration_date and writes the returned key document ONE TIME to the server's configured "
        "secret destination; the response carries the file path and a fingerprint, never the key. "
        "ZITADEL cannot show the key again. Optionally supply public_key (a PEM public key): "
        "ZITADEL then holds only the public half, no private key is issued and no destination is "
        "written. Without public_key, available only when the deployment configures "
        "ZITADEL_MCP_SECRET_DESTINATIONS or ZITADEL_MCP_SECRET_SINK_DIR. `destination` names one "
        "of the operator-configured destinations (never a path); `replace: true` is required to "
        "overwrite a destination file that already exists. Machine users only.",
        ["user_id", "expiration_date", "public_key", "destination", "replace"],
        ["user_id", "expiration_date"],
        create_machine_key,
        non_idempotent=True,
        destination_arguments=["destination"],
        bool_arguments=["replace"],
    ),
    _op(
        "zitadel_create_personal_access_token",
        "write",
        "Issue a personal access token for a service account (written once to the sink).",
        "Calls zitadel.user.v2.UserService/AddPersonalAccessToken (POST /v2/users/{user_id}/pats) "
        "with a required expiration_date and writes the returned bearer token ONE TIME to the "
        "server's configured secret destination; the response carries the file path and a "
        "fingerprint, never the token. ZITADEL cannot show it again. Available only when the "
        "deployment configures ZITADEL_MCP_SECRET_DESTINATIONS or ZITADEL_MCP_SECRET_SINK_DIR. "
        "`destination` names one of the operator-configured destinations (never a path); "
        "`replace: true` is required to overwrite a destination file that already exists. "
        "Machine users only.",
        ["user_id", "expiration_date", "destination", "replace"],
        ["user_id", "expiration_date"],
        create_personal_access_token,
        non_idempotent=True,
        destination_arguments=["destination"],
        bool_arguments=["replace"],
    ),
    _op(
        "zitadel_create_api_application",
        "write",
        "Create an API application (OAuth2 client) in a project.",
        "Creates an API-type application. With API_AUTH_METHOD_TYPE_BASIC the client secret is "
        "written once to the server's configured secret destination (the response names the "
        "file, not the value); with API_AUTH_METHOD_TYPE_PRIVATE_KEY_JWT only the client ID is "
        "issued. Available only when the deployment configures ZITADEL_MCP_SECRET_DESTINATIONS or "
        "ZITADEL_MCP_SECRET_SINK_DIR. `destination` names one of the operator-configured "
        "destinations (never a path); `replace: true` is required to overwrite a destination "
        "file that already exists.",
        ["project_id", "name", "auth_method_type", "destination", "replace"],
        ["project_id", "name"],
        create_api_application,
        non_idempotent=True,
        destination_arguments=["destination"],
        bool_arguments=["replace"],
    ),
    _op(
        "zitadel_create_oidc_application",
        "write",
        "Create an OIDC application (web, SPA or native client) in a project.",
        "Creates an OIDC application via zitadel.application.v2.ApplicationService/CreateApplication "
        "with an oidcConfiguration: redirect URIs, response types, grant types, application type and "
        "token-endpoint auth method. With OIDC_AUTH_METHOD_TYPE_BASIC or _POST ZITADEL issues a client "
        "secret once; it is written to the server's configured secret destination (the response "
        "names the file, not the value) and the application is read back. With _NONE or "
        "_PRIVATE_KEY_JWT no secret is issued and no destination is written. Available only when "
        "the deployment configures ZITADEL_MCP_SECRET_DESTINATIONS or "
        "ZITADEL_MCP_SECRET_SINK_DIR. `destination` names one of the operator-configured "
        "destinations (never a path); `replace: true` is required to overwrite a destination "
        "file that already exists.",
        [
            "project_id",
            "name",
            "redirect_uris",
            "response_types",
            "grant_types",
            "application_type",
            "auth_method_type",
            "post_logout_redirect_uris",
            "development_mode",
            "access_token_type",
            "access_token_role_assertion",
            "id_token_role_assertion",
            "destination",
            "replace",
        ],
        ["project_id", "name", "redirect_uris"],
        create_oidc_application,
        non_idempotent=True,
        list_arguments=("redirect_uris", "post_logout_redirect_uris"),
        destination_arguments=["destination"],
        bool_arguments=["replace"],
        plan_warning=(
            "This creates a new OIDC client that can authenticate users against this instance. "
            "The redirect URIs you list are the only callbacks it may use; a wildcard or an "
            "http:// URI is accepted only in development mode. If the auth method issues a client "
            "secret, it is shown once and written to the server's configured secret destination."
        ),
    ),
    _op(
        "zitadel_generate_application_secret",
        "write",
        "Rotate an application's client secret (shown once, old one revoked).",
        "Generates a new client secret for an API/OIDC application and invalidates the previous "
        "one. The new secret is written once to the server's configured secret destination (the "
        "response names the file, not the value). Available only when the deployment configures "
        "ZITADEL_MCP_SECRET_DESTINATIONS or ZITADEL_MCP_SECRET_SINK_DIR. `destination` names one "
        "of the operator-configured destinations (never a path); `replace: true` is required to "
        "overwrite a destination file that already exists.",
        ["application_id", "project_id", "destination", "replace"],
        ["application_id", "project_id"],
        generate_application_secret,
        non_idempotent=True,
        destination_arguments=["destination"],
        bool_arguments=["replace"],
    ),
    _op(
        "zitadel_create_authorization",
        "write",
        "Grant a user roles on a project (role assignment).",
        "Creates an authorization so a user (usually a service account) receives role keys on a "
        "project, via zitadel.authorization.v2.AuthorizationService/CreateAuthorization. This is "
        "what lets a new M2M client call an API; it grants privilege, so it is approval-gated.",
        ["user_id", "project_id", "organization_id", "role_keys"],
        ["user_id", "project_id", "organization_id", "role_keys"],
        create_authorization,
        non_idempotent=True,
    ),
    _op(
        "zitadel_create_human_user",
        "write",
        "Create a human user.",
        "Creates a human user with a profile and email in a named organization. By default a "
        "verification email is sent (sendCode); mark_email_verified settles the address without "
        "that email and should only be used for an address the operator controls. No password is "
        "set by this tool.",
        [
            "email",
            "given_name",
            "family_name",
            "display_name",
            "username",
            "preferred_language",
            "gender",
            "organization_id",
            "mark_email_verified",
        ],
        ["email", "given_name", "family_name"],
        create_human_user,
        non_idempotent=True,
    ),
    _op(
        "zitadel_deactivate_user",
        "write",
        "Deactivate a user.",
        "Deactivates a user (reversible with zitadel_reactivate_user). Reads the user first so "
        "the result includes the type and state before and after.",
        ["user_id"],
        ["user_id"],
        deactivate_user,
    ),
    _op(
        "zitadel_reactivate_user",
        "write",
        "Reactivate a user.",
        "Reactivates a deactivated user and reports the state before and after.",
        ["user_id"],
        ["user_id"],
        reactivate_user,
    ),
    _op(
        "zitadel_update_human_profile",
        "write",
        "Update a human user's profile names.",
        "Updates given name, family name and/or display name. Other profile fields, email, "
        "password and metadata are not modified.",
        ["user_id", "given_name", "family_name", "display_name"],
        ["user_id"],
        update_human_profile,
    ),
    _op(
        "zitadel_delete_user",
        "write",
        "Delete a user (irreversible).",
        "DELETES a user from the instance. ZITADEL cannot restore a deleted user; the same "
        "identity, username and email cannot be reused by recreating it. This is the only delete "
        "operation this server implements, and it requires human approval like every other write.",
        ["user_id"],
        ["user_id"],
        delete_user,
        irreversible=True,
    ),
)

_BY_NAME: dict[str, Operation] = {op.name: op for op in REGISTRY}


def build_registry() -> dict[str, Operation]:
    if len(_BY_NAME) != len(REGISTRY):
        raise OperationError("duplicate operation name in registry")
    for op in REGISTRY:
        if op.name in PERMITTED_DELETES:
            continue
        if op.name.startswith(("delete_", "zitadel_delete_")) or op.name.endswith(("_delete", "_remove")):
            raise OperationError(f"{op.name}: delete operations are not part of this server")
        if not op.required <= op.accepted:
            raise OperationError(f"{op.name}: required arguments must be accepted")
    return dict(_BY_NAME)
