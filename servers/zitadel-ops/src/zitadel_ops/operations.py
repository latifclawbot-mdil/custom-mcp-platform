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

import json
import re
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence

from .arguments import (
    ID_PATTERN,
    LIST_FIELDS,
    ArgumentError,
    normalize,
    role_keys,
    trim,
    validate,
)
from .auth import ZITADEL_API_AUDIENCE_SCOPE
from .client import ZitadelAPIError, ZitadelClient, ZitadelTransportError
from .gate import (
    PERMITTED_DELETES,
    SECRET_RETURNING_OPERATIONS,
    Effect,
    disabled_tool_reasons,
    load_gate,
)
from .secret_sink import SecretSinkError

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


class OperationError(RuntimeError):
    """A well-formed request the operation itself refuses. Message is safe to show.

    ``field`` names the refused argument when the refusal is about one value
    (set by :func:`validate_arguments`), so the server can report *which*
    argument is invalid without echoing it.
    """

    def __init__(self, message: str, *, field: str | None = None) -> None:
        super().__init__(message)
        self.field = field


class SecretDeliveryError(RuntimeError):
    """ZITADEL issued a secret and the configured sink could not store it.

    This is deliberately distinct from :class:`OperationError`: the provider
    write already happened (and, for a rotation, already invalidated the old
    credential), so the caller must not read this as "nothing happened, retry
    the same way". The message never contains the secret.

    ``effect_possible`` carries the sink's own verdict: ``True`` when the
    failure came after bytes may have reached the file (a failed fsync), i.e. a
    copy may exist on disk even though the delivery is reported as failed.
    """

    def __init__(self, message: str, *, effect_possible: bool = False) -> None:
        super().__init__(message)
        self.effect_possible = effect_possible


#: Provider error codes are identifiers; anything else is provider free text.
_SAFE_ERROR_CODE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


#: Provider error codes are identifiers. Anything else in that field is
#: provider free text and is dropped rather than echoed.
_SAFE_ERROR_CODE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

#: The only sentence a secret-returning operation may show for a provider
#: failure. It names no free text from the response; callers get status and code
#: as structured fields.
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
    #: Extra list-valued arguments beyond :data:`zitadel_ops.arguments.LIST_FIELDS`
    #: (a registry may narrow, never widen, the shared canonicalisation).
    _list_arguments: frozenset[str] = frozenset()
    #: A statement the plan must carry whenever this write is planned (e.g.
    #: "this overwrites existing state"). Never part of the digest.
    plan_warning: str | None = None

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
    """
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
        raise OperationError(f"{field} must be a non-empty string")
    value = trim(value)
    if len(value) > max_length:
        raise OperationError(f"{field} must be at most {max_length} characters")
    return value


def _optional_str(arguments: Mapping[str, Any], field: str, *, max_length: int = MAX_TEXT_LENGTH) -> str | None:
    value = arguments.get(field)
    if value is None:
        return None
    if not isinstance(value, str):
        raise OperationError(f"{field} must be a string")
    value = trim(value)
    if not value:
        return None
    if len(value) > max_length:
        raise OperationError(f"{field} must be at most {max_length} characters")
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


def list_applications(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """List one project's applications via ``ApplicationService/ListApplications``.

    Body: ``{pagination, filters: [{projectIdFilter: {projectId}}]}``; response
    ``{pagination, applications: [{applicationId, projectId, name, state,
    apiConfiguration: {clientId, authMethodType}}]}``. Client IDs are returned
    (an operator needs them); secrets are not — they only ever exist in a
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


# -- writes -----------------------------------------------------------------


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
                "No credential exists yet. Call zitadel_add_machine_secret for a client secret, "
                "or create a key/PAT outside this server."
            ),
        }
    )


def _deliver_secret(settings: Any, *, label: str, value: str) -> dict[str, Any]:
    """Hand a provider-created secret to the configured sink, never the caller.

    The tool is advertised only when ``settings.secret_sink`` is set (see
    :func:`zitadel_ops.gate.mcp_tool_names`), so the ``None`` branch is a
    defence-in-depth refusal rather than an expected state. On failure the
    exception message is sink metadata only; the value is dropped with the
    frame.
    """
    sink = getattr(settings, "secret_sink", None)
    if sink is None:
        raise SecretDeliveryError(
            "this deployment has no secret sink, so the provider-created secret was "
            "discarded instead of being returned. Configure ZITADEL_MCP_SECRET_SINK_DIR "
            "and issue a new secret."
        )
    try:
        return sink.deliver(label=label, value=value)
    except SecretSinkError as exc:
        error = SecretDeliveryError(str(exc))
        error.effect_possible = exc.effect_possible
        raise error from None


def add_machine_secret(client: ZitadelClient, arguments: Mapping[str, Any]) -> ToolResult:
    """Generate a client secret for an existing machine user.

    ``AddSecret`` → ``POST /v2/users/{user_id}/secret`` with an empty body.
    The response carries ``clientSecret`` **once**; ZITADEL cannot return it
    again. The value is written to the configured secret sink and only the
    file's path, size and fingerprint enter the tool result — never the value.

    ``AddSecretRequest`` in the pinned protos has no field that discards the
    user's existing secret, so calling it on a machine user that already has
    one replaces it. The plan warns about that; the result reports whether a
    secret already existed when the call was made.
    """
    user_id = validate_id(arguments.get("user_id"), "user_id")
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
        delivery = _deliver_secret(
            client._settings, label=f"machine-secret-{user_id}", value=secret
        )
    except SecretDeliveryError as exc:
        raise SecretDeliveryError(
            f"ZITADEL issued a client secret for user {user_id}, but it could not be "
            f"written to the secret sink ({exc}). The value was discarded and cannot be "
            "retrieved from ZITADEL; any previous secret for this user is no longer "
            "valid. Call again to issue a new one.",
            effect_possible=exc.effect_possible,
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
                "included in this response. ZITADEL will not show it again: move it into "
                "the consumer's secret store and delete the file. It is never written to "
                "the server audit log."
                + (
                    " Any secret this service account held before is no longer valid."
                    if replaced_existing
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
    # sink write may raise for a reason that loses the value.
    delivery: dict[str, Any] | None = None
    if isinstance(client_secret, str) and client_secret:
        try:
            delivery = _deliver_secret(
                client._settings,
                label=f"application-secret-{application_id}",
                value=client_secret,
            )
        except SecretDeliveryError as exc:
            raise SecretDeliveryError(
                f"ZITADEL created application {application_id} and issued a client secret, "
                f"but it could not be written to the secret sink ({exc}). The value was "
                "discarded and cannot be retrieved; the application exists. Rotate its "
                "secret with zitadel_generate_application_secret once the sink is usable.",
                effect_possible=exc.effect_possible,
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
        delivery = _deliver_secret(
            client._settings,
            label=f"application-secret-{application_id}",
            value=secret,
        )
    except SecretDeliveryError as exc:
        raise SecretDeliveryError(
            f"ZITADEL rotated the client secret for application {application_id}, but it "
            f"could not be written to the secret sink ({exc}). The value was discarded; "
            "the previous secret is already revoked. Call again once the sink is usable.",
            effect_possible=exc.effect_possible,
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
                "be retrieved again; it is never written to the server audit log."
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
    secret_sink = sink is not None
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
                        "Secret-returning tools are disabled: without a sink their provider-created "
                        "plaintext would have to enter the MCP response. Set "
                        "ZITADEL_MCP_SECRET_SINK_DIR to enable them."
                    ),
                }
            ),
            "secretReturningWrites": sorted(SECRET_RETURNING_OPERATIONS),
            "m2mProvisioning": [
                "zitadel_create_machine_user",
                "zitadel_add_machine_secret",
                "zitadel_create_api_application",
                "zitadel_generate_application_secret",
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
                "create/deactivate/delete organizations and domains",
                "create/update/delete projects and project grants",
                "update/delete/activate/deactivate applications (API application create is implemented)",
                "update/deactivate/delete role assignments (create is implemented)",
                "machine keys and personal access tokens (use the ZITADEL Console)",
                "set/reset passwords, email or phone changes, MFA factors, IdP links, passkeys",
                "instance settings writes (security policy, branding, login policy)",
                "reading audit events, sessions, user metadata, identity providers",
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
        "secrets) via zitadel.application.v2.ApplicationService/ListApplications.",
        ["project_id", "offset", "page_size"],
        ["project_id"],
        list_applications,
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
        "zitadel_create_machine_user",
        "write",
        "Create a service account (machine user).",
        "Creates a machine user with a name and optional description in a named organization. "
        "No credential is created: call zitadel_add_machine_secret next, or manage keys/PATs in "
        "the Console. This is the first step of M2M provisioning.",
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
        "configured secret sink; the response contains the file path and a fingerprint, never "
        "the value. ZITADEL cannot show it again. If the service account already has a client "
        "secret, it is REPLACED and stops working (AddSecretRequest has no discard switch). "
        "Refused for human users. Available only when the deployment configures "
        "ZITADEL_MCP_SECRET_SINK_DIR.",
        ["user_id"],
        ["user_id"],
        add_machine_secret,
        non_idempotent=True,
        plan_warning=(
            "AddSecret cannot ask ZITADEL to keep the existing credential: if this service "
            "account already has a client secret, it is overwritten and stops working. Use "
            "zitadel_generate_application_secret for API applications; if you only wanted to "
            "confirm the existing secret, do not approve this call."
        ),
    ),
    _op(
        "zitadel_create_api_application",
        "write",
        "Create an API application (OAuth2 client) in a project.",
        "Creates an API-type application. With API_AUTH_METHOD_TYPE_BASIC the client secret is "
        "written once to the server's secret sink (the response names the file, not the value); "
        "with API_AUTH_METHOD_TYPE_PRIVATE_KEY_JWT only the client ID is issued. Available only "
        "when the deployment configures ZITADEL_MCP_SECRET_SINK_DIR.",
        ["project_id", "name", "auth_method_type"],
        ["project_id", "name"],
        create_api_application,
        non_idempotent=True,
    ),
    _op(
        "zitadel_generate_application_secret",
        "write",
        "Rotate an application's client secret (shown once, old one revoked).",
        "Generates a new client secret for an API/OIDC application and invalidates the previous "
        "one. The new secret is written once to the server's secret sink (the response names the "
        "file, not the value). Available only when the deployment configures "
        "ZITADEL_MCP_SECRET_SINK_DIR.",
        ["application_id", "project_id"],
        ["application_id", "project_id"],
        generate_application_secret,
        non_idempotent=True,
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
