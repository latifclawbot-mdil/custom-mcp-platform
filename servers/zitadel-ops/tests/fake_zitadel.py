"""A fake ZITADEL instance for tests: real HTTPS, real JWT verification.

What makes this a meaningful fake rather than a stub:

* It generates an RSA key pair at startup and hands the service account the
  private half in ZITADEL's key-file format. It then verifies the RS256
  assertion's signature against the public half, plus ``iss``/``sub``/``aud``/
  ``iat``/``exp``. An assertion that is not correctly signed yields ``400
  invalid_grant`` exactly as ZITADEL would.
* It is served over TLS on loopback with a throwaway self-signed certificate,
  so the real code path (``https://`` only, no redirects, no proxy) runs.
* It records every request so tests can assert what was — and was not — sent:
  no duplicate creates on refusal, no body containing a password, no request at
  all for a write that was not approved.
* It implements the *subset* of the ZITADEL v2 contracts this server uses, with
  ZITADEL-shaped response bodies (``id``, ``result``, ``details``), so a wrong
  response field would fail a test rather than pass silently.
* Project, application and authorization management are Connect services in
  ZITADEL v4 (``/<package>.<Service>/<Method>`` with
  ``Connect-Protocol-Version: 1``), not REST ``/v2/.../_search`` routes. The
  fake serves those Connect paths and returns 404 for the two REST guesses the
  server must not use, exactly as the real instance does.
"""

from __future__ import annotations

import base64
import datetime as _dt
import json
import ssl
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

__all__ = ["FakeZitadel", "make_key_pair"]

_DAY_BASE = _dt.datetime(2026, 1, 1, tzinfo=_dt.timezone.utc)
_DAY_FMT = "%Y-%m-%dT%H:%M:%SZ"


def _fmt(when: _dt.datetime) -> str:
    return when.strftime(_DAY_FMT)


def make_key_pair(key_size: int = 2048) -> tuple[str, str]:
    """Return ``(private_pem, public_pem)`` for a fresh RSA key."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    public_pem = (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    return private_pem, public_pem


def _b64d(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _user_epoch(seq: int) -> _dt.datetime:
    return _DAY_BASE + _dt.timedelta(seconds=seq * 2)


def _text_matches(value: str, needle: str, method: str) -> bool:
    """``zitadel.filter.v2.TextFilterMethod`` for the role list filters."""
    if method == "TEXT_FILTER_METHOD_EQUALS":
        return value == needle
    if method == "TEXT_FILTER_METHOD_EQUALS_IGNORE_CASE":
        return value.lower() == needle.lower()
    if method == "TEXT_FILTER_METHOD_STARTS_WITH":
        return value.startswith(needle)
    if method == "TEXT_FILTER_METHOD_STARTS_WITH_IGNORE_CASE":
        return value.lower().startswith(needle.lower())
    if method == "TEXT_FILTER_METHOD_CONTAINS":
        return needle in value
    if method == "TEXT_FILTER_METHOD_CONTAINS_IGNORE_CASE":
        return needle.lower() in value.lower()
    if method == "TEXT_FILTER_METHOD_ENDS_WITH":
        return value.endswith(needle)
    if method == "TEXT_FILTER_METHOD_ENDS_WITH_IGNORE_CASE":
        return value.lower().endswith(needle.lower())
    return False


class _State:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.requests: list[dict[str, Any]] = []
        self.tokens: list[dict[str, Any]] = []
        self.token_validity: float = 3600.0
        self.fail_writes_after_send = False
        self.reject_assertion = False
        # Client-credentials knobs: the fake accepts exactly these values via
        # HTTP Basic, or refuses the grant when none are configured.
        self.client_id: str | None = None
        self.client_secret: str | None = None
        self.reject_client_credentials = False
        self.token_redirect: str | None = None
        # Delete behaviour knobs: the real instance returns 200 then either a
        # 404 or a USER_STATE_DELETED read model, and can refuse with 403.
        self.delete_status: int | None = None
        self.delete_readback: str = "state"  # "state" | "404" | "403" | "500" | "active"
        #: Artificially fail a Connect method: ``{method: (status, body)}``. The
        #: body is provider-controlled free text by design — tests assert that
        #: nothing from it is echoed to a caller that may have just been issued
        #: a secret.
        self.connect_failures: dict[str, tuple[int, dict[str, Any]]] = {}
        self.users: dict[str, dict[str, Any]] = {
            "200000000000000001": {
                "userId": "200000000000000001",
                "state": "USER_STATE_ACTIVE",
                "username": "svc-ops-bot",
                "machine": {"name": "svc-ops-bot", "description": "MCP service account", "hasSecret": False},
                "details": {
                    "sequence": 1,
                    "resourceOwner": "100000000000000001",
                    "creationDate": _fmt(_user_epoch(1)),
                    "changeDate": _fmt(_user_epoch(2)),
                },
            },
            "200000000000000002": {
                "userId": "200000000000000002",
                "state": "USER_STATE_ACTIVE",
                "username": "ada@example.test",
                "human": {
                    "profile": {"givenName": "Ada", "familyName": "Lovelace", "displayName": "Ada Lovelace"},
                    "email": {"email": "ada@example.test", "isVerified": True},
                    "preferredLoginName": "ada@example.test",
                },
                "details": {
                    "sequence": 5,
                    "resourceOwner": "100000000000000001",
                    "creationDate": _fmt(_user_epoch(5)),
                    "changeDate": _fmt(_user_epoch(6)),
                },
            },
            "200000000000000003": {
                "userId": "200000000000000003",
                "state": "USER_STATE_INACTIVE",
                "username": "ex@example.test",
                "human": {
                    "profile": {"givenName": "Ex", "familyName": "Employee"},
                    "email": {"email": "ex@example.test", "isVerified": True},
                },
                "details": {"sequence": 7, "resourceOwner": "100000000000000001"},
            },
        }
        self.orgs = [
            {"id": "100000000000000001", "name": "DefaultOrg", "state": "ORGANIZATION_STATE_ACTIVE", "primaryDomain": "example.test"},
            {"id": "100000000000000002", "name": "SecondOrg", "state": "ORGANIZATION_STATE_ACTIVE", "primaryDomain": "second.test"},
        ]
        self.projects = [
            {
                "projectId": "300000000000000001",
                "organizationId": "100000000000000001",
                "name": "zitadel-api",
                "state": "PROJECT_STATE_ACTIVE",
                "projectRoleAssertion": False,
                "authorizationRequired": False,
                # Contract-backed v4.20.5 Project fields the fake models so a
                # projection can be checked against a full provider object.
                "projectAccessRequired": False,
                "privateLabelingSetting": "PRIVATE_LABELING_SETTING_UNSPECIFIED",
                "creationDate": _fmt(_user_epoch(3)),
                "changeDate": _fmt(_user_epoch(4)),
            }
        ]
        #: Project roles per project id: ``{projectId: {roleKey: role}}``.
        self.project_roles: dict[str, dict[str, dict[str, Any]]] = {}
        self.applications: dict[str, dict[str, Any]] = {}
        self.authorizations: list[dict[str, Any]] = []
        #: Key and PAT stores, keyed by id, in ``user/v2/key.proto`` and
        #: ``user/v2/pat.proto`` shape. ``expires_in_past`` makes an issue call
        #: answer with an expiry that is already behind, so a test can prove the
        #: server refuses rather than silently accepting a dead credential.
        self.keys: dict[str, dict[str, Any]] = {}
        self.pats: dict[str, dict[str, Any]] = {}
        self.issued_key_documents: list[str] = []
        self.issued_pats: list[str] = []
        #: Every client secret the fake has issued, so a test can assert none
        #: of them reached a log or an audit line.
        self.secrets: list[str] = []
        self.next_seq = 10


def _make_handler(state: _State, service_user_id: str, public_keys: dict[str, str], origin_holder: dict[str, str]):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    def verify_assertion(assertion: str) -> tuple[bool, str]:
        try:
            header_b64, claims_b64, sig_b64 = assertion.split(".")
            header = json.loads(_b64d(header_b64))
            claims = json.loads(_b64d(claims_b64))
            signature = _b64d(sig_b64)
        except (ValueError, KeyError):
            return False, "malformed assertion"
        if header.get("alg") != "RS256":
            return False, "unsupported alg"
        pem = public_keys.get(str(header.get("kid")))
        if pem is None:
            return False, "unknown kid"
        public = serialization.load_pem_public_key(pem.encode())
        try:
            public.verify(signature, f"{header_b64}.{claims_b64}".encode(), padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature:
            return False, "bad signature"
        origin = origin_holder["origin"]
        if claims.get("iss") != service_user_id or claims.get("sub") != service_user_id:
            return False, "iss/sub mismatch"
        if str(claims.get("aud", "")).rstrip("/") != origin:
            return False, "aud mismatch"
        now = int(time.time())
        if not isinstance(claims.get("iat"), int) or claims["iat"] > now + 120:
            return False, "iat invalid"
        if not isinstance(claims.get("exp"), int) or claims["exp"] <= now:
            return False, "expired"
        return True, ""

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args: Any) -> None:  # keep test output clean
            return

        # -- helpers -----------------------------------------------------
        def _body(self) -> bytes:
            length = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(length) if length else b""

        def _json(self, status: int, payload: Any, headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(raw)

        def _empty(self, status: int = 204) -> None:
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _record(self, body: bytes) -> bool:
            with state.lock:
                state.requests.append(
                    {
                        "method": self.command,
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "body": body.decode("utf-8", "replace"),
                    }
                )
            return True

        def _authorized(self) -> bool:
            header = self.headers.get("Authorization") or ""
            with state.lock:
                token = state.tokens[-1]["value"] if state.tokens else ""
            return header == f"Bearer {token}"

        def _reject_unauthorized(self) -> bool:
            if self._authorized():
                return False
            self._json(401, {"code": 16, "message": "unauthenticated"})
            return True

        # -- verbs -------------------------------------------------------
        def do_GET(self) -> None:  # noqa: N802
            body = self._body()
            self._record(body)
            path = urlsplit(self.path).path
            if path == "/.well-known/openid-configuration":
                self._json(
                    200,
                    {
                        "issuer": origin_holder["origin"],
                        "authorization_endpoint": f"{origin_holder['origin']}/oauth/v2/authorize",
                        "token_endpoint": f"{origin_holder['origin']}/oauth/v2/token",
                    },
                )
                return
            if self._reject_unauthorized():
                return
            if path == "/v2/settings":
                self._json(200, {"defaultOrganizationId": "100000000000000001", "defaultLanguage": "en"})
                return
            prefix = "/v2/users/"
            if path.startswith(prefix):
                user_id = path[len(prefix):]
                with state.lock:
                    user = state.users.get(user_id)
                    deleted = user is not None and user.get("state") == "USER_STATE_DELETED"
                    mode = state.delete_readback if deleted else "state"
                if mode == "404":
                    self._json(404, {"code": 5, "message": "User could not be found"})
                    return
                if mode == "403":
                    self._json(403, {"code": 7, "message": "permission denied"})
                    return
                if mode == "500":
                    self._json(500, {"code": 13, "message": "internal"})
                    return
                if mode == "active" and deleted and user is not None:
                    # A stale read model: the delete was accepted but the user
                    # still reads as active. Must NOT be reported as deleted.
                    self._json(200, {"user": {**user, "state": "USER_STATE_ACTIVE"}})
                    return
                if user is None:
                    self._json(404, {"code": 5, "message": "User could not be found"})
                    return
                self._json(200, {"user": user})
                return
            self._json(404, {"code": 5, "message": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            body = self._body()
            self._record(body)
            path = urlsplit(self.path).path
            if path == "/oauth/v2/token":
                self._token(body)
                return
            if self._reject_unauthorized():
                return
            if path == "/v2/users":
                self._list_users(body)
                return
            if path == "/v2/users/new":
                self._create_user(body)
                return
            if path == "/v2/organizations/_search":
                try:
                    payload = json.loads(body or b"{}")
                except ValueError:
                    self._json(400, {"code": 3, "message": "invalid body"})
                    return
                with state.lock:
                    orgs = list(state.orgs)
                # v4.20.5 ``org/v2/query.proto``: SearchQuery.id_query →
                # ``{idQuery: {id}}``. Honoured here so a server that verified a
                # create by id would not "find" an unrelated row.
                for query in payload.get("queries") or []:
                    wanted = (query.get("idQuery") or {}).get("id")
                    if wanted:
                        orgs = [o for o in orgs if o["id"] == wanted]
                    name_query = query.get("nameQuery") or {}
                    if name_query.get("name"):
                        orgs = [o for o in orgs if o["name"] == name_query["name"]]
                self._json(200, {"details": {"totalResult": len(orgs)}, "result": orgs})
                return
            if path == "/v2/organizations":
                self._create_organization(body)
                return
            if path == "/v2/users/keys/search":
                self._search_keys(body)
                return
            if path == "/v2/users/pats/search":
                self._search_pats(body)
                return
            if path.startswith("/v2/organizations/") and path.count("/") == 3:
                self._update_organization(path.rsplit("/", 1)[-1], body)
                return
            # -- Connect services (ZITADEL v4) ---------------------------
            if path.startswith("/zitadel."):
                if (self.headers.get("Connect-Protocol-Version") or "") != "1":
                    self._json(400, {"code": "invalid_argument", "message": "Connect-Protocol-Version: 1 required"})
                    return
                self._connect_post(path, body)
                return
            if path.startswith("/v2/users/") and path.endswith("/deactivate"):
                self._set_state(path[len("/v2/users/"):-len("/deactivate")], "USER_STATE_INACTIVE")
                return
            if path.startswith("/v2/users/") and path.endswith("/reactivate"):
                self._set_state(path[len("/v2/users/"):-len("/reactivate")], "USER_STATE_ACTIVE")
                return
            if path.startswith("/v2/users/") and path.endswith("/secret"):
                self._add_machine_secret(path[len("/v2/users/"):-len("/secret")])
                return
            if path.startswith("/v2/users/") and path.endswith("/keys"):
                self._add_key(path[len("/v2/users/"):-len("/keys")], body)
                return
            if path.startswith("/v2/users/") and path.endswith("/pats"):
                self._add_pat(path[len("/v2/users/"):-len("/pats")], body)
                return
            self._json(404, {"code": 5, "message": "not found"})

        def do_PATCH(self) -> None:  # noqa: N802
            body = self._body()
            self._record(body)
            if self._reject_unauthorized():
                return
            path = urlsplit(self.path).path
            if path.startswith("/v2/users/"):
                user_id = path[len("/v2/users/"):]
                try:
                    payload = json.loads(body)
                except ValueError:
                    self._json(400, {"code": 3, "message": "invalid body"})
                    return
                with state.lock:
                    user = state.users.get(user_id)
                    if user is not None:
                        profile = ((payload.get("human") or {}).get("profile")) or {}
                        user.setdefault("human", {}).setdefault("profile", {}).update(profile)
                self._json(200, {"details": {"sequence": 11, "resourceOwner": "100000000000000001"}})
                return
            self._json(404, {"code": 5, "message": "not found"})

        def do_DELETE(self) -> None:  # noqa: N802
            body = self._body()
            self._record(body)
            if self._reject_unauthorized():
                return
            path = urlsplit(self.path).path
            if path.startswith("/v2/users/"):
                user_id = path[len("/v2/users/"):]
                with state.lock:
                    if state.delete_status is not None:
                        status = state.delete_status
                    else:
                        status = None
                    user = state.users.get(user_id)
                    if status is None and user is not None:
                        user["state"] = "USER_STATE_DELETED"
                if status is not None:
                    self._json(status, {"code": 7 if status == 403 else 5, "message": "refused" if status == 403 else "not found"})
                    return
                self._empty()
                return
            self._json(404, {"code": 5, "message": "not found"})

        # -- Connect services --------------------------------------------
        def _connect_post(self, path: str, body: bytes) -> None:
            try:
                payload = json.loads(body or b"{}")
            except ValueError:
                self._json(400, {"code": "invalid_argument", "message": "invalid JSON"})
                return
            if path == "/zitadel.project.v2.ProjectService/ListProjects":
                with state.lock:
                    projects = list(state.projects)
                filters = payload.get("filters") or []
                for flt in filters:
                    org = (flt.get("organizationIdFilter") or {}).get("organizationId")
                    if org:
                        projects = [p for p in projects if p["organizationId"] == org]
                limit = int((payload.get("pagination") or {}).get("limit") or 100)
                self._json(200, {"pagination": {"totalResult": len(projects), "appliedLimit": limit}, "projects": projects[:limit]})
                return
            if path == "/zitadel.project.v2.ProjectService/GetProject":
                self._get_project(payload)
                return
            if path == "/zitadel.project.v2.ProjectService/CreateProject":
                self._create_project(payload)
                return
            if path == "/zitadel.project.v2.ProjectService/UpdateProject":
                self._update_project(payload)
                return
            if path == "/zitadel.project.v2.ProjectService/AddProjectRole":
                self._add_project_role(payload)
                return
            if path == "/zitadel.project.v2.ProjectService/ListProjectRoles":
                self._list_project_roles(payload)
                return
            if path == "/zitadel.application.v2.ApplicationService/ListApplications":
                with state.lock:
                    apps = list(state.applications.values())
                for flt in payload.get("filters") or []:
                    project_id = (flt.get("projectIdFilter") or {}).get("projectId")
                    if project_id:
                        apps = [a for a in apps if a["projectId"] == project_id]
                limit = int((payload.get("pagination") or {}).get("limit") or 100)
                self._json(200, {"pagination": {"totalResult": len(apps), "appliedLimit": limit}, "applications": apps[:limit]})
                return
            if path == "/zitadel.application.v2.ApplicationService/CreateApplication":
                self._create_application(payload)
                return
            if path == "/zitadel.application.v2.ApplicationService/GetApplication":
                failure = state.connect_failures.get("GetApplication")
                if failure is not None:
                    status, body = failure
                    self._json(status, body)
                    return
                with state.lock:
                    app = state.applications.get(str(payload.get("applicationId")))
                if app is None:
                    self._json(404, {"code": "not_found", "message": "application not found"})
                    return
                self._json(200, {"application": app})
                return
            if path == "/zitadel.application.v2.ApplicationService/GenerateClientSecret":
                self._generate_application_secret(payload)
                return
            if path == "/zitadel.authorization.v2.AuthorizationService/CreateAuthorization":
                self._create_authorization(payload)
                return
            if path == "/zitadel.authorization.v2.AuthorizationService/ListAuthorizations":
                with state.lock:
                    grants = list(state.authorizations)
                for flt in payload.get("filters") or []:
                    ids = (flt.get("inUserIds") or {}).get("ids")
                    if ids:
                        grants = [g for g in grants if g["user"]["id"] in ids]
                limit = int((payload.get("pagination") or {}).get("limit") or 100)
                self._json(200, {"pagination": {"totalResult": len(grants), "appliedLimit": limit}, "authorizations": grants[:limit]})
                return
            self._json(404, {"code": "not_found", "message": "unknown Connect method"})

        # -- endpoints ---------------------------------------------------
        def _token(self, body: bytes) -> None:
            form = parse_qs(body.decode())
            grant = form.get("grant_type", [""])[0]
            if grant == "client_credentials":
                with state.lock:
                    redirect = state.token_redirect
                if redirect:
                    self._json(302, {}, headers={"Location": redirect})
                    return
                if not self._client_credentials_ok(form):
                    return
                self._issue_token(form)
                return
            if grant != "urn:ietf:params:oauth:grant-type:jwt-bearer":
                self._json(400, {"error": "unsupported_grant_type"})
                return
            if state.reject_assertion:
                self._json(400, {"error": "invalid_grant", "error_description": "assertion rejected"})
                return
            ok, reason = verify_assertion(form.get("assertion", [""])[0])
            if not ok:
                self._json(400, {"error": "invalid_grant", "error_description": reason})
                return
            self._issue_token(form)

        def _client_credentials_ok(self, form: dict[str, list[str]]) -> bool:
            """HTTP Basic only, form-urlencoded per ``client_secret_basic``.

            ZITADEL documents ``base64(formUrlEncode(client_id) + ":" +
            formUrlEncode(client_secret))`` and this fake enforces it, so a
            client that base64s the raw pair passes here only if neither value
            needs encoding -- which is why the tests use values that do.
            """
            from urllib.parse import unquote_plus

            with state.lock:
                client_id, secret, reject = state.client_id, state.client_secret, state.reject_client_credentials
            if reject or not client_id or not secret:
                self._json(401, {"error": "invalid_client", "error_description": "client credentials not configured"})
                return False
            if "client_secret" in form or "client_id" in form:
                # The body form is a valid ZITADEL method, but this server must
                # use Basic so no secret ever appears in a logged body.
                self._json(400, {"error": "invalid_request", "error_description": "use client_secret_basic"})
                return False
            header = self.headers.get("Authorization") or ""
            if not header.startswith("Basic "):
                self._json(401, {"error": "invalid_client", "error_description": "missing basic auth"})
                return False
            try:
                decoded = base64.b64decode(header[len("Basic "):], validate=True).decode("utf-8")
            except (ValueError, TypeError):
                self._json(401, {"error": "invalid_client", "error_description": "undecodable basic auth"})
                return False
            username, sep, password = decoded.partition(":")
            if not sep or unquote_plus(username) != client_id or unquote_plus(password) != secret:
                self._json(401, {"error": "invalid_client", "error_description": "wrong client"})
                return False
            if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/x-www-form-urlencoded":
                self._json(400, {"error": "invalid_request", "error_description": "wrong content type"})
                return False
            if not form.get("scope", [""])[0]:
                self._json(400, {"error": "invalid_scope", "error_description": "scope required"})
                return False
            return True

        def _issue_token(self, form: dict[str, list[str]]) -> None:
            value = "fake-access-token-" + base64.urlsafe_b64encode(str(time.time_ns()).encode()).decode()
            with state.lock:
                state.tokens.append({"value": value, "scope": form.get("scope", [""])[0]})
            self._json(
                200,
                {"access_token": value, "token_type": "Bearer", "expires_in": int(state.token_validity), "scope": form.get("scope", [""])[0]},
                headers={"Cache-Control": "no-store"},
            )

        def _list_users(self, body: bytes) -> None:
            try:
                payload = json.loads(body or b"{}")
            except ValueError:
                self._json(400, {"code": 3, "message": "invalid body"})
                return
            with state.lock:
                users = list(state.users.values())
            queries = payload.get("queries") or []
            for query in queries:
                if "emailQuery" in query:
                    needle = query["emailQuery"]["emailAddress"].lower()
                    users = [u for u in users if str(((u.get("human") or {}).get("email") or {}).get("email", "")).lower() == needle]
                if "stateQuery" in query:
                    users = [u for u in users if u.get("state") == query["stateQuery"]["state"]]
                if "organizationIdQuery" in query:
                    org = query["organizationIdQuery"]["organizationId"]
                    users = [u for u in users if (u.get("details") or {}).get("resourceOwner") == org]
            limit = int(((payload.get("query") or {}).get("limit")) or 100)
            page = users[:limit]
            self._json(200, {"details": {"totalResult": len(users)}, "result": page})

        def _create_user(self, body: bytes) -> None:
            try:
                payload = json.loads(body or b"{}")
            except ValueError:
                self._json(400, {"code": 3, "message": "invalid body"})
                return
            machine = payload.get("machine")
            if isinstance(machine, dict):
                if not machine.get("name"):
                    self._json(400, {"code": 3, "message": "machine.name is required"})
                    return
                with state.lock:
                    seq = state.next_seq
                    state.next_seq += 1
                    user_id = f"20000000000{seq:07d}"
                    state.users[user_id] = {
                        "userId": user_id,
                        "state": "USER_STATE_ACTIVE",
                        "username": payload.get("username") or user_id,
                        "machine": {
                            "name": machine["name"],
                            "description": machine.get("description"),
                            "hasSecret": False,
                            "accessTokenType": machine.get("accessTokenType") or "ACCESS_TOKEN_TYPE_BEARER",
                        },
                        "details": {
                            "sequence": seq,
                            "resourceOwner": payload.get("organizationId") or "100000000000000001",
                            "creationDate": _fmt(_user_epoch(seq)),
                        },
                    }
                self._json(200, {"id": user_id, "creationDate": _fmt(_user_epoch(seq))})
                return
            human = payload.get("human")
            if not isinstance(human, dict) or "profile" not in human or "email" not in human:
                self._json(400, {"code": 3, "message": "human profile and email are required"})
                return
            if "password" in human:
                # This server must never send a password; prove it would be seen.
                self._json(400, {"code": 3, "message": "password is not accepted by the fake"})
                return
            with state.lock:
                seq = state.next_seq
                state.next_seq += 1
                user_id = f"20000000000{seq:07d}"
                users = [u for u in state.users.values() if str(((u.get("human") or {}).get("email") or {}).get("email", "")).lower() == human["email"]["email"].lower()]
                if users:
                    self._json(409, {"code": 6, "message": "User already exists"})
                    return
                state.users[user_id] = {
                    "userId": user_id,
                    "state": "USER_STATE_INITIAL",
                    "username": payload.get("username") or human["email"]["email"],
                    "human": {
                        "profile": human["profile"],
                        "email": {"email": human["email"]["email"], "isVerified": bool(human["email"].get("isVerified"))},
                        "preferredLoginName": human["email"]["email"],
                    },
                    "details": {
                        "sequence": seq,
                        "resourceOwner": payload.get("organizationId") or "100000000000000001",
                        "creationDate": _fmt(_user_epoch(seq)),
                    },
                }
            self._json(200, {"id": user_id, "creationDate": _fmt(_user_epoch(seq))})

        def _set_state(self, user_id: str, new_state: str) -> None:
            with state.lock:
                user = state.users.get(user_id)
                if user is None:
                    self._json(404, {"code": 5, "message": "User could not be found"})
                    return
                if user["state"] == new_state:
                    self._json(400, {"code": 9, "message": f"user is already {new_state}"})
                    return
                user["state"] = new_state
            self._json(200, {"details": {"sequence": 12, "resourceOwner": "100000000000000001"}})

        def _add_machine_secret(self, user_id: str) -> None:
            failure = state.connect_failures.get("AddMachineSecret")
            if failure is not None:
                status, body = failure
                self._json(status, body)
                return
            with state.lock:
                user = state.users.get(user_id)
                if user is None:
                    self._json(404, {"code": 5, "message": "User could not be found"})
                    return
                if not user.get("machine"):
                    self._json(400, {"code": 9, "message": "user is not a machine user"})
                    return
                secret = "secret-" + base64.urlsafe_b64encode(str(time.time_ns()).encode()).decode().rstrip("=")
                state.secrets.append(secret)
                user["machine"]["hasSecret"] = True
            self._json(200, {"creationDate": _fmt(_user_epoch(20)), "clientSecret": secret})

        # -- project service (contract checks mirror the v4.20.5 protos) --
        def _get_project(self, payload: dict[str, Any]) -> None:
            with state.lock:
                project = next(
                    (p for p in state.projects if p["projectId"] == str(payload.get("projectId"))),
                    None,
                )
            if project is None:
                self._json(404, {"code": "not_found", "message": "project not found"})
                return
            self._json(200, {"project": project})

        def _create_project(self, payload: dict[str, Any]) -> None:
            failure = state.connect_failures.get("CreateProject")
            if failure is not None:
                status, body = failure
                self._json(status, body)
                return
            # CreateProjectRequest v4.20.5: organization_id and name REQUIRED
            # (min_len 1, max_len 200); project_id optional (min_len 1, max_len
            # 200; "If omitted, the system will generate a unique ID"); three
            # bools; private_labeling_setting enum values 0..2.
            organization_id = payload.get("organizationId")
            name = payload.get("name")
            requested_id = payload.get("projectId")
            booleans = ("projectRoleAssertion", "authorizationRequired", "projectAccessRequired")
            unknown = set(payload) - {"organizationId", "projectId", "name", *booleans, "privateLabelingSetting"}
            if unknown:
                # A Connect server rejects an unknown field in a request
                # message; so does this fake, rather than ignoring it.
                self._json(400, {"code": "invalid_argument", "message": f"unknown field(s): {sorted(unknown)}"})
                return
            if not isinstance(organization_id, str) or not 1 <= len(organization_id) <= 200:
                self._json(400, {"code": "invalid_argument", "message": "organization_id: value length must be between 1 and 200"})
                return
            if not isinstance(name, str) or not 1 <= len(name) <= 200:
                self._json(400, {"code": "invalid_argument", "message": "name: value length must be between 1 and 200"})
                return
            if requested_id is not None and (not isinstance(requested_id, str) or not 1 <= len(requested_id) <= 200):
                self._json(400, {"code": "invalid_argument", "message": "project_id: value length must be between 1 and 200"})
                return
            for key in booleans:
                if key in payload and not isinstance(payload[key], bool):
                    self._json(400, {"code": "invalid_argument", "message": f"{key}: expected boolean"})
                    return
            label = payload.get("privateLabelingSetting")
            allowed = {
                "PRIVATE_LABELING_SETTING_UNSPECIFIED",
                "PRIVATE_LABELING_SETTING_ENFORCE_PROJECT_RESOURCE_OWNER_POLICY",
                "PRIVATE_LABELING_SETTING_ALLOW_LOGIN_USER_RESOURCE_OWNER_POLICY",
            }
            if label is not None and label not in allowed:
                self._json(400, {"code": "invalid_argument", "message": "private_labeling_setting: unknown enum value"})
                return
            with state.lock:
                if not any(org["id"] == organization_id for org in state.orgs):
                    self._json(404, {"code": "not_found", "message": "organization not found"})
                    return
                if requested_id is not None and any(p["projectId"] == requested_id for p in state.projects):
                    self._json(409, {"code": "already_exists", "message": "project already exists"})
                    return
                seq = state.next_seq
                state.next_seq += 1
                project_id = requested_id or f"30000000000{seq:07d}"
                project = {
                    "projectId": project_id,
                    "organizationId": organization_id,
                    "name": name,
                    "state": "PROJECT_STATE_ACTIVE",
                    "projectRoleAssertion": bool(payload.get("projectRoleAssertion")),
                    "authorizationRequired": bool(payload.get("authorizationRequired")),
                    "projectAccessRequired": bool(payload.get("projectAccessRequired")),
                    "privateLabelingSetting": label or "PRIVATE_LABELING_SETTING_UNSPECIFIED",
                    "creationDate": _fmt(_user_epoch(seq)),
                }
                state.projects.append(project)
            # CreateProjectResponse: {project_id, creation_date} only.
            self._json(200, {"projectId": project_id, "creationDate": project["creationDate"]})

        def _update_project(self, payload: dict[str, Any]) -> None:
            failure = state.connect_failures.get("UpdateProject")
            if failure is not None:
                status, body = failure
                self._json(status, body)
                return
            project_id = payload.get("projectId")
            if not isinstance(project_id, str) or not 1 <= len(project_id) <= 200:
                self._json(400, {"code": "invalid_argument", "message": "project_id: value length must be between 1 and 200"})
                return
            optional_strings = {"name": 200}
            optional_bools = ("projectRoleAssertion", "authorizationRequired", "projectAccessRequired")
            unknown = set(payload) - {"projectId", "name", *optional_bools, "privateLabelingSetting"}
            if unknown:
                self._json(400, {"code": "invalid_argument", "message": f"unknown field(s): {sorted(unknown)}"})
                return
            # Presence, not truthiness: an omitted optional field means "leave
            # unchanged" in v4.20.5, which the proto encodes as field presence.
            for key, max_len in optional_strings.items():
                if key in payload:
                    value = payload[key]
                    if not isinstance(value, str) or not 1 <= len(value) <= max_len:
                        self._json(400, {"code": "invalid_argument", "message": f"{key}: value length must be between 1 and {max_len}"})
                        return
            for key in optional_bools:
                if key in payload and not isinstance(payload[key], bool):
                    self._json(400, {"code": "invalid_argument", "message": f"{key}: expected boolean"})
                    return
            if "privateLabelingSetting" in payload and payload["privateLabelingSetting"] not in {
                "PRIVATE_LABELING_SETTING_UNSPECIFIED",
                "PRIVATE_LABELING_SETTING_ENFORCE_PROJECT_RESOURCE_OWNER_POLICY",
                "PRIVATE_LABELING_SETTING_ALLOW_LOGIN_USER_RESOURCE_OWNER_POLICY",
            }:
                self._json(400, {"code": "invalid_argument", "message": "private_labeling_setting: unknown enum value"})
                return
            with state.lock:
                project = next((p for p in state.projects if p["projectId"] == project_id), None)
                if project is None:
                    self._json(404, {"code": "not_found", "message": "project not found"})
                    return
                for key in ("name", *optional_bools, "privateLabelingSetting"):
                    if key in payload:
                        project[key] = payload[key]
                seq = state.next_seq
                state.next_seq += 1
                project["changeDate"] = _fmt(_user_epoch(seq))
            self._json(200, {"changeDate": project["changeDate"]})

        def _add_project_role(self, payload: dict[str, Any]) -> None:
            failure = state.connect_failures.get("AddProjectRole")
            if failure is not None:
                status, body = failure
                self._json(status, body)
                return
            unknown = set(payload) - {"projectId", "roleKey", "displayName", "group"}
            if unknown:
                self._json(400, {"code": "invalid_argument", "message": f"unknown field(s): {sorted(unknown)}"})
                return
            project_id = payload.get("projectId")
            role_key = payload.get("roleKey")
            display_name = payload.get("displayName")
            group = payload.get("group")
            if not isinstance(project_id, str) or not 1 <= len(project_id) <= 200:
                self._json(400, {"code": "invalid_argument", "message": "project_id: value length must be between 1 and 200"})
                return
            if not isinstance(role_key, str) or not 1 <= len(role_key) <= 200:
                self._json(400, {"code": "invalid_argument", "message": "role_key: value length must be between 1 and 200"})
                return
            if not isinstance(display_name, str) or not 1 <= len(display_name) <= 200:
                self._json(400, {"code": "invalid_argument", "message": "display_name: value length must be between 1 and 200"})
                return
            if group is not None and (not isinstance(group, str) or len(group) > 200):
                self._json(400, {"code": "invalid_argument", "message": "group: value length must be at most 200"})
                return
            with state.lock:
                if not any(p["projectId"] == project_id for p in state.projects):
                    self._json(404, {"code": "not_found", "message": "project not found"})
                    return
                roles = state.project_roles.setdefault(project_id, {})
                if role_key in roles:
                    # "The key must be unique within the project."
                    self._json(409, {"code": "already_exists", "message": "role key already exists"})
                    return
                seq = state.next_seq
                state.next_seq += 1
                role = {
                    "projectId": project_id,
                    "key": role_key,
                    "displayName": display_name,
                    "group": group or "",
                    "creationDate": _fmt(_user_epoch(seq)),
                }
                roles[role_key] = role
            self._json(200, {"creationDate": role["creationDate"]})

        def _list_project_roles(self, payload: dict[str, Any]) -> None:
            project_id = payload.get("projectId")
            unknown = set(payload) - {"projectId", "pagination", "sortingColumn", "filters"}
            if unknown:
                self._json(400, {"code": "invalid_argument", "message": f"unknown field(s): {sorted(unknown)}"})
                return
            if not isinstance(project_id, str) or not 1 <= len(project_id) <= 200:
                self._json(400, {"code": "invalid_argument", "message": "project_id: value length must be between 1 and 200"})
                return
            with state.lock:
                roles = list(state.project_roles.get(project_id, {}).values())
            for flt in payload.get("filters") or []:
                if not isinstance(flt, dict) or len(flt) != 1:
                    self._json(400, {"code": "invalid_argument", "message": "filters: exactly one filter per entry"})
                    return
                if "roleKeyFilter" in flt:
                    needle = str((flt["roleKeyFilter"] or {}).get("key") or "")
                    method = (flt["roleKeyFilter"] or {}).get("method") or "TEXT_FILTER_METHOD_EQUALS"
                    roles = [r for r in roles if _text_matches(r["key"], needle, method)]
                elif "displayNameFilter" in flt:
                    needle = str((flt["displayNameFilter"] or {}).get("displayName") or "")
                    method = (flt["displayNameFilter"] or {}).get("method") or "TEXT_FILTER_METHOD_EQUALS"
                    roles = [r for r in roles if _text_matches(r["displayName"], needle, method)]
                else:
                    self._json(400, {"code": "invalid_argument", "message": "filters: unknown filter kind"})
                    return
            pagination = payload.get("pagination") or {}
            limit = int(pagination.get("limit") or 100)
            offset = int(pagination.get("offset") or 0)
            page = roles[offset: offset + limit]
            self._json(200, {"pagination": {"totalResult": len(roles), "appliedLimit": limit}, "projectRoles": page})
        def _load(self, body: bytes) -> dict[str, Any] | None:
            try:
                payload = json.loads(body or b"{}")
            except ValueError:
                self._json(400, {"code": 3, "message": "invalid body"})
                return None
            if not isinstance(payload, dict):
                self._json(400, {"code": 3, "message": "body must be a JSON object"})
                return None
            return payload

        def _credential_failure(self, name: str) -> bool:
            """Injected failure for key/PAT calls (``state.connect_failures``)."""
            failure = state.connect_failures.get(name)
            if failure is None:
                return False
            status, payload = failure
            self._json(status, payload)
            return True

        def _create_organization(self, body: bytes) -> None:
            payload = self._load(body)
            if payload is None:
                return
            name = payload.get("name")
            if not isinstance(name, str) or not name.strip():
                self._json(400, {"code": 3, "message": "name is required"})
                return
            with state.lock:
                if any(o["name"].lower() == name.lower() for o in state.orgs):
                    # The proto documents a 409 for a taken name on update; create
                    # collides the same way and must not be reported as success.
                    self._json(409, {"code": 6, "message": "name already taken"})
                    return
                seq = state.next_seq
                state.next_seq += 1
                organization_id = f"10000000000{seq:07d}"
                created = _fmt(_user_epoch(seq))
                state.orgs.append(
                    {
                        "id": organization_id,
                        "name": name,
                        "state": "ORGANIZATION_STATE_ACTIVE",
                        "primaryDomain": f"{name.lower()}.zitadel.local",
                    }
                )
            # AddOrganization: success_code 201, body {details, organizationId, createdAdmins}.
            self._json(
                201,
                {
                    "details": {"sequence": seq, "creationDate": created, "resourceOwner": organization_id},
                    "organizationId": organization_id,
                    "createdAdmins": [],
                },
            )

        def _update_organization(self, organization_id: str, body: bytes) -> None:
            if self._credential_failure("UpdateOrganization"):
                return
            payload = self._load(body)
            if payload is None:
                return
            name = payload.get("name")
            if not isinstance(name, str) or not name.strip():
                self._json(400, {"code": 3, "message": "name is required"})
                return
            with state.lock:
                org = next((o for o in state.orgs if o["id"] == organization_id), None)
                if org is None:
                    self._json(404, {"code": 5, "message": "organization not found"})
                    return
                if any(o["id"] != organization_id and o["name"].lower() == name.lower() for o in state.orgs):
                    self._json(409, {"code": 6, "message": "name already taken"})
                    return
                org["name"] = name
                # Proto docs: the name generates the default domain.
                org["primaryDomain"] = f"{name.lower()}.zitadel.local"
            self._json(200, {"changeDate": _fmt(_user_epoch(30))})

        def _search_keys(self, body: bytes) -> None:
            payload = self._load(body)
            if payload is None:
                return
            with state.lock:
                rows = list(state.keys.values())
            filtered = self._apply_user_filter(payload, rows)
            limit = int(((payload.get("pagination") or {}).get("limit")) or 100)
            self._json(
                200,
                {"pagination": {"totalResult": len(filtered), "appliedLimit": limit}, "result": filtered[:limit]},
            )

        def _search_pats(self, body: bytes) -> None:
            payload = self._load(body)
            if payload is None:
                return
            with state.lock:
                rows = list(state.pats.values())
            filtered = self._apply_user_filter(payload, rows)
            limit = int(((payload.get("pagination") or {}).get("limit")) or 100)
            self._json(
                200,
                {"pagination": {"totalResult": len(filtered), "appliedLimit": limit}, "result": filtered[:limit]},
            )

        @staticmethod
        def _apply_user_filter(payload: dict[str, Any], rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
            """``KeysSearchFilter.user_id_filter`` → ``{userIdFilter: {id}}``.

            A filter of the wrong shape is *ignored* on purpose: that is what a
            permissive gateway does, and the server's own listing must therefore
            not rely on the response being scoped.
            """
            for flt in payload.get("filters") or []:
                wanted = (flt.get("userIdFilter") or {}).get("id")
                if wanted:
                    rows = [row for row in rows if row["userId"] == wanted]
            return rows

        def _add_key(self, user_id: str, body: bytes) -> None:
            if self._credential_failure("AddKey"):
                return
            payload = self._load(body)
            if payload is None:
                return
            expiration = payload.get("expirationDate")
            if not expiration:
                # validate.rules: timestamp.required on AddKeyRequest.expiration_date.
                self._json(400, {"code": 3, "message": "expirationDate is required"})
                return
            with state.lock:
                user = state.users.get(user_id)
                if user is None:
                    self._json(404, {"code": 5, "message": "User could not be found"})
                    return
                if not user.get("machine"):
                    self._json(400, {"code": 9, "message": "user is not a machine user"})
                    return
                seq = state.next_seq
                state.next_seq += 1
                key_id = f"70000000000{seq:07d}"
                document = json.dumps(
                    {
                        "type": "serviceaccount",
                        "keyId": key_id,
                        "key": "-----BEGIN RSA PRIVATE KEY-----\nfake-key-material\n-----END RSA PRIVATE KEY-----\n",
                        "userId": user_id,
                    }
                )
                state.issued_key_documents.append(document)
                state.keys[key_id] = {
                    "id": key_id,
                    "userId": user_id,
                    "organizationId": (user.get("details") or {}).get("resourceOwner") or "100000000000000001",
                    "creationDate": _fmt(_user_epoch(22)),
                    "changeDate": _fmt(_user_epoch(22)),
                    "expirationDate": expiration,
                }
                session_key_id = key_id
            # AddKeyResponse.key_content is ``bytes``: protojson carries base64.
            self._json(
                200,
                {
                    "creationDate": _fmt(_user_epoch(22)),
                    "keyId": session_key_id,
                    "keyContent": base64.b64encode(document.encode()).decode(),
                },
            )

        def _add_pat(self, user_id: str, body: bytes) -> None:
            if self._credential_failure("AddPersonalAccessToken"):
                return
            payload = self._load(body)
            if payload is None:
                return
            expiration = payload.get("expirationDate")
            if not expiration:
                # validate.rules: timestamp.required on
                # AddPersonalAccessTokenRequest.expiration_date.
                self._json(400, {"code": 3, "message": "expirationDate is required"})
                return
            with state.lock:
                user = state.users.get(user_id)
                if user is None:
                    self._json(404, {"code": 5, "message": "User could not be found"})
                    return
                if not user.get("machine"):
                    self._json(400, {"code": 9, "message": "user is not a machine user"})
                    return
                seq = state.next_seq
                state.next_seq += 1
                token_id = f"80000000000{seq:07d}"
                # A PAT is a JWT-shaped bearer credential; keep the exact value
                # so a test can assert it never appears outside the sink.
                token = "eyJ" + base64.urlsafe_b64encode(str(time.time_ns()).encode()).decode().rstrip("=") + ".fake-pat"
                state.issued_pats.append(token)
                state.pats[token_id] = {
                    "id": token_id,
                    "userId": user_id,
                    "organizationId": (user.get("details") or {}).get("resourceOwner") or "100000000000000001",
                    "creationDate": _fmt(_user_epoch(22)),
                    "changeDate": _fmt(_user_epoch(22)),
                    "expirationDate": expiration,
                }
            self._json(
                200,
                {
                    "creationDate": _fmt(_user_epoch(22)),
                    "tokenId": token_id,
                    "token": token,
                },
            )

        def _create_application(self, payload: dict[str, Any]) -> None:
            failure = state.connect_failures.get("CreateApplication")
            if failure is not None:
                status, body = failure
                self._json(status, body)
                return
            project_id = payload.get("projectId")
            name = payload.get("name")
            api = payload.get("apiConfiguration")
            oidc = payload.get("oidcConfiguration")
            if not project_id or not name or (api is None) == (oidc is None):
                self._json(400, {"code": "invalid_argument", "message": "projectId, name and exactly one of apiConfiguration/oidcConfiguration are required"})
                return
            if api is None:
                self._create_oidc_application(project_id, name, oidc)
                return
            with state.lock:
                if not any(p["projectId"] == project_id for p in state.projects):
                    self._json(404, {"code": "not_found", "message": "project not found"})
                    return
                seq = state.next_seq
                state.next_seq += 1
                application_id = f"50000000000{seq:07d}"
                client_id = f"{application_id}@ZITADEL"
                method = api.get("authMethodType") or "API_AUTH_METHOD_TYPE_BASIC"
                client_secret = ""
                if method == "API_AUTH_METHOD_TYPE_BASIC":
                    client_secret = "app-secret-" + base64.urlsafe_b64encode(str(time.time_ns()).encode()).decode().rstrip("=")
                    state.secrets.append(client_secret)
                state.applications[application_id] = {
                    "applicationId": application_id,
                    "projectId": project_id,
                    "name": name,
                    "state": "APPLICATION_STATE_ACTIVE",
                    "apiConfiguration": {"clientId": client_id, "authMethodType": method},
                }
            response: dict[str, Any] = {
                "applicationId": application_id,
                "creationDate": _fmt(_user_epoch(seq)),
                "apiConfiguration": {"clientId": client_id},
            }
            if client_secret:
                response["apiConfiguration"]["clientSecret"] = client_secret
            self._json(200, response)

        def _create_oidc_application(self, project_id: str, name: str, oidc: Any) -> None:
            """``CreateOIDCApplicationRequest`` (v4.20.5) contract checks.

            The fake accepts only the fields this server sends, refuses the
            deprecated v1 ``OIDCConfig`` names (``redirectUris``,
            ``applicationType: "OIDC_APP_TYPE_WEB"`` is shared, ``responseTypes:
            ["OIDC_RESPONSE_TYPE_CODE"]`` is shared, but ``authMethodType`` typed
            values differ and ``devMode`` does not exist in v2), and echoes the
            secret only for the two client_secret auth methods, exactly like a
            real instance.
            """
            if not isinstance(oidc, dict):
                self._json(400, {"code": "invalid_argument", "message": "oidcConfiguration must be an object"})
                return
            allowed = {
                "redirectUris",
                "postLogoutRedirectUris",
                "responseTypes",
                "grantTypes",
                "applicationType",
                "authMethodType",
                "version",
                "developmentMode",
                "accessTokenType",
                "accessTokenRoleAssertion",
                "idTokenRoleAssertion",
                "idTokenUserinfoAssertion",
                "additionalOrigins",
                "backChannelLogoutUri",
                "skipNativeAppSuccessPage",
            }
            unknown = set(oidc) - allowed
            if unknown:
                self._json(400, {"code": "invalid_argument", "message": f"unknown field(s): {sorted(unknown)}"})
                return
            redirects = oidc.get("redirectUris") or []
            if not isinstance(redirects, list) or not all(isinstance(u, str) for u in redirects):
                self._json(400, {"code": "invalid_argument", "message": "redirectUris must be a list of strings"})
                return
            response_types = oidc.get("responseTypes") or []
            if "OIDC_RESPONSE_TYPE_UNSPECIFIED" in response_types:
                self._json(400, {"code": "invalid_argument", "message": "response_types: UNSPECIFIED is not allowed"})
                return
            if oidc.get("version", "OIDC_VERSION_1_0") != "OIDC_VERSION_1_0":
                self._json(400, {"code": "invalid_argument", "message": "version: only OIDC_VERSION_1_0 exists"})
                return
            for key in ("developmentMode", "accessTokenRoleAssertion", "idTokenRoleAssertion", "idTokenUserinfoAssertion", "skipNativeAppSuccessPage"):
                if key in oidc and not isinstance(oidc[key], bool):
                    self._json(400, {"code": "invalid_argument", "message": f"{key}: expected boolean"})
                    return
            method = oidc.get("authMethodType") or "OIDC_AUTH_METHOD_TYPE_BASIC"
            app_type = oidc.get("applicationType") or "OIDC_APP_TYPE_WEB"
            if method not in {"OIDC_AUTH_METHOD_TYPE_BASIC", "OIDC_AUTH_METHOD_TYPE_POST", "OIDC_AUTH_METHOD_TYPE_NONE", "OIDC_AUTH_METHOD_TYPE_PRIVATE_KEY_JWT"}:
                self._json(400, {"code": "invalid_argument", "message": "auth_method_type: unknown enum value"})
                return
            if app_type not in {"OIDC_APP_TYPE_WEB", "OIDC_APP_TYPE_USER_AGENT", "OIDC_APP_TYPE_NATIVE"}:
                self._json(400, {"code": "invalid_argument", "message": "application_type: unknown enum value"})
                return
            with state.lock:
                if not any(p["projectId"] == project_id for p in state.projects):
                    self._json(404, {"code": "not_found", "message": "project not found"})
                    return
                seq = state.next_seq
                state.next_seq += 1
                application_id = f"50000000000{seq:07d}"
                client_id = f"{application_id}@ZITADEL"
                # Only the client_secret methods have a secret that is issued.
                client_secret = ""
                if method in {"OIDC_AUTH_METHOD_TYPE_BASIC", "OIDC_AUTH_METHOD_TYPE_POST"}:
                    client_secret = "oidc-secret-" + base64.urlsafe_b64encode(str(time.time_ns()).encode()).decode().rstrip("=")
                    state.secrets.append(client_secret)
                state.applications[application_id] = {
                    "applicationId": application_id,
                    "projectId": project_id,
                    "name": name,
                    "state": "APPLICATION_STATE_ACTIVE",
                    "oidcConfiguration": {
                        "clientId": client_id,
                        "redirectUris": redirects,
                        "responseTypes": response_types,
                        "grantTypes": oidc.get("grantTypes") or [],
                        "applicationType": app_type,
                        "authMethodType": method,
                        "version": "OIDC_VERSION_1_0",
                    },
                }
            response: dict[str, Any] = {
                "applicationId": application_id,
                "creationDate": _fmt(_user_epoch(seq)),
                "oidcConfiguration": {
                    "clientId": client_id,
                    "nonCompliant": False,
                    "complianceProblems": [],
                },
            }
            if client_secret:
                response["oidcConfiguration"]["clientSecret"] = client_secret
            self._json(200, response)

        def _generate_application_secret(self, payload: dict[str, Any]) -> None:
            application_id = payload.get("applicationId")
            project_id = payload.get("projectId")
            failure = state.connect_failures.get("GenerateClientSecret")
            if failure is not None:
                # A provider that issued (or is about to issue) a secret and then
                # failed: its body may mention the credential. Deliberately so.
                status, body = failure
                self._json(status, body)
                return
            with state.lock:
                app = state.applications.get(str(application_id))
                if app is None or app["projectId"] != project_id:
                    self._json(404, {"code": "not_found", "message": "application not found"})
                    return
                secret = "app-secret-" + base64.urlsafe_b64encode(str(time.time_ns()).encode()).decode().rstrip("=")
                state.secrets.append(secret)
            self._json(200, {"clientSecret": secret, "creationDate": _fmt(_user_epoch(21))})

        def _create_authorization(self, payload: dict[str, Any]) -> None:
            required = ("userId", "projectId", "organizationId", "roleKeys")
            if any(not payload.get(key) for key in required):
                self._json(400, {"code": "invalid_argument", "message": "userId, projectId, organizationId and roleKeys are required"})
                return
            with state.lock:
                seq = state.next_seq
                state.next_seq += 1
                grant = {
                    "id": f"60000000000{seq:07d}",
                    "creationDate": _fmt(_user_epoch(seq)),
                    "project": {"id": payload["projectId"], "name": "zitadel-api", "organizationId": payload["organizationId"]},
                    "organization": {"id": payload["organizationId"], "name": "DefaultOrg"},
                    "user": {"id": payload["userId"], "preferredLoginName": payload["userId"], "displayName": "svc"},
                    "state": "STATE_ACTIVE",
                    "roles": [{"key": key, "displayName": key, "group": ""} for key in payload["roleKeys"]],
                }
                state.authorizations.append(grant)
            self._json(200, {"id": grant["id"], "creationDate": grant["creationDate"]})

    return Handler


class FakeZitadel:
    """Run the fake on an ephemeral loopback HTTPS port."""

    def __init__(
        self,
        *,
        service_user_id: str,
        key_id: str,
        client_id: str | None = None,
        client_secret: str | None = None,
    ) -> None:
        self.state = _State()
        self.state.client_id = client_id
        self.state.client_secret = client_secret
        self.service_user_id = service_user_id
        self.key_id = key_id
        private_pem, public_pem = make_key_pair()
        self.private_pem = private_pem
        self._origin: dict[str, str] = {}
        handler = _make_handler(self.state, service_user_id, {key_id: public_pem}, self._origin)
        self._tmp = tempfile.TemporaryDirectory()
        cert_path, key_path = self._make_cert()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_path, key_path)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.server.daemon_threads = True
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.origin = f"https://127.0.0.1:{self.port}"
        self._origin["origin"] = self.origin
        self._thread: threading.Thread | None = None

    def _make_cert(self) -> tuple[str, str]:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
        now = _dt.datetime.now(_dt.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - _dt.timedelta(minutes=5))
            .not_valid_after(now + _dt.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1"))]), critical=False)
            .sign(key, hashes.SHA256())
        )
        base = Path(self._tmp.name)
        cert_path = base / "cert.pem"
        key_path = base / "key.pem"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        key_path.chmod(0o600)
        return str(cert_path), str(key_path)

    def key_file(self, directory: Path) -> Path:
        """Write the service-account key file exactly as ZITADEL's Console does."""
        path = directory / "service-account.json"
        path.write_text(
            json.dumps(
                {
                    "type": "serviceaccount",
                    "keyId": self.key_id,
                    "key": self.private_pem,
                    "userId": self.service_user_id,
                }
            )
        )
        path.chmod(0o600)
        return path

    @property
    def ca_bundle(self) -> str:
        return str(Path(self._tmp.name) / "cert.pem")

    def start(self) -> "FakeZitadel":
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._tmp.cleanup()

    def requests(self, *, method: str | None = None, path_prefix: str | None = None) -> list[dict[str, Any]]:
        with self.state.lock:
            out = list(self.state.requests)
        if method:
            out = [r for r in out if r["method"] == method]
        if path_prefix:
            out = [r for r in out if urlsplit(r["path"]).path.startswith(path_prefix)]
        return out

    def non_token_requests(self) -> list[dict[str, Any]]:
        return [r for r in self.requests() if urlsplit(r["path"]).path != "/oauth/v2/token"]

    def __enter__(self) -> "FakeZitadel":
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()
