"""Project, project-role and OIDC application management against the fake instance.

These tests are written against the **publicly observable** tool call — the
request the instance receives and the JSON the caller gets back — never against
a handler's internals. The client is the real
:class:`zitadel_ops.client.ZitadelClient` talking to ``fake_zitadel.FakeZitadel``
over loopback HTTPS with a real RS256 service-account assertion, so the path,
the ``Connect-Protocol-Version`` header, the lowerCamelCase body and the
response-field names are all exercised end to end.

The fake is the independent side of the contract: it validates the request
message against the shapes in ZITADEL **v4.20.5** (required fields, enum values,
unknown fields, the ``ProjectRoleSearchFilter`` oneof, the OIDC
``application_type`` oneof) and answers with proto-shaped responses. A server
that invented a route or a field name fails here.

Groups:

* **contracts** — exact Connect paths and bodies for ``ProjectService`` and
  ``ApplicationService``, including the deprecated/oneof shapes never sent;
* **reads** — role listing filters, pagination and projection;
* **writes** — create/update/add-role/OIDC-create, read-back verification and
  the "created is a fact even if the read-back fails" rule;
* **secrets** — an OIDC client secret reaches the sink file and nowhere else;
  a sink failure is ``secret_delivery_failed`` with the provider write
  acknowledged and the value gone;
* **refusals** — bad enums, booleans, URIs, objects-in-scalar-slots and an
  empty update are refused before the instance is contacted; provider refusals
  (duplicate role key, refused OIDC combination) are reported as provider
  errors, never as successes.
"""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path
from typing import Any

import pytest

from fake_zitadel import FakeZitadel
from zitadel_ops.approval import ApprovalVerifier, canonical_digest, new_nonce
from zitadel_ops.approval_store import ApprovalReplayStore
from zitadel_ops.client import ZitadelClient
from zitadel_ops.gate import load_gate
from zitadel_ops.secret_sink import SecretSink
from zitadel_ops.server import AuditSink, build_server
from zitadel_ops.settings import ZitadelSettings, load_settings

SERVICE_USER = "200000000000000001"
KEY_ID = "123456789012345678"
ORG = "100000000000000001"
PROJECT = "300000000000000001"
ISSUER = "approver@example.org"

PROJECT_PATH = "/zitadel.project.v2.ProjectService/"
APPLICATION_PATH = "/zitadel.application.v2.ApplicationService/"


@pytest.fixture()
def upstream(tmp_path: Path):
    """A fresh fake per test: these tests create projects, roles and applications."""
    fake = FakeZitadel(service_user_id=SERVICE_USER, key_id=KEY_ID)
    fake.start()
    try:
        yield fake
    finally:
        fake.stop()


def _settings(upstream: FakeZitadel, tmp_path: Path, *, sink: bool = True) -> ZitadelSettings:
    key_file = upstream.key_file(tmp_path)
    sink_dir = tmp_path / "secrets"
    sink_dir.mkdir(mode=0o700, exist_ok=True)
    env = {
        "ZITADEL_BASE_URL": upstream.origin,
        "ZITADEL_SERVICE_USER_ID": SERVICE_USER,
        "ZITADEL_PRIVATE_KEY_FILE": str(key_file),
        "ZITADEL_CA_BUNDLE": upstream.ca_bundle,
    }
    if sink:
        env["ZITADEL_MCP_SECRET_SINK_DIR"] = str(sink_dir)
    return load_settings(env)


def _verifier(tmp_path: Path) -> tuple[ApprovalVerifier, Any]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    key = ed25519.Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return ApprovalVerifier(scheme="ed25519", issuer=ISSUER, public_key_pem=public), key


class Harness:
    """An ``MCPServer`` plus the one real client it built, so a test can close it."""

    def __init__(self, mcp: Any, clients: list[Any]) -> None:
        self.mcp = mcp
        self.clients = clients

    def close(self) -> None:
        for client in self.clients:
            client.close()

    async def call(self, name: str, arguments: dict | None = None) -> tuple[dict, bool]:
        result = await self.mcp.call_tool(name, arguments or {})
        return result.structured_content or {}, bool(result.is_error)


def _server(
    upstream: FakeZitadel,
    tmp_path: Path,
    *,
    policy: str = "agent",
    sink: bool = True,
    settings: ZitadelSettings | None = None,
) -> tuple[Harness, Any]:
    resolved = settings or _settings(upstream, tmp_path, sink=sink)
    built: list[Any] = []

    def factory(built_settings: ZitadelSettings) -> ZitadelClient:
        client = ZitadelClient(built_settings)
        built.append(client)
        return client

    extra: dict[str, Any] = {}
    signer = None
    verifier = None
    if policy == "agent":
        gate = load_gate({"ZITADEL_MCP_MODE": "apply", "ZITADEL_MCP_APPROVAL": "agent"})
    else:
        gate = load_gate({"ZITADEL_MCP_MODE": "apply"})
        verifier, signer = _verifier(tmp_path)
        extra["replay_store"] = ApprovalReplayStore(tmp_path / "replay")
    mcp = build_server(
        settings=resolved,
        gate=gate,
        verifier=verifier,
        audit=AuditSink(str(tmp_path / "audit.jsonl")),
        client_factory=factory,
        **extra,
    )
    return Harness(mcp, built), signer


def _connect(upstream: FakeZitadel, service_path: str, rpc: str) -> list[dict[str, Any]]:
    """Bodies of the requests the instance received for one Connect method."""
    return [
        json.loads(r["body"])
        for r in upstream.requests(method="POST", path_prefix=f"{service_path}{rpc}")
        if r["path"] == f"{service_path}{rpc}"
    ]


# -- reads -------------------------------------------------------------------


async def test_list_project_roles_sends_the_v4_contract_and_projects_role_fields(upstream, tmp_path):
    upstream.state.project_roles[PROJECT] = {
        "api.reader": {
            "projectId": PROJECT,
            "key": "api.reader",
            "displayName": "API reader",
            "group": "api",
            "creationDate": "2026-01-01T00:00:06Z",
        },
        "api.writer": {
            "projectId": PROJECT,
            "key": "api.writer",
            "displayName": "API writer",
            "group": "api",
            "creationDate": "2026-01-01T00:00:08Z",
        },
    }
    harness, _ = _server(upstream, tmp_path)
    try:
        payload, is_error = await harness.call(
            "zitadel_list_project_roles", {"project_id": PROJECT, "page_size": 10}
        )
    finally:
        harness.close()

    assert is_error is False, payload
    assert _connect(upstream, PROJECT_PATH, "ListProjectRoles") == [
        {"projectId": PROJECT, "pagination": {"offset": 0, "limit": 10}}
    ]
    assert payload["totalResult"] == 2
    assert [r["key"] for r in payload["roles"]] == ["api.reader", "api.writer"]
    assert payload["roles"][0] == {
        "projectId": PROJECT,
        "key": "api.reader",
        "displayName": "API reader",
        "group": "api",
        "creationDate": "2026-01-01T00:00:06Z",
        "changeDate": None,
    }
    header = upstream.requests(method="POST", path_prefix=PROJECT_PATH)[-1]["headers"]
    assert header["connect-protocol-version"] == "1"


async def test_list_project_roles_filters_are_oneof_entries(upstream, tmp_path):
    upstream.state.project_roles[PROJECT] = {
        "api.reader": {"projectId": PROJECT, "key": "api.reader", "displayName": "API reader", "group": ""},
        "web.viewer": {"projectId": PROJECT, "key": "web.viewer", "displayName": "Web viewer", "group": ""},
    }
    harness, _ = _server(upstream, tmp_path)
    try:
        by_key, key_error = await harness.call(
            "zitadel_list_project_roles",
            {"project_id": PROJECT, "role_key": "api", "match": "TEXT_FILTER_METHOD_STARTS_WITH"},
        )
        by_name, name_error = await harness.call(
            "zitadel_list_project_roles",
            {"project_id": PROJECT, "display_name": "viewer", "match": "TEXT_FILTER_METHOD_CONTAINS"},
        )
    finally:
        harness.close()

    assert key_error is False and name_error is False
    sent = _connect(upstream, PROJECT_PATH, "ListProjectRoles")
    assert sent[0]["filters"] == [
        {"roleKeyFilter": {"key": "api", "method": "TEXT_FILTER_METHOD_STARTS_WITH"}}
    ]
    assert sent[1]["filters"] == [
        {"displayNameFilter": {"displayName": "viewer", "method": "TEXT_FILTER_METHOD_CONTAINS"}}
    ]
    assert [r["key"] for r in by_key["roles"]] == ["api.reader"]
    assert [r["key"] for r in by_name["roles"]] == ["web.viewer"]


async def test_list_project_roles_is_bounded_by_the_deployment_page_cap(upstream, tmp_path):
    harness, _ = _server(upstream, tmp_path)
    try:
        payload, is_error = await harness.call(
            "zitadel_list_project_roles", {"project_id": PROJECT, "page_size": 900}
        )
    finally:
        harness.close()
    assert is_error is False, payload
    limit = _connect(upstream, PROJECT_PATH, "ListProjectRoles")[0]["pagination"]["limit"]
    assert 1 <= limit <= 1000


# -- project create / update -------------------------------------------------


def _fail_read_back(harness: Harness, method: str = "GetProject"):
    """Build the client, then make its ``method`` Connect call fail with a 5xx.

    The fake's ``connect_failures`` switch applies to the *write* too (the
    create and the read-back share ``ApplicationService``), so a read-back-only
    failure is injected at the client boundary: the tool's own error handling
    must recognise it, and nothing about a provider body may leak from it.
    """
    from zitadel_ops.client import ZitadelAPIError

    original = ZitadelClient.connect

    def connect(self, service, rpc, body, *, operation, idempotent=True):
        if rpc == method:
            raise ZitadelAPIError(503, operation=operation, code="unavailable", message="provider down")
        return original(self, service, rpc, body, operation=operation, idempotent=idempotent)

    ZitadelClient.connect = connect  # type: ignore[method-assign]
    harness.close = _restoring_close(harness, original)
    return harness


def _restoring_close(harness: Harness, original):
    def close() -> None:
        ZitadelClient.connect = original  # type: ignore[method-assign]
        Harness.close(harness)

    return close


async def test_create_project_sends_the_contract_body_and_reads_it_back(upstream, tmp_path):
    harness, _ = _server(upstream, tmp_path)
    try:
        payload, is_error = await harness.call(
            "zitadel_create_project",
            {
                "organization_id": ORG,
                "name": "customer-portal",
                "project_role_assertion": True,
                "authorization_required": True,
            },
        )
    finally:
        harness.close()

    assert is_error is False, payload
    assert _connect(upstream, PROJECT_PATH, "CreateProject") == [
        {
            "organizationId": ORG,
            "name": "customer-portal",
            "projectRoleAssertion": True,
            "authorizationRequired": True,
        }
    ]
    project_id = payload["projectId"]
    assert project_id.isdigit()
    assert _connect(upstream, PROJECT_PATH, "GetProject") == [{"projectId": project_id}]
    assert payload["verified"] is True
    assert payload["verification"].startswith("GetProject read-back matched")
    assert payload["project"]["name"] == "customer-portal"
    assert payload["project"]["state"] == "PROJECT_STATE_ACTIVE"
    assert payload["project"]["organizationId"] == ORG


async def test_create_project_omits_settings_the_caller_did_not_set(upstream, tmp_path):
    harness, _ = _server(upstream, tmp_path)
    try:
        _, is_error = await harness.call(
            "zitadel_create_project", {"organization_id": ORG, "name": "minimal"}
        )
    finally:
        harness.close()
    assert is_error is False
    assert _connect(upstream, PROJECT_PATH, "CreateProject") == [
        {"organizationId": ORG, "name": "minimal"}
    ]


async def test_create_project_reports_an_unverified_read_back_without_failing(upstream, tmp_path):
    """The create is a fact once ZITADEL answers; a failed read-back is not an error."""
    harness, _ = _server(upstream, tmp_path)
    # Fail GetProject only after the create: wrap the client's connect.
    _fail_read_back(harness)
    try:
        payload, is_error = await harness.call(
            "zitadel_create_project", {"organization_id": ORG, "name": "readback-fails"}
        )
    finally:
        harness.close()
    assert is_error is False, payload
    assert payload["verified"] is False
    assert "read-back unavailable" in payload["verification"]
    assert payload["project"] is None
    # The project was still created exactly once: no retry, no second create.
    assert len(_connect(upstream, PROJECT_PATH, "CreateProject")) == 1


async def test_update_project_sends_only_the_fields_supplied(upstream, tmp_path):
    harness, _ = _server(upstream, tmp_path)
    try:
        payload, is_error = await harness.call(
            "zitadel_update_project",
            {"project_id": PROJECT, "name": "renamed", "project_access_required": True},
        )
    finally:
        harness.close()

    assert is_error is False, payload
    assert _connect(upstream, PROJECT_PATH, "UpdateProject") == [
        {"projectId": PROJECT, "name": "renamed", "projectAccessRequired": True}
    ]
    assert upstream.state.projects[0]["name"] == "renamed"
    # Not supplied, therefore not sent, therefore unchanged — not reset to false.
    assert upstream.state.projects[0]["authorizationRequired"] is False
    assert payload["changes"] == {"name": "renamed", "projectAccessRequired": True}
    assert payload["verified"] is True


async def test_update_project_with_no_changes_is_refused_before_any_request(upstream, tmp_path):
    harness, _ = _server(upstream, tmp_path)
    try:
        payload, is_error = await harness.call("zitadel_update_project", {"project_id": PROJECT})
    finally:
        harness.close()
    assert is_error is True
    assert payload["error"]["code"] == "invalid_request"
    assert "must be set" in payload["error"]["message"]
    assert _connect(upstream, PROJECT_PATH, "UpdateProject") == []


async def test_update_project_read_back_failure_is_reported_not_claimed(upstream, tmp_path):
    harness, _ = _server(upstream, tmp_path)
    _fail_read_back(harness)
    try:
        payload, is_error = await harness.call(
            "zitadel_update_project", {"project_id": PROJECT, "name": "unverified"}
        )
    finally:
        harness.close()
    assert is_error is False, payload
    assert payload["verified"] is False
    assert "read-back unavailable" in payload["verification"]
    # The update itself was applied; the result must not invite a blind retry.
    assert upstream.state.projects[0]["name"] == "unverified"


# -- project roles -----------------------------------------------------------


async def test_add_project_role_sends_the_contract_body_and_verifies_by_read_back(upstream, tmp_path):
    harness, _ = _server(upstream, tmp_path)
    try:
        payload, is_error = await harness.call(
            "zitadel_add_project_role",
            {"project_id": PROJECT, "role_key": "api.reader", "display_name": "API reader", "group": "api"},
        )
    finally:
        harness.close()

    assert is_error is False, payload
    assert _connect(upstream, PROJECT_PATH, "AddProjectRole") == [
        {"projectId": PROJECT, "roleKey": "api.reader", "displayName": "API reader", "group": "api"}
    ]
    assert payload["verified"] is True
    assert payload["role"]["key"] == "api.reader"
    assert payload["role"]["displayName"] == "API reader"
    assert _connect(upstream, PROJECT_PATH, "ListProjectRoles") == [
        {
            "projectId": PROJECT,
            "filters": [{"roleKeyFilter": {"key": "api.reader", "method": "TEXT_FILTER_METHOD_EQUALS"}}],
        }
    ]


async def test_add_project_role_without_group_omits_the_group_field(upstream, tmp_path):
    harness, _ = _server(upstream, tmp_path)
    try:
        _, is_error = await harness.call(
            "zitadel_add_project_role",
            {"project_id": PROJECT, "role_key": "min", "display_name": "Min"},
        )
    finally:
        harness.close()
    assert is_error is False
    assert _connect(upstream, PROJECT_PATH, "AddProjectRole") == [
        {"projectId": PROJECT, "roleKey": "min", "displayName": "Min"}
    ]


async def test_a_duplicate_role_key_is_a_provider_error_not_a_success(upstream, tmp_path):
    upstream.state.project_roles[PROJECT] = {
        "api.reader": {"projectId": PROJECT, "key": "api.reader", "displayName": "API reader", "group": ""}
    }
    harness, _ = _server(upstream, tmp_path)
    try:
        payload, is_error = await harness.call(
            "zitadel_add_project_role",
            {"project_id": PROJECT, "role_key": "api.reader", "display_name": "Again"},
        )
    finally:
        harness.close()
    assert is_error is True
    assert payload["error"]["code"] == "provider_error"
    assert payload["error"]["httpStatus"] == 409
    assert payload["error"]["denied"] is False
    assert upstream.state.project_roles[PROJECT]["api.reader"]["displayName"] == "API reader"


# -- OIDC application --------------------------------------------------------


async def test_create_oidc_application_sends_the_v4_configuration_and_keeps_the_secret_out_of_the_result(
    upstream, tmp_path
):
    harness, _ = _server(upstream, tmp_path)
    try:
        payload, is_error = await harness.call(
            "zitadel_create_oidc_application",
            {
                "project_id": PROJECT,
                "name": "customer-portal",
                "redirect_uris": ["https://portal.example.test/auth/callback"],
                "post_logout_redirect_uris": ["https://portal.example.test/signed-out"],
                "response_types": ["OIDC_RESPONSE_TYPE_CODE"],
                "grant_types": "OIDC_GRANT_TYPE_AUTHORIZATION_CODE,OIDC_GRANT_TYPE_REFRESH_TOKEN",
                "application_type": "OIDC_APP_TYPE_WEB",
                "auth_method_type": "OIDC_AUTH_METHOD_TYPE_BASIC",
                "access_token_type": "OIDC_TOKEN_TYPE_JWT",
                "id_token_role_assertion": True,
            },
        )
    finally:
        harness.close()

    assert is_error is False, payload
    assert _connect(upstream, APPLICATION_PATH, "CreateApplication") == [
        {
            "projectId": PROJECT,
            "name": "customer-portal",
            "oidcConfiguration": {
                "redirectUris": ["https://portal.example.test/auth/callback"],
                "responseTypes": ["OIDC_RESPONSE_TYPE_CODE"],
                "grantTypes": [
                    "OIDC_GRANT_TYPE_AUTHORIZATION_CODE",
                    "OIDC_GRANT_TYPE_REFRESH_TOKEN",
                ],
                "applicationType": "OIDC_APP_TYPE_WEB",
                "authMethodType": "OIDC_AUTH_METHOD_TYPE_BASIC",
                "postLogoutRedirectUris": ["https://portal.example.test/signed-out"],
                "accessTokenType": "OIDC_TOKEN_TYPE_JWT",
                "idTokenRoleAssertion": True,
            },
        }
    ]
    body = _connect(upstream, APPLICATION_PATH, "CreateApplication")[0]["oidcConfiguration"]
    for v1_only in ("devMode", "allowedOrigins", "clockSkew"):
        assert v1_only not in body

    assert payload["type"] == "OIDC"
    assert payload["clientId"] == f"{payload['applicationId']}@ZITADEL"
    assert payload["verified"] is True
    secret = Path(payload["secretFile"]).read_text()
    assert secret in upstream.state.secrets
    assert payload["secretReturnedInResponse"] is False
    rendered = json.dumps(payload)
    assert secret not in rendered
    assert "clientSecret" not in rendered


async def test_create_oidc_application_defaults_are_the_proto_valid_ones(upstream, tmp_path):
    harness, _ = _server(upstream, tmp_path)
    try:
        _, is_error = await harness.call(
            "zitadel_create_oidc_application",
            {
                "project_id": PROJECT,
                "name": "defaults",
                "redirect_uris": ["https://app.example.test/cb"],
                "auth_method_type": "OIDC_AUTH_METHOD_TYPE_NONE",
            },
        )
    finally:
        harness.close()
    assert is_error is False
    oidc = _connect(upstream, APPLICATION_PATH, "CreateApplication")[0]["oidcConfiguration"]
    assert oidc["responseTypes"] == ["OIDC_RESPONSE_TYPE_CODE"]
    assert oidc["grantTypes"] == ["OIDC_GRANT_TYPE_AUTHORIZATION_CODE"]
    assert oidc["applicationType"] == "OIDC_APP_TYPE_WEB"
    assert "developmentMode" not in oidc


async def test_a_public_client_receives_no_secret_and_the_result_says_nothing_about_one(
    upstream, tmp_path
):
    harness, _ = _server(upstream, tmp_path)
    try:
        payload, is_error = await harness.call(
            "zitadel_create_oidc_application",
            {
                "project_id": PROJECT,
                "name": "spa",
                "redirect_uris": ["https://spa.example.test/cb"],
                "application_type": "OIDC_APP_TYPE_USER_AGENT",
                "auth_method_type": "OIDC_AUTH_METHOD_TYPE_NONE",
                "response_types": ["OIDC_RESPONSE_TYPE_CODE"],
                "grant_types": ["OIDC_GRANT_TYPE_AUTHORIZATION_CODE", "OIDC_GRANT_TYPE_REFRESH_TOKEN"],
            },
        )
    finally:
        harness.close()
    assert is_error is False, payload
    assert "secretFile" not in payload
    assert "secretIssued" not in payload
    assert payload["clientId"]


async def test_oidc_provider_error_never_reproduces_the_provider_body(upstream, tmp_path):
    """The body may echo the secret that was about to be issued — it must not travel."""
    upstream.state.connect_failures["CreateApplication"] = (
        400,
        {
            "code": "invalid_argument",
            "message": "cannot combine oidc-secret-should-never-surface with OIDC_APP_TYPE_NATIVE",
        },
    )
    harness, _ = _server(upstream, tmp_path)
    try:
        payload, is_error = await harness.call(
            "zitadel_create_oidc_application",
            {
                "project_id": PROJECT,
                "name": "native",
                "redirect_uris": ["com.example.app:/callback"],
                "application_type": "OIDC_APP_TYPE_NATIVE",
            },
        )
    finally:
        harness.close()
    assert is_error is True
    error = payload["error"]
    assert error["code"] == "provider_error"
    assert error["httpStatus"] == 400
    assert error["providerTextWithheld"] is True
    rendered = json.dumps(payload)
    assert "oidc-secret-should-never-surface" not in rendered
    assert "cannot combine" not in rendered
    audit = (tmp_path / "audit.jsonl").read_text()
    assert "oidc-secret-should-never-surface" not in audit
    assert "cannot combine" not in audit


async def test_oidc_sink_failure_is_secret_delivery_failed_with_the_value_gone(upstream, tmp_path):
    """A post-write sink failure must not look like "nothing happened"."""
    from dataclasses import replace

    settings = _settings(upstream, tmp_path)
    real_sink = settings.secret_sink
    assert real_sink is not None

    def fault(point: str, _name: str) -> None:
        if point == "open-file":
            raise OSError(28, "No space left on device")

    settings = replace(settings, secret_sink=SecretSink(directory=real_sink.directory, fault=fault))
    harness, _ = _server(upstream, tmp_path, settings=settings)
    try:
        payload, is_error = await harness.call(
            "zitadel_create_oidc_application",
            {"project_id": PROJECT, "name": "sink-fails", "redirect_uris": ["https://x.example/cb"]},
        )
    finally:
        harness.close()

    assert is_error is True
    error = payload["error"]
    assert error["code"] == "secret_delivery_failed"
    assert error["providerWriteMayHaveOccurred"] is True
    assert error["secretMayReachStorage"] is False
    assert "created OIDC application" in error["message"]
    # The value is gone and the destination is unchanged: the caller is told the
    # destination is the authority and must look before re-running (a re-run
    # replaces whatever it holds).
    assert "Check the destination file" in error["message"]
    # The issued value was NOT delivered, so the destination is the authority:
    # the caller inspects it rather than being told to rotate blindly (a rotate
    # would revoke a credential it may already hold).
    assert "cannot be retrieved from ZITADEL" in error["message"]
    assert "Rotate its secret" not in error["message"]
    assert error["destinationHoldsSecret"] is False
    issued = upstream.state.secrets[-1]
    assert issued not in json.dumps(payload)
    assert issued not in (tmp_path / "audit.jsonl").read_text()


# -- policies ----------------------------------------------------------------


async def test_signed_policy_returns_a_plan_and_sends_nothing(upstream, tmp_path):
    harness, _ = _server(upstream, tmp_path, policy="signed")
    try:
        payload, is_error = await harness.call(
            "zitadel_create_oidc_application",
            {"project_id": PROJECT, "name": "signed", "redirect_uris": ["https://x.example/cb"]},
        )
    finally:
        harness.close()
    assert is_error is False
    assert payload["executed"] is False
    assert payload["digest"]
    assert "secretHandling" in payload
    assert _connect(upstream, APPLICATION_PATH, "CreateApplication") == []


async def test_signed_policy_executes_a_project_create_with_an_approval_and_refuses_a_replay(
    upstream, tmp_path
):
    harness, signer = _server(upstream, tmp_path, policy="signed")
    args = {"organization_id": ORG, "name": "signed-project"}
    issued = int(time.time())
    claims = {
        "iss": ISSUER,
        "origin": _settings(upstream, tmp_path).api_origin,
        "digest": canonical_digest("zitadel_create_project", args),
        "nonce": new_nonce(),
        "iat": issued,
        "exp": issued + 600,
    }
    message = json.dumps(
        {**claims, "typ": "zitadel-ops-approval/v1/ed25519"}, sort_keys=True, separators=(",", ":")
    ).encode()
    approval = {**claims, "signature": base64.urlsafe_b64encode(signer.sign(message)).rstrip(b"=").decode()}
    try:
        payload, is_error = await harness.call("zitadel_create_project", {**args, "approval": approval})
        replay, replay_error = await harness.call("zitadel_create_project", {**args, "approval": approval})
    finally:
        harness.close()

    assert is_error is False, payload
    assert payload["projectId"]
    assert len(_connect(upstream, PROJECT_PATH, "CreateProject")) == 1
    assert replay_error is True
    assert replay["error"]["code"] == "approval_replayed"


async def test_read_mode_advertises_role_listing_but_no_project_write(upstream, tmp_path):
    settings = _settings(upstream, tmp_path)
    built: list[Any] = []

    def factory(built_settings: ZitadelSettings) -> ZitadelClient:
        client = ZitadelClient(built_settings)
        built.append(client)
        return client

    mcp = build_server(settings=settings, gate=load_gate({}), verifier=None, client_factory=factory)
    harness = Harness(mcp, built)
    try:
        listed = await mcp.list_tools()
        names = {tool.name for tool in getattr(listed, "tools", listed)}
        assert "zitadel_list_project_roles" in names
        for write in (
            "zitadel_create_project",
            "zitadel_update_project",
            "zitadel_add_project_role",
            "zitadel_create_oidc_application",
        ):
            assert write not in names
    finally:
        harness.close()
    assert _connect(upstream, PROJECT_PATH, "CreateProject") == []


async def test_capabilities_classify_the_new_tools(upstream, tmp_path):
    harness, _ = _server(upstream, tmp_path)
    try:
        payload, is_error = await harness.call("zitadel_list_capabilities", {})
    finally:
        harness.close()
    assert is_error is False
    assert "zitadel_list_project_roles" in payload["reads"]
    for write in (
        "zitadel_create_project",
        "zitadel_update_project",
        "zitadel_add_project_role",
        "zitadel_create_oidc_application",
    ):
        assert write in payload["writes"]
    assert "zitadel_create_oidc_application" in payload["secretReturningWrites"]
    assert set(payload["webClientProvisioning"]) <= set(payload["writes"])
    joined = " ".join(payload["unsupportedUpstreamActions"])
    assert "project grants" in joined
    assert "create/update/delete projects" not in joined


# -- refusals ----------------------------------------------------------------


async def test_a_json_object_in_a_scalar_slot_is_refused_before_the_instance(upstream, tmp_path):
    harness, _ = _server(upstream, tmp_path)
    try:
        payload, is_error = await harness.call(
            "zitadel_create_project", {"organization_id": ORG, "name": {"nested": "x"}}
        )
    finally:
        harness.close()
    assert is_error is True
    assert payload["error"]["code"] == "invalid_request"
    assert payload["error"]["field"] == "name"
    assert _connect(upstream, PROJECT_PATH, "CreateProject") == []


async def test_a_list_in_a_string_slot_is_refused(upstream, tmp_path):
    harness, _ = _server(upstream, tmp_path)
    try:
        payload, is_error = await harness.call(
            "zitadel_add_project_role",
            {"project_id": PROJECT, "role_key": ["a", "b"], "display_name": "x"},
        )
    finally:
        harness.close()
    assert is_error is True
    assert payload["error"]["code"] == "invalid_request"
    assert payload["error"]["field"] == "role_key"
    assert _connect(upstream, PROJECT_PATH, "AddProjectRole") == []


@pytest.mark.parametrize(
    "tool, arguments, field",
    [
        (
            "zitadel_create_project",
            {"organization_id": ORG, "name": "x", "private_labeling_setting": "PRIVATE_LABELING_SETTING_BEST"},
            "private_labeling_setting",
        ),
        (
            "zitadel_create_project",
            {"organization_id": ORG, "name": "x", "project_access_required": "yes"},
            "project_access_required",
        ),
        (
            "zitadel_list_project_roles",
            {"project_id": PROJECT, "role_key": "a", "display_name": "b"},
            "role_key",
        ),
        (
            "zitadel_list_project_roles",
            {"project_id": PROJECT, "match": "TEXT_QUERY_METHOD_EQUALS"},
            "match",
        ),
        (
            "zitadel_add_project_role",
            {"project_id": PROJECT, "role_key": "has space", "display_name": "x"},
            "role_key",
        ),
        (
            "zitadel_add_project_role",
            {"project_id": PROJECT, "role_key": "ok", "display_name": "x" * 201},
            "display_name",
        ),
        (
            "zitadel_create_oidc_application",
            {"project_id": PROJECT, "name": "x", "redirect_uris": ["not a uri"]},
            "redirect_uris",
        ),
        (
            "zitadel_create_oidc_application",
            {"project_id": PROJECT, "name": "x", "redirect_uris": "https://a.example/cb"},
            "redirect_uris",
        ),
        (
            "zitadel_create_oidc_application",
            {
                "project_id": PROJECT,
                "name": "x",
                "redirect_uris": ["https://a.example/cb"],
                "response_types": ["OIDC_RESPONSE_TYPE_UNSPECIFIED"],
            },
            "response_types",
        ),
        (
            "zitadel_create_oidc_application",
            {
                "project_id": PROJECT,
                "name": "x",
                "redirect_uris": ["https://a.example/cb"],
                "grant_types": ["OIDC_GRANT_TYPE_TELEPATHY"],
            },
            "grant_types",
        ),
        (
            "zitadel_create_oidc_application",
            {
                "project_id": PROJECT,
                "name": "x",
                "redirect_uris": ["https://a.example/cb"],
                "application_type": "OIDC_APP_TYPE_NATIVE2",
            },
            "application_type",
        ),
        (
            "zitadel_create_oidc_application",
            {
                "project_id": PROJECT,
                "name": "x",
                "redirect_uris": ["https://a.example/cb"],
                "auth_method_type": "API_AUTH_METHOD_TYPE_BASIC",
            },
            "auth_method_type",
        ),
        (
            "zitadel_create_oidc_application",
            {
                "project_id": PROJECT,
                "name": "x",
                "redirect_uris": ["https://a.example/cb"],
                "development_mode": "true",
            },
            "development_mode",
        ),
        (
            "zitadel_update_project",
            {"project_id": "not-an-id", "name": "x"},
            "project_id",
        ),
        (
            "zitadel_list_project_roles",
            {"project_id": PROJECT, "page_size": 5000},
            "page_size",
        ),
    ],
)
async def test_invalid_values_are_refused_before_the_instance_is_contacted(
    upstream, tmp_path, tool, arguments, field
):
    before = len(upstream.non_token_requests())
    harness, _ = _server(upstream, tmp_path)
    try:
        payload, is_error = await harness.call(tool, arguments)
    finally:
        harness.close()
    assert is_error is True, payload
    assert payload["error"]["code"] == "invalid_request"
    if field is not None:
        assert payload["error"]["field"] == field, payload["error"]
    assert len(upstream.non_token_requests()) == before, "a refused call reached the instance"


# -- M1: the listing must project the OIDC client id ---------------------------
#
# ``zitadel_list_applications`` projected ``clientId`` for API applications only,
# so an operator provisioning a Relying Party could create an OIDC client and
# then not read its id back from the instance — the one identifier the RP needs.
# The two tests below pin both halves: the handler's projection, and the whole
# chain against the fake (create OIDC → list → the same id the create returned).


def test_list_applications_projects_the_oidc_client_id_and_never_a_secret():
    from test_operations import run

    payload, calls = run(
        "zitadel_list_applications",
        {"project_id": PROJECT},
        {
            "pagination": {"totalResult": 3},
            "applications": [
                {
                    "applicationId": "500000000000000001",
                    "projectId": PROJECT,
                    "name": "api",
                    "state": "APPLICATION_STATE_ACTIVE",
                    "apiConfiguration": {
                        "clientId": "500000000000000001@ZITADEL",
                        "authMethodType": "API_AUTH_METHOD_TYPE_BASIC",
                        "clientSecret": "api-secret-must-not-leak",
                    },
                },
                {
                    "applicationId": "500000000000000002",
                    "projectId": PROJECT,
                    "name": "web",
                    "state": "APPLICATION_STATE_ACTIVE",
                    "oidcConfiguration": {
                        "clientId": "500000000000000002@ZITADEL",
                        "redirectUris": ["https://portal.example.test/cb"],
                        "clientSecret": "oidc-secret-must-not-leak",
                        "complianceProblems": [],
                    },
                },
                {
                    "applicationId": "500000000000000003",
                    "projectId": PROJECT,
                    "name": "saml",
                    "state": "APPLICATION_STATE_ACTIVE",
                    "samlConfiguration": {"metadataUrl": "https://sp.example.test/meta"},
                },
            ],
        },
    )
    assert calls[0]["path"] == "/zitadel.application.v2.ApplicationService/ListApplications"
    rows = {row["name"]: row for row in payload["applications"]}
    assert rows["api"]["clientId"] == "500000000000000001@ZITADEL"
    assert rows["api"]["authMethodType"] == "API_AUTH_METHOD_TYPE_BASIC"
    assert rows["web"]["clientId"] == "500000000000000002@ZITADEL"
    assert rows["web"]["type"] == "OIDC"
    assert "authMethodType" not in rows["web"], "an OIDC app has no API auth method"
    assert rows["saml"] == {"applicationId": "500000000000000003", "name": "saml", "type": "SAML"}
    rendered = json.dumps(payload)
    assert "must-not-leak" not in rendered
    assert "clientSecret" not in rendered
    assert "redirectUris" not in rendered, "only the id is projected, not the configuration"


async def test_an_oidc_client_id_created_here_can_be_read_back_from_the_listing(upstream, tmp_path):
    harness, _ = _server(upstream, tmp_path)
    try:
        created, create_error = await harness.call(
            "zitadel_create_oidc_application",
            {
                "project_id": PROJECT,
                "name": "rp-listing",
                "redirect_uris": ["https://rp.example.test/auth/callback"],
                "auth_method_type": "OIDC_AUTH_METHOD_TYPE_NONE",
            },
        )
        listed, list_error = await harness.call(
            "zitadel_list_applications", {"project_id": PROJECT}
        )
    finally:
        harness.close()

    assert create_error is False, created
    assert list_error is False, listed
    rows = {row["applicationId"]: row for row in listed["applications"]}
    row = rows[created["applicationId"]]
    assert row["type"] == "OIDC"
    assert row["clientId"] == created["clientId"]
    assert row["clientId"].endswith("@ZITADEL")
    assert "clientSecret" not in json.dumps(listed)
