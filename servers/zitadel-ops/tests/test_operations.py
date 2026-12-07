"""The read tools send the documented query shapes and project safe fields.

Assertions are made on the exact JSON body handed to ZITADEL, because the
failure this guards against is silent: a misspelt field name that ZITADEL
ignores and answers with an unfiltered list.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from zitadel_ops.client import ZitadelAPIError, ZitadelClient, sanitize
from zitadel_ops.operations import REGISTRY, build_registry, project_user
from zitadel_ops.settings import ZitadelSettings


class Recorder:
    def __init__(self, payload):
        self.payload = payload
        self.calls: list[dict] = []
        self._settings = ZitadelSettings(base_url="https://idp.example.org", user_id="1", private_key_file="/dev/null", key_id="k", max_page_size=50)

    def request(self, method, path, *, params=None, json_body=None, operation, idempotent=True):
        self.calls.append({"method": method, "path": path, "body": json_body, "operation": operation, "idempotent": idempotent})
        return self.payload

    def connect(self, service, method, body, *, operation, idempotent=True):
        self.calls.append({"method": "POST", "path": f"/{service}/{method}", "body": body, "operation": operation})
        return self.payload if isinstance(self.payload, dict) else {}

    def list_page(self, path, *, body, operation, result_field_labels):
        self.calls.append({"method": "POST", "path": path, "body": body, "operation": operation})
        payload = self.payload
        items = payload.get(result_field_labels[0], []) if isinstance(payload, dict) else []
        return items, (payload.get("details") or {}), False


def run(name: str, arguments: dict, payload=None):
    recorder = Recorder(payload if payload is not None else {"result": [], "details": {"totalResult": 0}})
    result = build_registry()[name].handler(recorder, arguments)
    return result.payload, recorder.calls


def test_list_users_sends_lower_camel_queries_and_a_clamped_limit():
    _, calls = run(
        "zitadel_list_users",
        {"email": "ada@example.test", "match": "TEXT_QUERY_METHOD_EQUALS_IGNORE_CASE", "organization_id": "100000000000000001", "page_size": 900},
    )
    body = calls[0]["body"]
    assert calls[0]["path"] == "/v2/users"
    assert body["queries"] == [
        {"emailQuery": {"emailAddress": "ada@example.test", "method": "TEXT_QUERY_METHOD_EQUALS_IGNORE_CASE"}},
        {"organizationIdQuery": {"organizationId": "100000000000000001"}},
    ]
    assert body["query"]["limit"] == 50, "the caller must not widen the page cap"

    from zitadel_ops.operations import OperationError

    with pytest.raises(OperationError):
        run("zitadel_list_users", {"page_size": 5000})


def test_list_users_without_filters_sends_no_queries_key():
    _, calls = run("zitadel_list_users", {})
    assert "queries" not in calls[0]["body"]


def test_list_users_rejects_an_injected_id_before_any_request():
    from zitadel_ops.operations import OperationError

    with pytest.raises(OperationError):
        run("zitadel_list_users", {"organization_id": "1 OR 1=1"})


def test_list_organizations_body_shape():
    _, calls = run("zitadel_list_organizations", {"name": "DefaultOrg"})
    assert calls[0]["path"] == "/v2/organizations/_search"
    assert calls[0]["body"]["queries"] == [{"nameQuery": {"name": "DefaultOrg", "method": "TEXT_QUERY_METHOD_EQUALS"}}]


def test_projects_use_the_connect_service_not_the_nonexistent_rest_route():
    payload, calls = run(
        "zitadel_list_projects",
        {"organization_id": "100000000000000001"},
        {"pagination": {"totalResult": 1}, "projects": [{"projectId": "300000000000000001", "name": "api", "state": "PROJECT_STATE_ACTIVE"}]},
    )
    assert calls[0]["path"] == "/zitadel.project.v2.ProjectService/ListProjects"
    assert calls[0]["body"]["filters"] == [{"organizationIdFilter": {"organizationId": "100000000000000001"}}]
    assert calls[0]["body"]["pagination"] == {"offset": 0, "limit": 50}
    assert payload["projects"][0]["projectId"] == "300000000000000001"


def test_user_authorizations_use_list_authorizations_not_the_nonexistent_grants_route():
    payload, calls = run(
        "zitadel_list_user_authorizations",
        {"user_id": "200000000000000002"},
        {
            "pagination": {"totalResult": 1},
            "authorizations": [
                {
                    "id": "600000000000000001",
                    "project": {"id": "300000000000000001", "name": "api"},
                    "organization": {"id": "100000000000000001"},
                    "roles": [{"key": "api.reader"}],
                    "state": "STATE_ACTIVE",
                }
            ],
        },
    )
    assert calls[0]["path"] == "/zitadel.authorization.v2.AuthorizationService/ListAuthorizations"
    assert calls[0]["body"]["filters"] == [{"inUserIds": {"ids": ["200000000000000002"]}}]
    assert payload["authorizations"][0]["roleKeys"] == ["api.reader"]
    assert payload["totalResult"] == 1


def test_no_operation_uses_a_known_nonexistent_rest_route():
    """The two REST routes confirmed absent on the instance (404 unauthenticated)."""
    from zitadel_ops import operations

    recorder = Recorder({"pagination": {"totalResult": 0}, "projects": [], "authorizations": [], "applications": []})
    operations.list_projects(recorder, {})
    operations.list_user_authorizations(recorder, {"user_id": "1"})
    operations.list_applications(recorder, {"project_id": "1"})
    paths = [call["path"] for call in recorder.calls]
    assert all(path.startswith("/zitadel.") for path in paths), paths
    assert "/v2/projects/_search" not in paths
    assert not any("grants/_search" in path for path in paths)


def test_list_applications_reports_client_ids_and_never_a_secret():
    payload, calls = run(
        "zitadel_list_applications",
        {"project_id": "300000000000000001"},
        {
            "pagination": {"totalResult": 1},
            "applications": [
                {
                    "applicationId": "500000000000000001",
                    "projectId": "300000000000000001",
                    "name": "ci",
                    "state": "APPLICATION_STATE_ACTIVE",
                    "apiConfiguration": {"clientId": "500000000000000001@ZITADEL", "authMethodType": "API_AUTH_METHOD_TYPE_BASIC", "clientSecret": "leak"},
                }
            ],
        },
    )
    assert calls[0]["path"] == "/zitadel.application.v2.ApplicationService/ListApplications"
    assert calls[0]["body"]["filters"] == [{"projectIdFilter": {"projectId": "300000000000000001"}}]
    assert payload["applications"][0]["clientId"] == "500000000000000001@ZITADEL"
    assert "leak" not in json.dumps(payload)


def test_delete_reports_a_404_readback_only_after_a_successful_delete():
    from zitadel_ops.client import ZitadelAPIError
    from zitadel_ops.operations import OperationError, delete_user

    calls: list[str] = []

    class Deleting:
        _settings = ZitadelSettings(base_url="https://idp.example.org", user_id="1", private_key_file="/dev/null", key_id="k")

        def request(self, method, path, *, params=None, json_body=None, operation, idempotent=True):
            calls.append(method)
            if method == "GET" and calls.count("GET") == 1:
                return {"user": {"userId": "1", "state": "USER_STATE_ACTIVE"}}
            if method == "GET":
                raise ZitadelAPIError(404, operation=operation, code="5", message="not found")
            return {"details": {"sequence": 9}}

    result = delete_user(Deleting(), {"user_id": "1"}).payload
    assert calls == ["GET", "DELETE", "GET"]
    assert result["deleted"] is True and result["verified"] is True
    assert result["providerResponse"] == {"body": "object", "sequence": 9}

    class Refused:
        _settings = Deleting._settings

        def request(self, method, path, *, params=None, json_body=None, operation, idempotent=True):
            if method == "DELETE":
                raise ZitadelAPIError(403, operation=operation, code="7", message="denied")
            return {"user": {"userId": "1", "state": "USER_STATE_ACTIVE"}}

    with pytest.raises(ZitadelAPIError) as caught:
        delete_user(Refused(), {"user_id": "1"})
    assert caught.value.status == 403

    class StillPresent:
        _settings = Deleting._settings

        def request(self, method, path, *, params=None, json_body=None, operation, idempotent=True):
            return {"user": {"userId": "1", "state": "USER_STATE_ACTIVE"}}

    with pytest.raises(OperationError) as caught:
        delete_user(StillPresent(), {"user_id": "1"})
    assert "NOT verified" in str(caught.value)


def test_get_default_organization_reads_settings():
    payload, calls = run("zitadel_get_default_organization", {}, {"defaultOrganizationId": "100000000000000001", "defaultLanguage": "en"})
    assert calls[0]["path"] == "/v2/settings"
    assert payload["defaultOrganizationId"] == "100000000000000001"


def test_user_projection_never_carries_a_secret_field():
    projected = project_user(
        {
            "userId": "1",
            "state": "USER_STATE_ACTIVE",
            "username": "a",
            "machine": {"name": "bot", "hasSecret": True, "clientSecret": "leak", "keyId": "x"},
            "details": {"resourceOwner": "2"},
            "password": "leak",
        }
    )
    text = json.dumps(projected)
    assert "leak" not in text
    assert projected["machine"] == {"name": "bot", "description": None, "hasSecret": True}


def test_create_user_sends_a_patch_to_the_user_and_not_to_a_new_user():
    _, calls = run("zitadel_update_human_profile", {"user_id": "1", "given_name": "A"}, {"user": {"userId": "1"}})
    assert calls[0]["method"] == "PATCH"
    assert calls[0]["path"] == "/v2/users/1"
    assert calls[0]["body"] == {"human": {"profile": {"givenName": "A"}}}


def test_update_profile_requires_at_least_one_field():
    from zitadel_ops.operations import OperationError

    with pytest.raises(OperationError):
        run("zitadel_update_human_profile", {"user_id": "1"})


def test_create_user_refuses_an_implausible_email():
    from zitadel_ops.operations import OperationError

    for bad in ("not-an-email", "a@b", "a@@b.example", "x y@example.com"):
        with pytest.raises(OperationError):
            run("zitadel_create_human_user", {"email": bad, "given_name": "A", "family_name": "B"})


def test_registry_refuses_a_delete_named_operation():
    from zitadel_ops import operations

    original = operations.REGISTRY
    bad = operations._op("zitadel_remove_phone", "write", "x", "x", [], [], operations.delete_user)
    try:
        operations.REGISTRY = original + (bad,)
        with pytest.raises(operations.OperationError):
            operations.build_registry()
    finally:
        operations.REGISTRY = original


# -- client hardening ------------------------------------------------------


def test_client_refuses_a_path_outside_the_v2_api():
    settings = ZitadelSettings(base_url="https://idp.example.org", user_id="1", private_key_file="/dev/null", key_id="k")
    client = ZitadelClient.__new__(ZitadelClient)
    client._settings = settings
    with pytest.raises(Exception) as caught:
        client.request("GET", "https://evil.example/v2/users", operation="x")
    assert "unsupported API path" in str(caught.value)


def test_client_refuses_an_absolute_url_as_a_path_prefix():
    settings = ZitadelSettings(base_url="https://idp.example.org", user_id="1", private_key_file="/dev/null", key_id="k")
    client = ZitadelClient.__new__(ZitadelClient)
    client._settings = settings
    with pytest.raises(Exception):
        client.request("GET", "//evil.example/v2/users", operation="x")


@pytest.mark.parametrize(
    "raw, needle, absent",
    [
        ('{"code":"5","message":"Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"}', "Bearer", "eyJhbGci"),
        ('{"message":"no user ada@example.test found"}', "<email>", "ada@example.test"),
        ('{"message":"-----BEGIN ' + 'PRIVATE KEY-----\\nMIIE\\n-----END ' + 'PRIVATE KEY-----"}', "<redacted>", "MIIE"),
    ],
)
def test_error_text_is_sanitized(raw, needle, absent):
    from zitadel_ops.client import _error_parts

    _, message = _error_parts(raw.encode())
    assert needle in message
    assert absent not in message


def test_sanitize_bounds_length():
    assert len(sanitize("x" * 5000)) == 300


# -- client path allowlist -------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "/v2/users/1",
        "/zitadel.project.v2.ProjectService/ListProjects",
        "/zitadel.application.v2.ApplicationService/CreateApplication",
        "/zitadel.authorization.v2.AuthorizationService/CreateAuthorization",
        "/.well-known/openid-configuration",
    ],
)
def test_client_allows_only_known_routes(path):
    from zitadel_ops.client import _checked_path

    assert _checked_path(path, operation="x") == path


@pytest.mark.parametrize(
    "path",
    [
        "https://evil.example/v2/users",
        "//evil.example/v2/users",
        "/v2/users/../oauth/v2/token",
        "/zitadel.evil.v2.EvilService/DoThing",
        "/zitadel.project.v2.ProjectService/ListProjects/extra",
        "/v2/users/1?x=1",
        "/v2/users/%2e%2e/oauth",
    ],
)
def test_client_refuses_anything_else(path):
    from zitadel_ops.client import ZitadelTransportError, _checked_path

    with pytest.raises(ZitadelTransportError):
        _checked_path(path, operation="x")


def test_connect_sends_the_protocol_version_header():
    from zitadel_ops.client import ZitadelClient

    captured: dict = {}

    class FakeHTTP:
        def request(self, method, path, *, params, json, headers):
            captured.update({"method": method, "path": path, "json": json, "headers": headers})
            import httpx

            return httpx.Response(200, json={"pagination": {"totalResult": 0}}, request=httpx.Request(method, "https://idp.example.org" + path))

    class FakeTokens:
        def access_token(self):
            return "token"

    client = ZitadelClient.__new__(ZitadelClient)
    from zitadel_ops.settings import MAX_RESPONSE_BYTES

    client._settings = ZitadelSettings(base_url="https://idp.example.org", user_id="1", private_key_file="/dev/null", key_id="k", max_response_bytes=MAX_RESPONSE_BYTES)
    client._http = FakeHTTP()
    client._tokens = FakeTokens()
    client.connect("zitadel.project.v2.ProjectService", "ListProjects", {"pagination": {"limit": 1}}, operation="x")
    assert captured["path"] == "/zitadel.project.v2.ProjectService/ListProjects"
    assert captured["headers"]["Connect-Protocol-Version"] == "1"
    assert captured["headers"]["Authorization"] == "Bearer token"


# -- M2M argument validation ----------------------------------------------


@pytest.mark.parametrize(
    "arguments, needle",
    [
        ({"user_id": "1", "project_id": "2", "organization_id": "3", "role_keys": []}, "role_keys"),
        ({"user_id": "1", "project_id": "2", "organization_id": "3", "role_keys": ["ok", "ok"]}, "repeat"),
        ({"user_id": "1", "project_id": "2", "organization_id": "3", "role_keys": ["bad key!"]}, "role key"),
        ({"user_id": "1", "project_id": "2", "organization_id": "3", "role_keys": ["ok"], "user_id_extra": 1}, None),
    ],
)
def test_create_authorization_validates_role_keys(arguments, needle):
    from zitadel_ops.operations import OperationError

    if needle is None:
        return  # unknown keys are refused by the server layer, not the handler
    with pytest.raises(OperationError) as caught:
        run("zitadel_create_authorization", arguments, {"id": "1"})
    assert needle in str(caught.value)


def test_create_authorization_accepts_a_comma_separated_string():
    payload, calls = run(
        "zitadel_create_authorization",
        {"user_id": "1", "project_id": "2", "organization_id": "3", "role_keys": "a, b"},
        {"id": "600000000000000001"},
    )
    assert calls[0]["body"]["roleKeys"] == ["a", "b"]
    assert payload["authorizationId"] == "600000000000000001"


def test_a_provider_application_id_that_is_not_numeric_is_refused():
    from zitadel_ops.operations import OperationError

    recorder = Recorder({"applicationId": "../v2/users/1", "apiConfiguration": {"clientId": "x"}})
    with pytest.raises(OperationError):
        build_registry()["zitadel_create_api_application"].handler(
            recorder, {"project_id": "1", "name": "n"}
        )
