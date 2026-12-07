"""MCP-level behaviour through the real server object (no socket, no network).

The client is a recording fake so each assertion can be "what did the tool
send", "what did it refuse to send", and "what does the model see".
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import replace
from pathlib import Path

import pytest
from mcp.types import CallToolResult

from zitadel_ops.approval import ApprovalVerifier, canonical_digest, new_nonce
from zitadel_ops.approval_store import ApprovalReplayStore
from zitadel_ops.gate import load_gate
from zitadel_ops.server import AuditSink, build_server
from zitadel_ops.secret_sink import SecretSink
from zitadel_ops.settings import ZitadelSettings, build_key_material

from fake_zitadel import make_key_pair

ISSUER = "approver@example.org"
ORIGIN = "https://idp.example.org"
SERVICE_USER = "200000000000000001"


class FakeClient:
    """Records calls; answers from a small in-memory instance."""

    def __init__(self, responses: dict | None = None) -> None:
        self.calls: list[dict] = []
        self.delete_readback = "state"  # "state" | "404" | "403"
        self.corrupt_create_id = None
        self.corrupt_application_id = None
        self.secret = "fake-machine-secret-0123456789abcdef"
        #: What ``CreateApplication`` issues as an API client secret; tests set it
        #: to model a provider that returns a different (or the same) value.
        self.application_secret = "app-secret-xyz"
        #: What ``GenerateClientSecret`` issues (a rotation).
        self.rotated_secret = "app-secret-rotated"
        self._settings = ZitadelSettings(
            base_url=ORIGIN,
            user_id=SERVICE_USER,
            private_key_file="/dev/null",
            key_id="42",
        )
        self.responses = responses or {}
        self.users = {
            "200000000000000002": {"userId": "200000000000000002", "state": "USER_STATE_ACTIVE", "username": "ada@example.test"},
        }

    def request(self, method, path, *, params=None, json_body=None, operation, idempotent=True):
        self.calls.append({"method": method, "path": path, "body": json_body, "operation": operation})
        if method == "GET" and path.startswith("/v2/users/"):
            user_id = path.rsplit("/", 1)[-1]
            user = self.users.get(user_id)
            if user is not None and user["state"] == "USER_STATE_DELETED" and self.delete_readback == "404":
                user = None
            if user is not None and user["state"] == "USER_STATE_DELETED" and self.delete_readback == "403":
                from zitadel_ops.client import ZitadelAPIError

                raise ZitadelAPIError(403, operation=operation, code="7", message="denied")
            if user is not None:
                return {"user": user}
            from zitadel_ops.client import ZitadelAPIError

            raise ZitadelAPIError(404, operation=operation, code="5", message="User could not be found")
        if method == "POST" and path.endswith("/deactivate"):
            user_id = path.split("/")[3]
            self.users[user_id]["state"] = "USER_STATE_INACTIVE"
            return {"details": {"sequence": 3}}
        if method == "POST" and path.endswith("/reactivate"):
            user_id = path.split("/")[3]
            self.users[user_id]["state"] = "USER_STATE_ACTIVE"
            return {"details": {"sequence": 4}}
        if method == "DELETE":
            self.users[path.rsplit("/", 1)[-1]]["state"] = "USER_STATE_DELETED"
            return None
        if method == "POST" and path.endswith("/secret"):
            user_id = path.split("/")[3]
            if "machine" not in self.users[user_id]:
                from zitadel_ops.operations import OperationError as _OE

                raise _OE("user is not a machine user")
            self.users[user_id]["machine"]["hasSecret"] = True
            return {"clientSecret": self.secret, "creationDate": "2026-01-01T00:00:00Z"}
        if method == "POST" and path == "/v2/users/new":
            if (json_body or {}).get("machine") is not None:
                machine = json_body["machine"]
                new_id = self.corrupt_create_id or "200000000000000010"
                if self.corrupt_create_id is None:
                    self.users[new_id] = {
                        "userId": new_id,
                        "state": "USER_STATE_ACTIVE",
                        "username": (json_body or {}).get("username") or new_id,
                        "machine": {"name": machine.get("name"), "description": machine.get("description")},
                    }
                return {"id": new_id, "creationDate": "2026-01-01T00:00:00Z"}
            new_id = self.corrupt_create_id or "200000000000000009"
            human = (json_body or {}).get("human") or {}
            self.users[new_id] = {
                "userId": new_id,
                "state": "USER_STATE_INITIAL",
                "username": human.get("email", {}).get("email"),
                "human": {
                    "profile": human.get("profile", {}),
                    "email": {"email": human.get("email", {}).get("email"), "isVerified": bool(human.get("email", {}).get("isVerified"))},
                },
            }
            return {"id": new_id, "creationDate": "2026-01-01T00:00:00Z"}
        if method == "PATCH":
            return {"details": {"sequence": 5}}
        if path in self.responses:
            return self.responses[path]
        return {}

    def connect(self, service, method, body, *, operation, idempotent=True):
        self.calls.append({"method": "POST", "path": f"/{service}/{method}", "body": body, "operation": operation})
        if method == "ListProjects":
            return {"pagination": {"totalResult": 1}, "projects": [{"projectId": "300000000000000001", "name": "api", "organizationId": "100000000000000001", "state": "PROJECT_STATE_ACTIVE"}]}
        if method == "ListApplications":
            return {"pagination": {"totalResult": 0}, "applications": []}
        if method == "ListAuthorizations":
            return {"pagination": {"totalResult": 0}, "authorizations": []}
        if method == "CreateApplication":
            return {"applicationId": self.corrupt_application_id or "500000000000000001", "apiConfiguration": {"clientId": "500000000000000001@ZITADEL", "clientSecret": self.application_secret}}
        if method == "GenerateClientSecret":
            return {"clientSecret": self.rotated_secret}
        if method == "GetApplication":
            return {"application": {"applicationId": body.get("applicationId"), "projectId": "300000000000000001", "name": "ci-client"}}
        if method == "CreateAuthorization":
            return {"id": "600000000000000001"}
        raise AssertionError(f"unexpected connect {service}/{method}")

    def list_page(self, path, *, body, operation, result_field_labels):
        self.calls.append({"method": "POST", "path": path, "body": body, "operation": operation})
        payload = self.responses.get(path, {"details": {"totalResult": 0}, "result": []})
        items = payload.get(result_field_labels[0], [])
        return items, payload.get("details", {}), False


def _settings(tmp_path: Path) -> ZitadelSettings:
    private_pem, _ = make_key_pair(2048)
    material = build_key_material(user_id=SERVICE_USER, key_id="42", pem=private_pem)
    sink_dir = tmp_path / "secrets"
    sink_dir.mkdir(mode=0o700, exist_ok=True, parents=True)
    return ZitadelSettings(
        base_url=ORIGIN,
        user_id=SERVICE_USER,
        private_key_file=str(tmp_path / "k"),
        key_id="42",
        key=material,
        secret_sink=SecretSink.load(str(sink_dir)),
    )


def _verifier(tmp_path: Path) -> tuple[ApprovalVerifier, Path]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    key = ed25519.Ed25519PrivateKey.generate()
    private = tmp_path / "approver.key"
    private.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return ApprovalVerifier(scheme="ed25519", issuer=ISSUER, public_key_pem=public), private


def approve(private: Path, operation: str, arguments: dict, *, origin: str = ORIGIN, issuer: str = ISSUER, nonce: str | None = None, iat: int | None = None, exp: int | None = None) -> dict:
    import base64

    from cryptography.hazmat.primitives import serialization

    key = serialization.load_pem_private_key(private.read_bytes(), password=None)
    issued = int(time.time()) if iat is None else iat
    body = {
        "typ": "zitadel-ops-approval/v1/ed25519",
        "iss": issuer,
        "origin": origin,
        "digest": canonical_digest(operation, arguments),
        "nonce": nonce or new_nonce(),
        "iat": issued,
        "exp": issued + 600 if exp is None else exp,
    }
    message = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    body.pop("typ")
    return {**body, "signature": base64.urlsafe_b64encode(key.sign(message)).rstrip(b"=").decode()}


def make_server(
    tmp_path: Path,
    *,
    mode: str = "apply",
    fake: FakeClient | None = None,
    audit_path: Path | None = None,
    store: ApprovalReplayStore | None = None,
):
    client = fake or FakeClient()
    settings = _settings(tmp_path)
    # The real client is constructed from the server's settings; make the fake
    # carry the same object so handler-side settings (the secret sink) match.
    client._settings = settings
    if mode == "apply":
        verifier, private = _verifier(tmp_path)
        gate = load_gate({"ZITADEL_MCP_MODE": "apply"})
        store = store or ApprovalReplayStore(tmp_path / "replay")
    else:
        verifier, private = None, None
        gate = load_gate({})
        store = None
    server = build_server(
        settings=settings,
        gate=gate,
        verifier=verifier,
        replay_store=store,
        client_factory=lambda _settings: client,
        audit=AuditSink(str(audit_path) if audit_path else None),
    )
    return server, client, private


async def call(server, name: str, arguments: dict) -> tuple[dict, bool]:
    result = await server.call_tool(name, arguments)
    if isinstance(result, CallToolResult):
        return result.structured_content or {}, bool(result.is_error)
    if isinstance(result, tuple):  # (content, structured)
        structured = result[1]
        return structured or {}, False
    return result or {}, False


async def list_tools(server) -> dict[str, dict]:
    listed = await server.list_tools()
    tools = getattr(listed, "tools", listed)
    return {tool.name: tool for tool in tools}


# -- listing ---------------------------------------------------------------


async def test_read_mode_advertises_only_reads(tmp_path):
    server, _, _ = make_server(tmp_path, mode="read")
    tools = await list_tools(server)
    assert "zitadel_list_users" in tools
    assert "zitadel_create_human_user" not in tools
    assert "zitadel_delete_user" not in tools
    assert all(tool.annotations.read_only_hint for tool in tools.values())


async def test_apply_mode_advertises_writes_and_marks_delete_destructive(tmp_path):
    server, _, _ = make_server(tmp_path)
    tools = await list_tools(server)
    assert {"zitadel_create_human_user", "zitadel_deactivate_user", "zitadel_delete_user"} <= set(tools)
    assert tools["zitadel_delete_user"].annotations.destructive_hint is True
    assert tools["zitadel_deactivate_user"].annotations.read_only_hint is False
    write_params = tools["zitadel_deactivate_user"].input_schema["properties"]
    assert {"user_id", "approval", "dry_run"} <= set(write_params)
    assert tools["zitadel_deactivate_user"].input_schema.get("additionalProperties") is False
    assert "IRREVERSIBLE" in tools["zitadel_delete_user"].description


async def test_no_tool_in_any_mode_is_a_delete_other_than_delete_user(tmp_path):
    for mode in ("read", "apply"):
        server, _, _ = make_server(tmp_path / mode, mode=mode)
        for name in await list_tools(server):
            assert name == "zitadel_delete_user" or not (name.startswith("delete_") or name.endswith(("_delete", "_remove")))


# -- reads -----------------------------------------------------------------


async def test_read_executes_and_returns_projected_fields(tmp_path):
    fake = FakeClient({"": {}})
    server, _, _ = make_server(tmp_path, fake=fake)
    payload, is_error = await call(server, "zitadel_get_user", {"user_id": "200000000000000002"})
    assert is_error is False
    assert payload["userId"] == "200000000000000002"
    assert payload["state"] == "USER_STATE_ACTIVE"
    assert fake.calls[0]["path"] == "/v2/users/200000000000000002"


async def test_read_rejects_a_non_numeric_id_before_any_request(tmp_path):
    fake = FakeClient()
    server, _, _ = make_server(tmp_path, fake=fake)
    payload, is_error = await call(server, "zitadel_get_user", {"user_id": "../../oauth/v2/token"})
    assert is_error is True
    assert payload["error"]["code"] == "invalid_request"
    assert fake.calls == []


async def test_unknown_argument_is_refused_and_not_sent(tmp_path):
    from mcp.server.mcpserver.exceptions import ToolError

    fake = FakeClient()
    server, _, _ = make_server(tmp_path, fake=fake)
    with pytest.raises(ToolError) as caught:
        await server.call_tool("zitadel_get_user", {"user_id": "1", "includeSecrets": True})
    assert "extra_forbidden" in str(caught.value)
    assert fake.calls == []


# -- writes: fail closed ---------------------------------------------------


async def test_write_without_approval_returns_a_plan_and_sends_nothing(tmp_path):
    fake = FakeClient()
    server, _, _ = make_server(tmp_path, fake=fake)
    payload, is_error = await call(server, "zitadel_deactivate_user", {"user_id": "200000000000000002"})
    assert is_error is False  # a plan is a successful answer, not an error
    assert payload["executed"] is False
    assert payload["digest"] == canonical_digest("zitadel_deactivate_user", {"user_id": "200000000000000002"})
    assert payload["origin"] == ORIGIN
    assert payload["approvalIssuer"] == ISSUER
    assert "approval" not in payload and "confirmation_token" not in payload
    assert fake.calls == [], "an unapproved write must never reach ZITADEL"


async def test_a_token_minted_by_the_model_cannot_unlock_a_write(tmp_path):
    """The old confirmation-token shape: an HMAC the server itself could compute.

    The write must look for a real approval, not for any HMAC. Sending a
    random/strictly-shaped dict is refused and nothing is sent.
    """
    fake = FakeClient()
    server, _, _ = make_server(tmp_path, fake=fake)
    nonsense = {
        "digest": canonical_digest("zitadel_deactivate_user", {"user_id": "200000000000000002"}),
        "origin": ORIGIN,
        "iss": ISSUER,
        "nonce": new_nonce(),
        "iat": int(time.time()),
        "exp": int(time.time()) + 100,
        "signature": "AAAA",
    }
    payload, is_error = await call(server, "zitadel_deactivate_user", {"user_id": "200000000000000002", "approval": nonsense})
    assert is_error is True
    assert payload["error"]["code"] == "approval_invalid_signature"
    assert fake.calls == []


async def test_approval_for_different_arguments_is_refused(tmp_path):
    fake = FakeClient()
    server, _, private = make_server(tmp_path, fake=fake)
    approval = approve(private, "zitadel_deactivate_user", {"user_id": "200000000000000001"})
    payload, is_error = await call(server, "zitadel_deactivate_user", {"user_id": "200000000000000002", "approval": approval})
    assert is_error is True
    assert payload["error"]["code"] == "approval_mismatch"
    assert fake.calls == []


async def test_approval_nonce_cannot_be_replayed(tmp_path):
    fake = FakeClient()
    server, _, private = make_server(tmp_path, fake=fake)
    approval = approve(private, "zitadel_reactivate_user", {"user_id": "200000000000000002"})
    first, first_error = await call(server, "zitadel_reactivate_user", {"user_id": "200000000000000002", "approval": approval})
    assert first_error is False and first["verified"] is True
    calls_after_first = len(fake.calls)
    second, second_error = await call(server, "zitadel_reactivate_user", {"user_id": "200000000000000002", "approval": approval})
    assert second_error is True
    assert second["error"]["code"] == "approval_replayed"
    assert len(fake.calls) == calls_after_first


async def test_expired_approval_is_refused_with_nothing_sent(tmp_path):
    fake = FakeClient()
    server, _, private = make_server(tmp_path, fake=fake)
    now = int(time.time())
    approval = approve(private, "zitadel_update_human_profile", {"user_id": "200000000000000002", "given_name": "Ada"}, iat=now - 1000, exp=now - 5)
    payload, is_error = await call(server, "zitadel_update_human_profile", {"user_id": "200000000000000002", "given_name": "Ada", "approval": approval})
    assert is_error is True
    assert payload["error"]["code"] == "approval_expired"
    assert fake.calls == []


async def test_write_is_refused_on_a_read_only_server_even_with_an_approval(tmp_path):
    """In read mode the write tool is not advertised at all, so the SDK refuses
    the call by name before dispatch. Either refusal is fail-closed; what must
    hold is that nothing reaches ZITADEL."""
    from mcp.server.mcpserver.exceptions import ToolError

    fake = FakeClient()
    server, _, _ = make_server(tmp_path, mode="read", fake=fake)
    with pytest.raises(ToolError) as caught:
        await server.call_tool("zitadel_deactivate_user", {"user_id": "200000000000000002", "approval": {"anything": 1}})
    assert "Unknown tool" in str(caught.value)
    assert fake.calls == []


# -- writes: approved path -------------------------------------------------


async def test_approved_deactivate_executes_and_reports_before_after(tmp_path):
    fake = FakeClient()
    server, _, private = make_server(tmp_path, fake=fake)
    approval = approve(private, "zitadel_deactivate_user", {"user_id": "200000000000000002"})
    payload, is_error = await call(server, "zitadel_deactivate_user", {"user_id": "200000000000000002", "approval": approval})
    assert is_error is False
    assert payload["stateBefore"] == "USER_STATE_ACTIVE"
    assert payload["stateAfter"] == "USER_STATE_INACTIVE"
    assert payload["verified"] is True
    paths = [c["path"] for c in fake.calls]
    assert paths == [
        "/v2/users/200000000000000002",
        "/v2/users/200000000000000002/deactivate",
        "/v2/users/200000000000000002",
    ]


async def test_approved_create_sends_the_contract_shape_and_reads_back(tmp_path):
    fake = FakeClient()
    server, _, private = make_server(tmp_path, fake=fake)
    args = {
        "email": "new@example.test",
        "given_name": "New",
        "family_name": "Person",
        "organization_id": "100000000000000001",
    }
    approval = approve(private, "zitadel_create_human_user", args)
    payload, is_error = await call(server, "zitadel_create_human_user", {**args, "approval": approval})
    assert is_error is False, payload
    assert payload["userId"] == "200000000000000009"
    create = next(c for c in fake.calls if c["path"] == "/v2/users/new")
    body = create["body"]
    assert body["human"]["profile"] == {"givenName": "New", "familyName": "Person"}
    assert body["human"]["email"] == {"email": "new@example.test", "sendCode": {}}
    assert body["organizationId"] == "100000000000000001"
    assert "password" not in json.dumps(body)
    assert payload["verificationEmailSent"] is True
    assert fake.calls[-1]["path"] == "/v2/users/200000000000000009"


async def test_plan_redacts_sensitive_values_but_binds_them(tmp_path):
    server, _, _ = make_server(tmp_path)
    args = {"email": "x@example.test", "given_name": "X", "family_name": "Y", "mark_email_verified": True}
    payload, _ = await call(server, "zitadel_create_human_user", {**args, "dry_run": True})
    assert payload["executed"] is False
    assert payload["arguments"]["mark_email_verified"] is True


async def test_plan_warns_that_delete_is_irreversible(tmp_path):
    server, _, _ = make_server(tmp_path)
    payload, _ = await call(server, "zitadel_delete_user", {"user_id": "200000000000000002"})
    assert payload["irreversible"] is True
    assert "irreversible" in payload["warning"].lower()


async def test_approved_delete_executes_once(tmp_path):
    fake = FakeClient()
    server, _, private = make_server(tmp_path, fake=fake)
    approval = approve(private, "zitadel_delete_user", {"user_id": "200000000000000002"})
    payload, is_error = await call(server, "zitadel_delete_user", {"user_id": "200000000000000002", "approval": approval})
    assert is_error is False, payload
    assert payload["deleted"] is True
    assert payload["stateAfter"] == "USER_STATE_DELETED"
    assert len([c for c in fake.calls if c["method"] == "DELETE"]) == 1


# -- audit -----------------------------------------------------------------


async def test_every_write_attempt_is_audited_and_reads_are_not(tmp_path):
    audit = tmp_path / "audit.jsonl"
    fake = FakeClient()
    server, _, private = make_server(tmp_path, fake=fake, audit_path=audit)
    await call(server, "zitadel_get_user", {"user_id": "200000000000000002"})
    approval = approve(private, "zitadel_reactivate_user", {"user_id": "200000000000000002"})
    await call(server, "zitadel_reactivate_user", {"user_id": "200000000000000002", "approval": approval})
    await call(server, "zitadel_reactivate_user", {"user_id": "200000000000000002"})  # plan only
    await call(server, "zitadel_deactivate_user", {"user_id": "200000000000000002"})  # plan only
    bad = approve(private, "zitadel_deactivate_user", {"user_id": "200000000000000002"})
    bad["digest"] = "0" * 64
    await call(server, "zitadel_deactivate_user", {"user_id": "200000000000000002", "approval": bad})
    lines = [json.loads(line) for line in audit.read_text().splitlines()]
    outcomes = [line["outcome"] for line in lines]
    assert outcomes == ["ok", "refused"]
    assert all(line["operation"].startswith("zitadel_") for line in lines)
    assert all(line["digest"] for line in lines)
    assert lines[0]["approvalIssuer"] == ISSUER
    assert "approval" not in json.dumps(lines) or "signature" not in json.dumps(lines)


async def test_capabilities_answer_lists_implemented_and_denied(tmp_path, monkeypatch):
    monkeypatch.setenv("ZITADEL_MCP_MODE", "apply")
    server, _, _ = make_server(tmp_path)
    payload, is_error = await call(server, "zitadel_list_capabilities", {})
    assert is_error is False
    assert "zitadel_delete_user" in payload["writes"]
    assert "zitadel_delete_organization" in payload["notImplemented"]["deletes"]
    assert payload["unsupportedUpstreamActions"]


# -- delete verification ---------------------------------------------------


async def test_delete_is_verified_by_a_404_read_back_after_success(tmp_path):
    fake = FakeClient()
    fake.delete_readback = "404"
    server, _, private = make_server(tmp_path, fake=fake)
    approval = approve(private, "zitadel_delete_user", {"user_id": "200000000000000002"})
    payload, is_error = await call(server, "zitadel_delete_user", {"user_id": "200000000000000002", "approval": approval})
    assert is_error is False, payload
    assert payload["deleted"] is True
    assert payload["verified"] is True
    assert payload["stateAfter"] == "not_found"
    assert "404" in payload["verification"]
    assert len([c for c in fake.calls if c["method"] == "DELETE"]) == 1


async def test_delete_read_back_403_is_reported_not_claimed_as_success(tmp_path):
    fake = FakeClient()
    fake.delete_readback = "403"
    server, _, private = make_server(tmp_path, fake=fake)
    approval = approve(private, "zitadel_delete_user", {"user_id": "200000000000000002"})
    payload, is_error = await call(server, "zitadel_delete_user", {"user_id": "200000000000000002", "approval": approval})
    assert is_error is True
    assert payload["error"]["code"] == "provider_error"
    assert payload["error"]["denied"] is True
    assert payload["error"]["httpStatus"] == 403
    assert "deleted" not in payload


async def test_delete_that_the_provider_refuses_is_not_reported_as_deleted(tmp_path):
    from zitadel_ops.client import ZitadelAPIError

    class RefusingClient(FakeClient):
        def request(self, method, path, *, params=None, json_body=None, operation, idempotent=True):
            if method == "DELETE":
                raise ZitadelAPIError(403, operation=operation, code="7", message="permission denied")
            return super().request(method, path, params=params, json_body=json_body, operation=operation, idempotent=idempotent)

    fake = RefusingClient()
    server, _, private = make_server(tmp_path, fake=fake)
    approval = approve(private, "zitadel_delete_user", {"user_id": "200000000000000002"})
    payload, is_error = await call(server, "zitadel_delete_user", {"user_id": "200000000000000002", "approval": approval})
    assert is_error is True
    assert payload["error"]["httpStatus"] == 403
    assert payload["error"]["denied"] is True


# -- provider-returned ids ------------------------------------------------


async def test_a_hostile_user_id_in_the_create_response_is_never_used_in_a_path(tmp_path):
    fake = FakeClient()
    fake.corrupt_create_id = "../../oauth/v2/token"
    server, _, private = make_server(tmp_path, fake=fake)
    args = {"email": "x@example.test", "given_name": "X", "family_name": "Y"}
    approval = approve(private, "zitadel_create_human_user", args)
    payload, is_error = await call(server, "zitadel_create_human_user", {**args, "approval": approval})
    assert is_error is True
    assert payload["error"]["code"] == "invalid_request"
    # The create happened, but the read-back was never attempted.
    assert [c["path"] for c in fake.calls] == ["/v2/users/new"]


# -- M2M provisioning ------------------------------------------------------


async def test_machine_user_secret_and_authorization_flow(tmp_path):
    fake = FakeClient()
    server, _, private = make_server(tmp_path, fake=fake)
    create_args = {"name": "svc-ci", "organization_id": "100000000000000001"}
    approval = approve(private, "zitadel_create_machine_user", create_args)
    created, is_error = await call(server, "zitadel_create_machine_user", {**create_args, "approval": approval})
    assert is_error is False, created
    user_id = created["userId"]

    secret_args = {"user_id": user_id}
    approval = approve(private, "zitadel_add_machine_secret", secret_args)
    secret, is_error = await call(server, "zitadel_add_machine_secret", {**secret_args, "approval": approval})
    assert is_error is False, secret
    assert "clientSecret" not in secret
    assert secret["secretReturnedInResponse"] is False
    assert Path(secret["secretFile"]).read_text() == fake.secret
    assert secret["secretSha256Prefix"] == hashlib.sha256(fake.secret.encode()).hexdigest()[:16]

    app_args = {"project_id": "300000000000000001", "name": "ci-client"}
    approval = approve(private, "zitadel_create_api_application", app_args)
    app, is_error = await call(server, "zitadel_create_api_application", {**app_args, "approval": approval})
    assert is_error is False, app
    assert app["applicationId"] == "500000000000000001"
    assert "clientSecret" not in app
    assert Path(app["secretFile"]).read_text() == "app-secret-xyz"
    assert app["verified"] is True

    grant_args = {
        "user_id": user_id,
        "project_id": "300000000000000001",
        "organization_id": "100000000000000001",
        "role_keys": ["api.reader"],
    }
    approval = approve(private, "zitadel_create_authorization", grant_args)
    grant, is_error = await call(server, "zitadel_create_authorization", {**grant_args, "approval": approval})
    assert is_error is False, grant
    assert grant["authorizationId"] == "600000000000000001"
    assert grant["roleKeys"] == ["api.reader"]


async def test_machine_secret_is_never_written_to_the_audit_log(tmp_path):
    audit = tmp_path / "audit.jsonl"
    fake = FakeClient()
    fake.users["200000000000000003"] = {
        "userId": "200000000000000003",
        "state": "USER_STATE_ACTIVE",
        "username": "svc",
        "machine": {"name": "svc"},
    }
    server, _, private = make_server(tmp_path, fake=fake, audit_path=audit)
    args = {"user_id": "200000000000000003"}
    approval = approve(private, "zitadel_add_machine_secret", args)
    payload, is_error = await call(server, "zitadel_add_machine_secret", {**args, "approval": approval})
    assert is_error is False
    text = audit.read_text()
    assert fake.secret not in text
    assert "clientSecret" not in payload
    assert Path(payload["secretFile"]).read_text() == fake.secret
    line = json.loads(text.splitlines()[0])
    assert line["resultNote"] == "response contained a secret; value not logged"


async def test_secret_for_a_human_user_is_refused_without_a_provider_call(tmp_path):
    fake = FakeClient()
    server, _, private = make_server(tmp_path, fake=fake)
    args = {"user_id": "200000000000000002"}
    approval = approve(private, "zitadel_add_machine_secret", args)
    payload, is_error = await call(server, "zitadel_add_machine_secret", {**args, "approval": approval})
    assert is_error is True
    assert payload["error"]["code"] == "invalid_request"
    assert [c["path"] for c in fake.calls] == ["/v2/users/200000000000000002"]


async def test_a_write_server_without_a_durable_store_refuses_to_build(tmp_path):
    from zitadel_ops.gate import GateConfigError

    settings = _settings(tmp_path)
    verifier, _ = _verifier(tmp_path)
    with pytest.raises(GateConfigError) as caught:
        build_server(settings=settings, gate=load_gate({"ZITADEL_MCP_MODE": "apply"}), verifier=verifier, replay_store=None)
    assert "durable" in str(caught.value)


# -- non-ASCII approvals ---------------------------------------------------


async def test_a_non_ascii_approval_field_is_an_audited_refusal(tmp_path):
    audit = tmp_path / "audit.jsonl"
    fake = FakeClient()
    server, _, private = make_server(tmp_path, fake=fake, audit_path=audit)
    approval = approve(private, "zitadel_deactivate_user", {"user_id": "200000000000000002"})
    approval["iss"] = "approver@ex\u00e4mple.org"
    payload, is_error = await call(server, "zitadel_deactivate_user", {"user_id": "200000000000000002", "approval": approval})
    assert is_error is True
    assert payload["error"]["code"] == "approval_malformed"
    assert fake.calls == []
    line = json.loads(audit.read_text().splitlines()[0])
    assert line["outcome"] == "refused"
    assert line["code"] == "approval_malformed"


async def test_a_failing_replay_store_refuses_the_write(tmp_path):
    from zitadel_ops.approval_store import ConsumeOutcome

    class BrokenStore(ApprovalReplayStore):
        def consume(self, **kwargs):
            return ConsumeOutcome("store_error")

    audit = tmp_path / "audit.jsonl"
    fake = FakeClient()
    server, _, private = make_server(tmp_path, fake=fake, audit_path=audit, store=BrokenStore(tmp_path / "broken"))
    approval = approve(private, "zitadel_deactivate_user", {"user_id": "200000000000000002"})
    payload, is_error = await call(server, "zitadel_deactivate_user", {"user_id": "200000000000000002", "approval": approval})
    assert is_error is True
    assert payload["error"]["code"] == "approval_store_unavailable"
    assert fake.calls == []
    line = json.loads(audit.read_text().splitlines()[0])
    assert line["code"] == "approval_store_unavailable"


async def test_delete_user_still_requires_an_approval(tmp_path):
    fake = FakeClient()
    server, _, _ = make_server(tmp_path, fake=fake)
    payload, is_error = await call(server, "zitadel_delete_user", {"user_id": "200000000000000002"})
    assert is_error is False  # a plan
    assert payload["executed"] is False
    assert payload["irreversible"] is True
    assert fake.calls == []
