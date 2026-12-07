"""Agent-directed writes: the explicit opt-in policy, end to end at MCP level.

What these tests establish:

* ``ZITADEL_MCP_MODE=apply`` + ``ZITADEL_MCP_APPROVAL=agent`` serves writes and
  needs no approver key and no replay store;
* an ordinary create executes on the **first** call, with no approval argument,
  and the request that reaches the (fake) provider is the expected contract;
* ``dry_run`` still produces a plan, and a supplied ``approval`` is refused
  rather than silently ignored;
* read mode is unchanged: the write tool is not advertised and cannot be called;
* argument validation still happens before the provider is contacted;
* signed mode remains the default for ``apply`` and still refuses an unsigned
  write;
* secret-returning writes are absent without a sink and, with one, deliver the
  value to a file and never to the MCP response, the audit log or the log.

The provider is the recording fake from ``test_server``; no socket is opened.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from zitadel_ops.approval_store import ApprovalReplayStore
from zitadel_ops.gate import GateConfigError, load_gate
from zitadel_ops.secret_delivery import SecretDeliverySeam
from zitadel_ops.secret_sink import SecretSink
from zitadel_ops.server import AuditSink, build_server
from zitadel_ops.settings import ZitadelSettings, build_key_material

from fake_zitadel import make_key_pair
from test_server import FakeClient, ORIGIN, SERVICE_USER, call, list_tools

SECRET_TOOLS = {
    "zitadel_add_machine_secret",
    "zitadel_create_machine_key",
    "zitadel_create_personal_access_token",
    "zitadel_create_api_application",
    "zitadel_create_oidc_application",
    "zitadel_generate_application_secret",
}


def _fault_at(step: str, code: int = 28):
    def fault(point: str, _name: str) -> None:
        if point == step:
            raise OSError(code, os.strerror(code))

    return fault


def _settings(
    tmp_path: Path,
    *,
    sink: bool = True,
    destination: bool = False,
    replace: bool = False,
) -> ZitadelSettings:
    """Settings with a legacy sink, a named destination, both, or neither.

    ``destination=True`` declares one named destination (``app``); with
    ``sink=False`` that is the only delivery mechanism, which is the shape a
    consumer-facing deployment uses. ``replace=True`` pre-creates the
    destination file so the no-replacement rule can be exercised.
    """
    private_pem, _ = make_key_pair(2048)
    sink_dir = tmp_path / "secrets"
    sink_dir.mkdir(mode=0o700, exist_ok=True, parents=True)
    seam = None
    default = None
    if destination:
        dest_dir = tmp_path / "dest"
        dest_dir.mkdir(mode=0o700, exist_ok=True)
        target = dest_dir / "app-client.secret"
        if replace:
            target.write_text("an-earlier-credential")
            target.chmod(0o600)
        seam = SecretDeliverySeam.load(f"app={target}")
        default = "app"
    return ZitadelSettings(
        base_url=ORIGIN,
        user_id=SERVICE_USER,
        private_key_file=str(tmp_path / "k"),
        key_id="42",
        key=build_key_material(user_id=SERVICE_USER, key_id="42", pem=private_pem),
        secret_sink=SecretSink.load(str(sink_dir)) if sink else None,
        secret_destinations=seam,
        secret_default_destination=default,
    )


def _agent_server(
    tmp_path: Path,
    *,
    fake: FakeClient | None = None,
    audit: Path | None = None,
    sink: bool = True,
    destination: bool = False,
    replace: bool = False,
):
    client = fake or FakeClient()
    settings = _settings(tmp_path, sink=sink, destination=destination, replace=replace)
    client._settings = settings
    server = build_server(
        settings=settings,
        gate=load_gate({"ZITADEL_MCP_MODE": "apply", "ZITADEL_MCP_APPROVAL": "agent"}),
        verifier=None,
        replay_store=None,
        client_factory=lambda _settings: client,
        audit=AuditSink(str(audit) if audit else None),
    )
    return server, client, settings


# -- the policy is real and explicit ---------------------------------------


def test_agent_policy_needs_no_approver_key_and_no_replay_store(tmp_path):
    server, _, _ = _agent_server(tmp_path)
    assert server is not None


def test_agent_policy_with_a_verifier_is_refused_as_ambiguous(tmp_path):
    from zitadel_ops.approval import ApprovalVerifier

    settings = _settings(tmp_path)
    verifier = ApprovalVerifier(
        scheme="ed25519", issuer="approver@example.org", public_key_pem=b"not-a-key"
    )
    with pytest.raises(GateConfigError) as caught:
        build_server(
            settings=settings,
            gate=load_gate({"ZITADEL_MCP_MODE": "apply", "ZITADEL_MCP_APPROVAL": "agent"}),
            verifier=verifier,
            replay_store=None,
        )
    assert "agent" in str(caught.value)


async def test_agent_mode_advertises_the_writes(tmp_path):
    server, _, _ = _agent_server(tmp_path)
    tools = await list_tools(server)
    assert {"zitadel_create_human_user", "zitadel_deactivate_user", "zitadel_delete_user"} <= set(tools)
    assert "IRREVERSIBLE" in tools["zitadel_delete_user"].description
    assert "agent-directed" in tools["zitadel_create_human_user"].description


# -- first call executes ----------------------------------------------------


async def test_first_call_creates_the_user_with_no_approval(tmp_path):
    fake = FakeClient()
    server, _, _ = _agent_server(tmp_path, fake=fake)
    args = {
        "email": "agent@example.test",
        "given_name": "Agent",
        "family_name": "Written",
        "organization_id": "100000000000000001",
    }
    payload, is_error = await call(server, "zitadel_create_human_user", args)
    assert is_error is False, payload
    assert payload["userId"] == "200000000000000009"
    paths = [c["path"] for c in fake.calls]
    assert paths == ["/v2/users/new", "/v2/users/200000000000000009"], (
        "one create and one read-back, on the first call"
    )
    body = fake.calls[0]["body"]
    assert body["human"]["profile"] == {"givenName": "Agent", "familyName": "Written"}
    assert body["human"]["email"] == {"email": "agent@example.test", "sendCode": {}}
    assert body["organizationId"] == "100000000000000001"


async def test_first_call_deactivates_and_reports_before_and_after(tmp_path):
    fake = FakeClient()
    server, _, _ = _agent_server(tmp_path, fake=fake)
    payload, is_error = await call(server, "zitadel_deactivate_user", {"user_id": "200000000000000002"})
    assert is_error is False, payload
    assert (payload["stateBefore"], payload["stateAfter"], payload["verified"]) == (
        "USER_STATE_ACTIVE",
        "USER_STATE_INACTIVE",
        True,
    )
    assert fake.users["200000000000000002"]["state"] == "USER_STATE_INACTIVE"


async def test_delete_user_executes_on_the_first_call_and_is_verified(tmp_path):
    fake = FakeClient()
    fake.delete_readback = "404"
    server, _, _ = _agent_server(tmp_path, fake=fake)
    payload, is_error = await call(server, "zitadel_delete_user", {"user_id": "200000000000000002"})
    assert is_error is False, payload
    assert payload["deleted"] is True
    assert payload["verified"] is True
    assert payload["stateAfter"] == "not_found"
    assert len([c for c in fake.calls if c["method"] == "DELETE"]) == 1


async def test_dry_run_still_returns_a_plan_and_sends_nothing(tmp_path):
    fake = FakeClient()
    server, _, _ = _agent_server(tmp_path, fake=fake)
    payload, is_error = await call(
        server, "zitadel_create_human_user",
        {"email": "plan@example.test", "given_name": "P", "family_name": "L", "dry_run": True},
    )
    assert is_error is False
    assert payload["executed"] is False
    assert payload["approvalPolicy"] == "agent"
    assert "dry_run" in payload["note"]
    assert "no signature" in payload["howToApprove"]
    assert fake.calls == []


async def test_a_supplied_approval_is_refused_in_agent_mode(tmp_path):
    fake = FakeClient()
    server, _, _ = _agent_server(tmp_path, fake=fake)
    payload, is_error = await call(
        server, "zitadel_deactivate_user",
        {"user_id": "200000000000000002", "approval": {"anything": 1}},
    )
    assert is_error is True
    assert payload["error"]["code"] == "not_applicable"
    assert fake.calls == []


async def test_invalid_arguments_are_still_refused_before_the_provider(tmp_path):
    fake = FakeClient()
    server, _, _ = _agent_server(tmp_path, fake=fake)
    payload, is_error = await call(server, "zitadel_deactivate_user", {"user_id": "../../oauth"})
    assert is_error is True
    assert payload["error"]["code"] == "invalid_request"
    assert payload["error"]["field"] == "user_id"
    assert fake.calls == []


async def test_agent_write_is_audited_with_the_policy_and_no_issuer(tmp_path):
    audit = tmp_path / "audit.jsonl"
    fake = FakeClient()
    server, _, _ = _agent_server(tmp_path, fake=fake, audit=audit)
    await call(server, "zitadel_deactivate_user", {"user_id": "200000000000000002"})
    line = json.loads(audit.read_text().splitlines()[0])
    assert line["outcome"] == "ok"
    assert line["approvalPolicy"] == "agent"
    assert line["approvalIssuer"] is None
    assert line["digest"]


# -- read mode is unchanged -------------------------------------------------


async def test_read_mode_still_refuses_the_write_tool(tmp_path):
    fake = FakeClient()
    settings = _settings(tmp_path)
    server = build_server(
        settings=settings,
        gate=load_gate({}),
        verifier=None,
        client_factory=lambda _settings: fake,
    )
    tools = await list_tools(server)
    assert "zitadel_create_human_user" not in tools
    assert "zitadel_delete_user" not in tools
    with pytest.raises(ToolError):
        await server.call_tool("zitadel_create_human_user", {"email": "x@example.test", "given_name": "X", "family_name": "Y"})
    assert fake.calls == []


# -- signed mode retained ---------------------------------------------------


def test_apply_still_defaults_to_signed_and_still_needs_a_verifier(tmp_path):
    gate = load_gate({"ZITADEL_MCP_MODE": "apply"})
    assert gate.approval == "signed" and gate.requires_signed_approval is True
    with pytest.raises(GateConfigError):
        build_server(settings=_settings(tmp_path), gate=gate, verifier=None, replay_store=None)


async def test_signed_mode_still_refuses_an_unsigned_write(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    from zitadel_ops.approval import ApprovalVerifier

    key = ed25519.Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    verifier = ApprovalVerifier(scheme="ed25519", issuer="approver@example.org", public_key_pem=public)
    fake = FakeClient()
    settings = _settings(tmp_path)
    fake._settings = settings
    server = build_server(
        settings=settings,
        gate=load_gate({"ZITADEL_MCP_MODE": "apply", "ZITADEL_MCP_APPROVAL": "signed"}),
        verifier=verifier,
        replay_store=ApprovalReplayStore(tmp_path / "replay"),
        client_factory=lambda _settings: fake,
    )
    payload, is_error = await call(server, "zitadel_deactivate_user", {"user_id": "200000000000000002"})
    assert is_error is False
    assert payload["executed"] is False
    assert payload["approvalPolicy"] == "signed"
    assert fake.calls == []


@pytest.mark.parametrize("value", ["true", "false", "1", 0, 1, [], {}, "yes"])
async def test_a_non_boolean_dry_run_is_refused_before_dispatch(tmp_path, value):
    """``dry_run`` is a control flag; anything but a bool is refused, never coerced.

    The tool schema types every parameter ``Any`` so the SDK does not coerce, so
    a string ``"true"`` would otherwise arrive verbatim and could be read as
    "execute". It must be refused before canonicalisation and before dispatch,
    and it must not reach the provider.
    """
    fake = FakeClient()
    server, _, _ = _agent_server(tmp_path, fake=fake)
    payload, is_error = await call(
        server, "zitadel_create_human_user",
        {"email": "strict@example.test", "given_name": "S", "family_name": "T", "dry_run": value},
    )
    assert is_error is True, payload
    assert payload["error"]["code"] == "invalid_request"
    assert payload["error"]["field"] == "dry_run"
    assert fake.calls == [], "a malformed dry_run must never reach ZITADEL"
    assert "nothing was sent" in payload["error"]["message"].lower()


@pytest.mark.parametrize("value", [True, False])
async def test_a_boolean_dry_run_is_honoured(tmp_path, value):
    fake = FakeClient()
    server, _, _ = _agent_server(tmp_path, fake=fake)
    payload, is_error = await call(
        server, "zitadel_create_human_user",
        {"email": "strict-bool@example.test", "given_name": "S", "family_name": "T", "dry_run": value},
    )
    assert is_error is False, payload
    if value:
        assert payload["executed"] is False
        assert fake.calls == []
    else:
        assert payload["userId"]
        assert fake.calls


async def test_a_malformed_approval_object_is_refused(tmp_path):
    fake = FakeClient()
    server, _, _ = _agent_server(tmp_path, fake=fake)
    payload, is_error = await call(
        server, "zitadel_create_human_user",
        {
            "email": "approval@example.test",
            "given_name": "A",
            "family_name": "P",
            "approval": "signed-by-me-honest",
        },
    )
    assert is_error is True
    assert payload["error"]["code"] == "invalid_request"
    assert payload["error"]["field"] == "approval"
    assert fake.calls == []


async def test_capabilities_with_a_sink_describe_this_server_not_the_environment(tmp_path, monkeypatch):
    """The report follows the running GateConfig, even with no env vars set."""
    monkeypatch.delenv("ZITADEL_MCP_MODE", raising=False)
    monkeypatch.delenv("ZITADEL_MCP_APPROVAL", raising=False)
    fake = FakeClient()
    server, _, _ = _agent_server(tmp_path, fake=fake)
    payload, is_error = await call(server, "zitadel_list_capabilities", {})
    assert is_error is False, payload
    assert payload["mode"] == "apply"
    assert payload["approvalMechanism"] == "agent"
    assert payload["writesAdvertised"] is True
    assert payload["secretSink"]["configured"] is True
    assert payload["disabledTools"] == {}
    assert set(payload["secretReturningWrites"]) == SECRET_TOOLS


async def test_read_mode_capabilities_report_read_mode_from_the_server(tmp_path, monkeypatch):
    monkeypatch.delenv("ZITADEL_MCP_MODE", raising=False)
    fake = FakeClient()
    settings = _settings(tmp_path)
    server = build_server(
        settings=settings,
        gate=load_gate({}),
        verifier=None,
        client_factory=lambda _settings: fake,
    )
    payload, is_error = await call(server, "zitadel_list_capabilities", {})
    assert is_error is False, payload
    assert payload["mode"] == "read"
    assert payload["approvalMechanism"] == "none"
    assert payload["writesAdvertised"] is False
    assert "zitadel_create_human_user" in payload["disabledTools"]


# -- secrets ----------------------------------------------------------------


async def test_secret_tools_are_absent_without_a_sink(tmp_path):
    fake = FakeClient()
    settings = _settings(tmp_path, sink=False)
    fake._settings = settings
    server = build_server(
        settings=settings,
        gate=load_gate({"ZITADEL_MCP_MODE": "apply", "ZITADEL_MCP_APPROVAL": "agent"}),
        verifier=None,
        client_factory=lambda _settings: fake,
    )
    tools = await list_tools(server)
    assert not SECRET_TOOLS & set(tools)
    assert "zitadel_create_machine_user" in tools
    with pytest.raises(ToolError):
        await server.call_tool("zitadel_add_machine_secret", {"user_id": "200000000000000010"})
    assert fake.calls == []


async def test_capabilities_report_the_configured_destinations(tmp_path):
    """A caller must be able to discover the names it may pass as ``destination``
    without guessing, and must see that the server claims no consumer read."""
    server, _, _ = _agent_server(tmp_path, sink=False, destination=True)
    payload, is_error = await call(server, "zitadel_list_capabilities", {})
    assert is_error is False, payload
    delivery = payload["secretDelivery"]
    assert delivery["deliveryMechanism"] == "named-file"
    assert delivery["defaultDestination"] == "app"
    assert [entry["name"] for entry in delivery["destinations"]] == ["app"]
    assert delivery["destinations"][0]["path"].endswith("app-client.secret")
    assert delivery["consumerAcknowledged"] is False
    assert "secret_delivery_failed" not in json.dumps(delivery)


async def test_capabilities_explain_the_disabled_secret_tools(tmp_path, monkeypatch):
    monkeypatch.setenv("ZITADEL_MCP_MODE", "apply")
    monkeypatch.setenv("ZITADEL_MCP_APPROVAL", "agent")
    fake = FakeClient()
    settings = _settings(tmp_path, sink=False)
    fake._settings = settings
    server = build_server(
        settings=settings,
        gate=load_gate({"ZITADEL_MCP_MODE": "apply", "ZITADEL_MCP_APPROVAL": "agent"}),
        verifier=None,
        client_factory=lambda _settings: fake,
    )
    payload, is_error = await call(server, "zitadel_list_capabilities", {})
    assert is_error is False
    assert payload["approvalMechanism"] == "agent"
    assert payload["secretSink"]["configured"] is False
    assert set(payload["disabledTools"]) == SECRET_TOOLS
    assert all("ZITADEL_MCP_SECRET_SINK_DIR" in reason for reason in payload["disabledTools"].values())


async def test_machine_secret_is_delivered_to_the_sink_and_not_the_response(tmp_path):
    audit = tmp_path / "audit.jsonl"
    fake = FakeClient()
    server, _, _ = _agent_server(tmp_path, fake=fake, audit=audit)

    created, is_error = await call(server, "zitadel_create_machine_user", {"name": "svc-agent"})
    assert is_error is False, created
    user_id = created["userId"]

    payload, is_error = await call(server, "zitadel_add_machine_secret", {"user_id": user_id})
    assert is_error is False, payload
    assert "clientSecret" not in payload
    assert payload["secretReturnedInResponse"] is False
    path = Path(payload["secretFile"])
    assert path.read_text() == fake.secret
    assert payload["secretSha256Prefix"] == hashlib.sha256(fake.secret.encode()).hexdigest()[:16]
    assert path.stat().st_mode & 0o777 == 0o600

    text = json.dumps(payload)
    assert fake.secret not in text
    assert fake.secret not in audit.read_text()
    line = json.loads(audit.read_text().splitlines()[-1])
    assert line["resultNote"] == "response contained a secret; value not logged"


async def test_a_storage_oserror_after_a_provider_write_is_truthful_and_leaks_nothing(tmp_path, monkeypatch):
    """Fake provider issues a secret, the sink's fsync raises a real OSError.

    End to end through the MCP tool: the provider write DID happen, so the
    result must be ``secret_delivery_failed`` with ``providerWriteMayHaveOccurred:
    true`` (and the effect flag the sink measured) — not success, not "nothing
    happened" — and the value must not appear in the result, the audit log or
    the log.
    """
    import logging

    from zitadel_ops.secret_sink import SecretSink

    audit = tmp_path / "audit.jsonl"
    fake = FakeClient()
    settings = _settings(tmp_path)
    real_sink = settings.secret_sink
    assert real_sink is not None
    # os.write is the system call that carries the bytes: injecting there means
    # the failure is reached with the directory descriptor already open and
    # fsync never reached, exactly like a write(2) that fails after the kernel
    # accepted part of the buffer. Nothing else is faked.
    object.__setattr__(
        settings,
        "secret_sink",
        SecretSink(directory=real_sink.directory, fault=_fault_at("write")),
    )
    fake._settings = settings
    server = build_server(
        settings=settings,
        gate=load_gate({"ZITADEL_MCP_MODE": "apply", "ZITADEL_MCP_APPROVAL": "agent"}),
        verifier=None,
        client_factory=lambda _settings: fake,
        audit=AuditSink(str(audit)),
    )
    created, is_error = await call(server, "zitadel_create_machine_user", {"name": "svc-fault"})
    assert is_error is False, created
    user_id = created["userId"]

    records: list[str] = []

    class Capture(logging.Handler):
        def emit(self, record):
            records.append(record.getMessage())

    handler = Capture()
    logging.getLogger("zitadel_ops").addHandler(handler)
    try:
        payload, is_error = await call(server, "zitadel_add_machine_secret", {"user_id": user_id})
    finally:
        logging.getLogger("zitadel_ops").removeHandler(handler)

    assert is_error is True, payload
    error = payload["error"]
    assert error["code"] == "secret_delivery_failed"
    assert error["providerWriteMayHaveOccurred"] is True
    # The write failed before any byte was accepted, so the sink can state it is
    # not on disk; the provider-side write still happened and is reported.
    assert error["secretMayReachStorage"] is False
    assert "no secret bytes were written" in error["message"]
    secret = fake.secret
    assert secret not in json.dumps(payload)
    assert secret not in audit.read_text()
    assert not any(secret in line for line in records)
    assert list((tmp_path / "secrets").iterdir()) == [], "the unconfirmed file is removed"

    # The provider POST happened exactly once: the server does not silently retry.
    posts = [c for c in fake.calls if c["method"] == "POST" and c["path"].endswith("/secret")]
    assert len(posts) == 1
    line = json.loads(audit.read_text().splitlines()[-1])
    assert line["outcome"] == "secret_delivery_failed"


async def test_a_create_file_failure_is_reported_without_claiming_a_write(tmp_path):
    """If the sink cannot even create the file, the provider still acted: say that."""
    fake = FakeClient()
    server, _, settings = _agent_server(tmp_path, fake=fake)
    created, _ = await call(server, "zitadel_create_machine_user", {"name": "svc-nofile"})
    user_id = created["userId"]
    # A sink whose file creation always fails (real OSError from os.open is
    # injected at the create step; nothing partial can exist afterwards).
    from zitadel_ops.secret_sink import SecretSink

    def refuse(point, _name):
        if point == "open-file":
            raise OSError(13, "Permission denied")

    real_sink = settings.secret_sink
    assert real_sink is not None
    object.__setattr__(
        settings, "secret_sink", SecretSink(directory=real_sink.directory, fault=refuse)
    )
    payload, is_error = await call(server, "zitadel_add_machine_secret", {"user_id": user_id})
    assert is_error is True
    assert payload["error"]["code"] == "secret_delivery_failed"
    assert payload["error"]["providerWriteMayHaveOccurred"] is True
    assert payload["error"]["secretMayReachStorage"] is False
    assert fake.secret not in json.dumps(payload)


async def test_secret_write_failure_rethrow_keeps_the_effect_flag(tmp_path, monkeypatch):
    """Bytes written, fsync failed, and the operation re-raises.

    The rethrow in each operation must carry ``effect_possible`` from the sink.
    If it dropped it, the tool would say ``secretMayReachStorage: false`` for a
    value that may be on disk — the one wrong answer. The sink hook raises after
    the bytes were written (the credible post-write fault); the operation's own
    wrapper then re-raises, and the result must still show ``true``.
    """
    fake = FakeClient()
    settings = _settings(tmp_path)
    real_sink = settings.secret_sink
    assert real_sink is not None
    object.__setattr__(
        settings,
        "secret_sink",
        SecretSink(directory=real_sink.directory, fault=_fault_at("fsync")),
    )
    fake._settings = settings
    server = build_server(
        settings=settings,
        gate=load_gate({"ZITADEL_MCP_MODE": "apply", "ZITADEL_MCP_APPROVAL": "agent"}),
        verifier=None,
        client_factory=lambda _settings: fake,
    )
    created, is_error = await call(server, "zitadel_create_machine_user", {"name": "svc-fsync"})
    assert is_error is False, created
    payload, is_error = await call(
        server, "zitadel_add_machine_secret", {"user_id": created["userId"]}
    )
    assert is_error is True, payload
    error = payload["error"]
    assert error["code"] == "secret_delivery_failed"
    assert error["secretMayReachStorage"] is True, "the rethrow dropped the sink's verdict"
    assert "may have reached the storage device" in error["message"]
    assert fake.secret not in json.dumps(payload)


async def test_application_secret_is_delivered_before_the_readback_even_if_it_raises(tmp_path):
    """The only copy of the secret must not depend on a later provider read.

    ``CreateApplication`` returns the client secret once. The read-back is an
    extra round trip; if it raises unexpectedly, the result must still say the
    application exists and the secret is in the sink — and must carry no
    exception text.
    """
    fake = FakeClient()
    sentinel = "READBACK-LEAK-SENTINEL-77ab"
    original = fake.connect

    def connect(service, method, body, **kwargs):
        if method == "CreateApplication":
            return original(service, method, body, **kwargs)
        raise RuntimeError(f"upstream said: clientSecret={sentinel}")

    fake.connect = connect  # type: ignore[assignment]
    server, _, _ = _agent_server(tmp_path, fake=fake, sink=False, destination=True)
    payload, is_error = await call(
        server, "zitadel_create_api_application",
        {"project_id": "300000000000000001", "name": "verified-later"},
    )
    assert is_error is False, payload
    assert payload["verified"] is False
    assert "unexpectedly" in payload["verification"]
    assert sentinel not in json.dumps(payload)
    assert payload["destination"] == "app"
    assert (tmp_path / "dest" / "app-client.secret").read_text() == "app-secret-xyz"


async def test_application_secret_survives_a_provider_error_in_the_readback(tmp_path):
    """A 5xx on GetApplication must not lose the secret either."""
    from zitadel_ops.client import ZitadelAPIError

    fake = FakeClient()
    original = fake.connect

    def connect(service, method, body, **kwargs):
        if method == "CreateApplication":
            return original(service, method, body, **kwargs)
        raise ZitadelAPIError(503, operation="GetApplication", code="unavailable", message="try later")

    fake.connect = connect  # type: ignore[assignment]
    server, _, _ = _agent_server(tmp_path, fake=fake, sink=False, destination=True)
    payload, is_error = await call(
        server, "zitadel_create_api_application",
        {"project_id": "300000000000000001", "name": "later"},
    )
    assert is_error is False, payload
    assert payload["verified"] is False
    assert (tmp_path / "dest" / "app-client.secret").read_text() == "app-secret-xyz"
    assert "clientSecret" not in payload


async def test_application_secret_is_delivered_to_the_named_destination(tmp_path):
    """The consumer's fixed path is written; no new sink file is created."""
    fake = FakeClient()
    server, _, _ = _agent_server(tmp_path, fake=fake, sink=False, destination=True)
    assert list((tmp_path / "secrets").iterdir()) == [], "the sink is not configured"
    payload, is_error = await call(
        server, "zitadel_create_api_application",
        {"project_id": "300000000000000001", "name": "agent-client"},
    )
    assert is_error is False, payload
    assert payload["applicationId"] == "500000000000000001"
    assert "clientSecret" not in payload
    target = tmp_path / "dest" / "app-client.secret"
    assert target.read_text() == "app-secret-xyz"
    assert target.stat().st_mode & 0o777 == 0o600
    assert payload["destination"] == "app"
    assert payload["destinationPath"] == str(target)
    assert payload["outcome"] == "delivered"
    assert payload["effect"] == "created"
    assert payload["secretFile"] == str(target)
    assert payload["consumerAcknowledged"] is False
    assert not [p for p in (tmp_path / "dest").iterdir() if p.name.endswith(".tmp")]

    rotated, is_error = await call(
        server, "zitadel_generate_application_secret",
        {"application_id": "500000000000000001", "project_id": "300000000000000001"},
    )
    assert is_error is True, rotated
    # The destination now holds a credential, so replacing it is opt-in: ZITADEL
    # must not have been asked to rotate before the caller decides.
    assert rotated["error"]["code"] == "destination_exists"
    assert rotated["error"]["providerCallMade"] is False
    assert target.read_text() == "app-secret-xyz"

    rotated, is_error = await call(
        server, "zitadel_generate_application_secret",
        {
            "application_id": "500000000000000001",
            "project_id": "300000000000000001",
            "replace": True,
        },
    )
    assert is_error is False, rotated
    assert "clientSecret" not in rotated
    assert rotated["replaced"] is True
    assert target.read_text() == "app-secret-rotated"


async def test_a_configured_default_destination_is_preferred_over_the_sink(tmp_path):
    """With a sink *and* a named default, the resolved target is the destination."""
    server, _, _ = _agent_server(tmp_path, sink=True, destination=True)
    # A named default is configured, so the default wins over the sink.
    payload, is_error = await call(
        server, "zitadel_create_api_application",
        {"project_id": "300000000000000001", "name": "both"},
    )
    assert is_error is False, payload
    assert payload["destination"] == "app"
    assert (tmp_path / "dest" / "app-client.secret").read_text() == "app-secret-xyz"
    assert list((tmp_path / "secrets").iterdir()) == []
