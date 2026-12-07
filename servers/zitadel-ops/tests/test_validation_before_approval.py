"""Validation happens on the canonical value, before plan, sign or nonce.

The failure this pins down: ``check_arguments`` ran on the *raw* arguments, so
a required value of ``"   "`` was not empty when checked and only became empty
(and refused) after normalisation — after the plan was printed. Worse, the
handler's own value rules (numeric ids, real booleans, the role-key charset)
ran at execution, *after* the approval nonce was consumed: a typo refused by
the handler spent an approval and did so only when repeated through the gate.

Every case below asserts the same three things:

* the refusal is reported as ``invalid_request`` / ``missing_argument`` with
  no provider call;
* the approval nonce is **still usable** (nothing was consumed);
* the signer refuses the same arguments, so an approval for them is never
  minted in the first place.

Unicode whitespace is the other edge: canonicalisation trims ASCII whitespace
only, because a no-break or ideographic space is *content* in a name.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from zitadel_ops.arguments import ArgumentError, normalize, role_keys, trim, validate
from zitadel_ops.approval import canonical_digest, new_nonce
from zitadel_ops.approval_store import ApprovalReplayStore
from zitadel_ops.approve_cli import main as signer_main
from zitadel_ops.gate import load_gate
from zitadel_ops.operations import REGISTRY, OperationError, normalize_arguments, validate_arguments
from zitadel_ops.server import AuditSink, build_server
from zitadel_ops.secret_sink import SecretSink
from zitadel_ops.settings import ZitadelSettings, build_key_material

from fake_zitadel import make_key_pair

ISSUER = "approver@example.org"
ORIGIN = "https://idp.example.org"
SERVICE_USER = "200000000000000001"
HUMAN_USER = "200000000000000002"
MACHINE_USER = "200000000000000003"

REGISTRY_BY_NAME = {op.name: op for op in REGISTRY}

#: Whitespace Python's ``str.strip`` removes that is *not* ASCII whitespace and
#: therefore must survive canonicalisation inside a name.
UNICODE_SPACES = ["\u00a0", "\u1680", "\u2007", "\u202f", "\u205f", "\u3000", "\u2003"]


class RecordingClient:
    def __init__(self) -> None:
        self.calls: list[dict] = []
        self._settings = ZitadelSettings(
            base_url=ORIGIN, user_id=SERVICE_USER, private_key_file="/dev/null", key_id="42"
        )

    def request(self, method, path, *, params=None, json_body=None, operation, idempotent=True):
        self.calls.append({"method": method, "path": path, "body": json_body})
        return {"id": "600000000000000002", "user": {"userId": HUMAN_USER, "state": "USER_STATE_ACTIVE"}}

    def connect(self, service, method, body, *, operation, idempotent=True):
        self.calls.append({"method": "POST", "path": f"/{service}/{method}", "body": body})
        return {"id": "600000000000000001"}


def _sink(tmp_path: Path) -> Path:
    directory = tmp_path / "secrets"
    directory.mkdir(mode=0o700, exist_ok=True, parents=True)
    return directory


def _settings(sink_dir: Path | None = None) -> ZitadelSettings:
    private_pem, _ = make_key_pair(2048)
    return ZitadelSettings(
        base_url=ORIGIN,
        user_id=SERVICE_USER,
        private_key_file="/dev/null",
        key_id="42",
        key=build_key_material(user_id=SERVICE_USER, key_id="42", pem=private_pem),
        # The secret-returning tools are advertised only with a sink; these
        # suites reason about the full write set.
        secret_sink=SecretSink.load(str(sink_dir)) if sink_dir else None,
    )


def _server(tmp_path: Path, *, audit: Path | None = None):
    import base64
    import time

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    from zitadel_ops.approval import ApprovalVerifier

    key = ed25519.Ed25519PrivateKey.generate()
    private = tmp_path / "approver.key"
    private.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    verifier = ApprovalVerifier(scheme="ed25519", issuer=ISSUER, public_key_pem=public)
    client = RecordingClient()
    settings = _settings(_sink(tmp_path))
    client._settings = settings
    server = build_server(
        settings=settings,
        gate=load_gate({"ZITADEL_MCP_MODE": "apply"}),
        verifier=verifier,
        replay_store=ApprovalReplayStore(tmp_path / "replay"),
        client_factory=lambda _settings: client,
        audit=AuditSink(str(audit) if audit else None),
    )

    def sign(operation: str, arguments: dict, *, nonce: str) -> dict:
        """Sign ``arguments`` exactly as given, with a caller-chosen nonce."""
        issued = int(time.time())
        body = {
            "typ": "zitadel-ops-approval/v1/ed25519",
            "iss": ISSUER,
            "origin": ORIGIN,
            "digest": canonical_digest(operation, arguments),
            "nonce": nonce,
            "iat": issued,
            "exp": issued + 600,
        }
        message = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        body.pop("typ")
        return {
            **body,
            "signature": base64.urlsafe_b64encode(key.sign(message)).rstrip(b"=").decode(),
        }

    return server, client, sign


async def _call(server, name: str, arguments: dict) -> tuple[dict, bool]:
    """Call a tool; for an error result decode the JSON text body.

    The SDK drops ``structured_content`` from error results, so the error body
    (``code``, ``message``, ``field``, ``missing``) is only available as the
    text content a client actually receives.
    """
    from mcp.types import CallToolResult

    result = await server.call_tool(name, arguments)
    if isinstance(result, CallToolResult):
        if result.is_error:
            return json.loads(getattr(result.content[0], "text", "{}")), True
        return result.structured_content or {}, False
    return result[0] if isinstance(result, tuple) else (result or {}), False


# -- whitespace-only is honoured as empty, after normalisation -------------


async def test_a_whitespace_only_required_argument_is_never_planned(tmp_path):
    server, client, _ = _server(tmp_path)
    for blank in ("   ", "\t", " \t "):
        payload, is_error = await _call(
            server,
            "zitadel_create_machine_user",
            {"name": blank},
        )
        assert is_error is True, (blank, payload)
        # Refused during canonicalisation: a required value that is empty once
        # its padding is gone is an invalid argument, never a planned one.
        assert payload["error"]["code"] == "invalid_request"
        assert payload["error"]["field"] == "name"
        assert "whitespace-only" in payload["error"]["message"]
    # Padding that includes a newline is refused as a line break (a newline can
    # split a plan), not merely trimmed down to nothing.
    payload, is_error = await _call(server, "zitadel_create_machine_user", {"name": " \n "})
    assert is_error is True and payload["error"]["field"] == "name"
    assert "U+000A" in payload["error"]["message"]
    # A required value of plain "" is a *missing* argument, not an invalid one;
    # both are refused and neither reaches a plan.
    payload, is_error = await _call(server, "zitadel_create_machine_user", {"name": ""})
    assert is_error is True and payload["error"]["code"] == "missing_argument"
    assert payload["error"]["missing"] == ["name"]
    assert client.calls == []


async def test_a_whitespace_only_optional_argument_is_refused_not_dropped():
    # Dropping it would print a plan for a call the operator did not write.
    with pytest.raises(ArgumentError) as caught:
        normalize("zitadel_create_machine_user", {"name": "svc", "description": "   "})
    assert caught.value.field == "description"
    assert "whitespace-only" in str(caught.value)


# -- Unicode whitespace is content -----------------------------------------


@pytest.mark.parametrize("space", UNICODE_SPACES)
def test_unicode_whitespace_inside_a_name_is_preserved(space):
    name = f"Ada{space}Lovelace"
    canonical = normalize("zitadel_create_human_user", {"given_name": name, "family_name": "Lovelace"})
    assert canonical["given_name"] == name
    # …and it is a different value from the ASCII form, so the digest differs.
    assert canonical_digest("op", canonical) != canonical_digest(
        "op", {"given_name": "Ada Lovelace", "family_name": "Lovelace"}
    )


@pytest.mark.parametrize("space", UNICODE_SPACES)
def test_unicode_whitespace_is_not_trimmed_from_the_edges(space):
    # It is not trimmed, so nothing is silently removed: the value is kept.
    assert normalize("op", {"given_name": f"{space}Ada{space}"})["given_name"] == f"{space}Ada{space}"


async def test_a_name_padded_with_unicode_space_is_planned_verbatim(tmp_path):
    server, client, _ = _server(tmp_path)
    name = "\u3000山田\u3000"  # ideographic padding is part of the name as typed
    plan, is_error = await _call(server, "zitadel_create_machine_user", {"name": name})
    assert is_error is False, plan
    assert plan["arguments"]["name"] == name
    assert plan["digest"] == canonical_digest("zitadel_create_machine_user", {"name": name})
    assert client.calls == []


def test_ascii_whitespace_is_still_trimmed_for_identifiers_and_lists():
    canonical = normalize(
        "zitadel_create_authorization",
        {"user_id": " 1\t", "role_keys": " a ,\u00a0b "},
    )
    assert canonical["user_id"] == "1"
    # U+00A0 between items is not a separator and not trimmed: "a" and "\u00a0b"
    # — the second is refused by the role-key charset rather than guessed at.
    with pytest.raises(ArgumentError):
        role_keys(canonical["role_keys"])
    assert trim("\u00a0x ") == "\u00a0x"


def test_unicode_whitespace_keeps_a_padded_id_invalid_instead_of_trimming_it_to_valid():
    """``str.strip`` would turn ``"\\u00a0 42"`` into a valid id; nothing should."""
    with pytest.raises(OperationError):
        validate_arguments(
            REGISTRY_BY_NAME["zitadel_deactivate_user"], {"user_id": "\u00a042"}
        )


# -- control characters and line breaks ------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "Ada\nLovelace",
        "Ada\rLovelace",
        "Ada\r\nLovelace",
        "Ada\tLovelace",  # a tab *inside* a value, not padding
        "Ada\x85Lovelace",  # U+0085 NEXT LINE
        "Ada\u2028Lovelace",  # U+2028 LINE SEPARATOR
        "Ada\u2029Lovelace",  # U+2029 PARAGRAPH SEPARATOR
        "Ada\x0bLovelace",
        "Ada\x00",
        "Ada\x7f",
        "Ada\ufeffLovelace",
    ],
)
def test_line_breaks_and_controls_are_refused_everywhere(text):
    for operation, arguments in (
        ("zitadel_create_machine_user", {"name": text}),
        ("zitadel_update_human_profile", {"user_id": "1", "given_name": text}),
        ("zitadel_create_authorization", {"role_keys": [text]}),
    ):
        with pytest.raises(ArgumentError) as caught:
            normalize(operation, arguments)
        assert "control characters or line breaks" in str(caught.value), (operation, text)


async def test_a_line_break_never_reaches_a_plan(tmp_path):
    server, client, _ = _server(tmp_path)
    payload, is_error = await _call(
        server, "zitadel_create_machine_user", {"name": "svc\nIRREVERSIBLE: yes"}
    )
    assert is_error is True
    assert payload["error"]["code"] == "invalid_request"
    assert "U+000A" in payload["error"]["message"]
    assert client.calls == []


# -- handler-rule validation happens before the approval is spent ----------


INVALID_CALLS = [
    # (operation, canonical arguments, expected field, expected message fragment)
    (
        "zitadel_create_human_user",
        {"email": "ada@example.test", "given_name": "Ada", "family_name": "Lovelace", "mark_email_verified": "yes"},
        "mark_email_verified",
        "boolean",
    ),
    (
        "zitadel_create_human_user",
        {"email": "ada@example.test", "given_name": "Ada", "family_name": "Lovelace", "mark_email_verified": 1},
        "mark_email_verified",
        "boolean",
    ),
    (
        "zitadel_create_authorization",
        {"user_id": "1", "project_id": "2", "organization_id": "3", "role_keys": ["bad key!"]},
        "role_keys",
        "role key",
    ),
    (
        "zitadel_create_authorization",
        {"user_id": "1", "project_id": "2", "organization_id": "3", "role_keys": []},
        "role_keys",
        "non-empty",
    ),
    (
        "zitadel_deactivate_user",
        {"user_id": "not-an-id"},
        "user_id",
        "numeric ZITADEL id",
    ),
    (
        "zitadel_deactivate_user",
        {"user_id": "42 OR 1=1"},
        "user_id",
        "numeric ZITADEL id",
    ),
    (
        "zitadel_create_api_application",
        {"project_id": "../v2/users", "name": "app"},
        "project_id",
        "numeric ZITADEL id",
    ),
    (
        "zitadel_generate_application_secret",
        {"application_id": "6000", "project_id": "x"},
        "project_id",
        "numeric ZITADEL id",
    ),
]


@pytest.mark.parametrize("operation, arguments, field, needle", INVALID_CALLS)
def test_invalid_values_are_refused_by_the_shared_rules(operation, arguments, field, needle):
    canonical = normalize_arguments(REGISTRY_BY_NAME[operation], arguments)
    with pytest.raises(OperationError) as caught:
        validate_arguments(REGISTRY_BY_NAME[operation], canonical)
    assert caught.value.field == field
    assert needle in str(caught.value)


@pytest.mark.parametrize("operation, arguments, field, needle", INVALID_CALLS)
async def test_an_invalid_value_is_refused_before_the_nonce_is_consumed(
    tmp_path, operation, arguments, field, needle
):
    audit = tmp_path / "audit.jsonl"
    server, client, sign = _server(tmp_path, audit=audit)
    nonce = new_nonce()
    canonical = normalize_arguments(REGISTRY_BY_NAME[operation], arguments)
    approval = sign(operation, canonical, nonce=nonce)

    payload, is_error = await _call(server, operation, {**arguments, "approval": approval})
    assert is_error is True, payload
    assert payload["error"]["code"] == "invalid_request"
    assert payload["error"]["field"] == field
    assert needle in payload["error"]["message"]
    assert client.calls == [], "an invalid value must never reach ZITADEL"

    lines = [json.loads(line) for line in audit.read_text().splitlines()]
    assert lines and all(line["outcome"] == "invalid_request" for line in lines)
    assert all(line.get("field") == field for line in lines), "the audit line names the field, not the value"
    assert all("value" not in line for line in lines)

    # The nonce was not spent: the identical approval still works for a call
    # that is valid, and a re-use attempt is not reported as a replay.
    store = ApprovalReplayStore(tmp_path / "replay")
    assert store.consumed(nonce) is False


@pytest.mark.parametrize("operation, arguments, field, needle", INVALID_CALLS[:2])
async def test_a_refused_invalid_value_can_be_retried_under_the_same_nonce(
    tmp_path, operation, arguments, field, needle
):
    server, client, sign = _server(tmp_path)
    nonce = new_nonce()
    good = {k: v for k, v in arguments.items() if k != field}
    bad = sign(operation, normalize_arguments(REGISTRY_BY_NAME[operation], arguments), nonce=nonce)
    refused, refused_error = await _call(server, operation, {**arguments, "approval": bad})
    assert refused_error is True and refused["error"]["field"] == field
    # Same nonce, same approval object the signer would mint for the good call.
    approval = sign(operation, normalize_arguments(REGISTRY_BY_NAME[operation], good), nonce=nonce)
    payload, is_error = await _call(server, operation, {**good, "approval": approval})
    assert is_error is False, payload
    assert client.calls, "the valid retry with the same nonce must execute"


# -- signer and server agree ------------------------------------------------


@pytest.mark.parametrize("operation, arguments, field, needle", INVALID_CALLS)
def test_the_signer_refuses_exactly_what_the_server_refuses(
    tmp_path, operation, arguments, field, needle
):
    key = tmp_path / "a.key"
    assert signer_main(["keygen", "--private", str(key), "--public", str(tmp_path / "a.pub")]) == 0
    out = tmp_path / "approval.json"
    code = signer_main(
        [
            "sign",
            "--private", str(key),
            "--issuer", ISSUER,
            "--origin", ORIGIN,
            "--operation", operation,
            "--arguments", json.dumps(arguments),
            "--out", str(out),
        ]
    )
    assert code == 2
    assert not out.exists(), "an approval for a call the server refuses must not be written"


@pytest.mark.parametrize("operation, arguments, field, needle", INVALID_CALLS)
def test_signer_and_server_reach_the_same_verdict(operation, arguments, field, needle):
    """The same canonical value gets the same answer from both layers."""
    canonical_signer = normalize(operation, arguments)
    canonical_server = normalize_arguments(REGISTRY_BY_NAME[operation], arguments)
    assert canonical_signer == canonical_server
    with pytest.raises(OperationError) as server_said:
        validate_arguments(REGISTRY_BY_NAME[operation], canonical_server)
    with pytest.raises(ArgumentError) as signer_said:
        validate(operation, canonical_signer)
    assert server_said.value.field == signer_said.value.field == field
    assert str(server_said.value) == str(signer_said.value)
    assert needle in str(server_said.value)


# -- shapes refused during canonicalisation: same verdict, same nonce ------


NONCANONICAL_CALLS = [
    (
        "zitadel_deactivate_user",
        {"user_id": "   "},
        "user_id",
        "whitespace-only",
    ),
    (
        "zitadel_create_authorization",
        {"user_id": "1", "project_id": "2", "organization_id": "3", "role_keys": ["admin", "admin"]},
        "role_keys",
        "repeat",
    ),
]


@pytest.mark.parametrize("operation, arguments, field, needle", NONCANONICAL_CALLS)
async def test_a_noncanonical_value_is_refused_before_the_nonce_is_consumed(
    tmp_path, operation, arguments, field, needle
):
    server, client, sign = _server(tmp_path)
    nonce = new_nonce()
    # An approval over the raw values: the digest that would be signed if the
    # signer did not refuse first.
    approval = sign(operation, arguments, nonce=nonce)
    payload, is_error = await _call(server, operation, {**arguments, "approval": approval})
    assert is_error is True, payload
    assert payload["error"]["code"] == "invalid_request"
    assert payload["error"]["field"] == field
    assert needle in payload["error"]["message"]
    assert client.calls == []
    assert ApprovalReplayStore(tmp_path / "replay").consumed(nonce) is False
    # …and the signer will not mint that approval in the first place.
    key = tmp_path / "a.key"
    assert signer_main(["keygen", "--private", str(key), "--public", str(tmp_path / "a.pub")]) == 0
    out = tmp_path / "approval.json"
    assert (
        signer_main(
            [
                "sign",
                "--private", str(key),
                "--issuer", ISSUER,
                "--origin", ORIGIN,
                "--operation", operation,
                "--arguments", json.dumps(arguments),
                "--out", str(out),
            ]
        )
        == 2
    )
    assert not out.exists()


def test_a_valid_call_passes_both_layers(tmp_path):
    arguments = {
        "user_id": "1",
        "project_id": "2",
        "organization_id": "3",
        "role_keys": "admin, viewer",
    }
    canonical = normalize_arguments(REGISTRY_BY_NAME["zitadel_create_authorization"], arguments)
    validate_arguments(REGISTRY_BY_NAME["zitadel_create_authorization"], canonical)
    key = tmp_path / "a.key"
    assert signer_main(["keygen", "--private", str(key), "--public", str(tmp_path / "a.pub")]) == 0
    out = tmp_path / "approval.json"
    assert (
        signer_main(
            [
                "sign",
                "--private", str(key),
                "--issuer", ISSUER,
                "--origin", ORIGIN,
                "--operation", "zitadel_create_authorization",
                "--arguments", json.dumps(arguments),
                "--out", str(out),
            ]
        )
        == 0
    )
    approval = json.loads(out.read_text())
    assert approval["digest"] == canonical_digest("zitadel_create_authorization", canonical)


def test_the_handler_still_revalidates_what_it_sends():
    """The pre-flight check is not a substitute: the handler refuses on its own."""
    op = REGISTRY_BY_NAME["zitadel_deactivate_user"]
    with pytest.raises(OperationError):
        op.handler(RecordingClient(), {"user_id": "not-an-id"})
    with pytest.raises(OperationError):
        REGISTRY_BY_NAME["zitadel_create_authorization"].handler(
            RecordingClient(),
            {"user_id": "1", "project_id": "2", "organization_id": "3", "role_keys": ["bad key!"]},
        )


# -- the plan remains honest for valid calls -------------------------------


async def test_a_valid_plan_is_returned_without_a_provider_call(tmp_path):
    server, client, _ = _server(tmp_path)
    plan, is_error = await _call(server, "zitadel_create_human_user", {"email": "ada@example.test", "given_name": "Ada", "family_name": "Lovelace", "mark_email_verified": True})
    assert is_error is False, plan
    assert plan["executed"] is False and plan["effect"] == "write"
    assert plan["arguments"]["mark_email_verified"] is True
    assert client.calls == []
