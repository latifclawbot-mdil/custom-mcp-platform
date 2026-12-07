"""Plan, approval and execution are three views of **one** canonical argument mapping.

The failure these tests pin down: a plan could be printed (and signed) over the
arguments as they *arrived* (``" a, b "``) while the handler ran something else
(``["a", "b"]``), or a trailing-space id could be planned under one digest and
executed under another. Normalisation now happens once, in ``dispatch``, before
the digest, and the signer normalises identically.

Covered here:

* whitespace — a padded call and a clean call are one digest, the plan shows the
  trimmed value, the handler receives it, and an approval for either form runs;
* string-vs-list — ``role_keys="a, b"`` and ``role_keys=["a", "b"]`` are one
  digest and one executed body, and the plan shows the list;
* nested values — whitespace is trimmed at depth (nested dicts/lists);
* refusal — noncanonical shapes that cannot be normalised unambiguously are
  refused with **no network calls**;
* AddSecret — the plan warns that an existing secret is overwritten and the
  result says whether one was;
* the signer — normalises before hashing, so a hand-typed padded plan still
  verifies, while a value change does not.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from zitadel_ops.approval import ApprovalVerifier, canonical_digest, new_nonce
from zitadel_ops.approval_store import ApprovalReplayStore
from zitadel_ops.arguments import LIST_FIELDS, ArgumentError, normalize
from zitadel_ops.gate import load_gate
from zitadel_ops.operations import REGISTRY, OperationError, _role_keys, normalize_arguments
from zitadel_ops.server import AuditSink, build_server
from zitadel_ops.secret_sink import SecretSink
from zitadel_ops.settings import ZitadelSettings, build_key_material

from fake_zitadel import make_key_pair

ISSUER = "approver@example.org"
ORIGIN = "https://idp.example.org"
SERVICE_USER = "200000000000000001"
MACHINE_USER = "200000000000000003"
HUMAN_USER = "200000000000000002"


class RecordingClient:
    """Records every call; answers with a canned payload. Never touches a socket."""

    def __init__(self, payload=None) -> None:
        self.calls: list[dict] = []
        self.payload = payload if payload is not None else {}
        self._settings = ZitadelSettings(
            base_url=ORIGIN, user_id=SERVICE_USER, private_key_file="/dev/null", key_id="42"
        )

    def request(self, method, path, *, params=None, json_body=None, operation, idempotent=True):
        self.calls.append({"method": method, "path": path, "body": json_body})
        if isinstance(self.payload, dict) and path in self.payload:
            return self.payload[path]
        return self.payload

    def connect(self, service, method, body, *, operation, idempotent=True):
        self.calls.append({"method": "POST", "path": f"/{service}/{method}", "body": body})
        return self.payload if isinstance(self.payload, dict) else {}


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


def _verifier(tmp_path: Path) -> tuple[ApprovalVerifier, Path]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    tmp_path.mkdir(parents=True, exist_ok=True)
    key = ed25519.Ed25519PrivateKey.generate()
    private = tmp_path / "approver.key"
    private.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return ApprovalVerifier(scheme="ed25519", issuer=ISSUER, public_key_pem=public), private


def _approve(private: Path, operation: str, arguments: dict, *, nonce: str | None = None) -> dict:
    """Sign ``arguments`` exactly as given (no normalisation): a pre-fix approval."""
    import base64

    from cryptography.hazmat.primitives import serialization

    key = serialization.load_pem_private_key(private.read_bytes(), password=None)
    issued = int(time.time())
    body = {
        "typ": "zitadel-ops-approval/v1/ed25519",
        "iss": ISSUER,
        "origin": ORIGIN,
        "digest": canonical_digest(operation, arguments),
        "nonce": nonce or new_nonce(),
        "iat": issued,
        "exp": issued + 600,
    }
    message = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    body.pop("typ")
    return {**body, "signature": base64.urlsafe_b64encode(key.sign(message)).rstrip(b"=").decode()}


def _approve_canonical(private: Path, operation: str, arguments: dict, **kwargs) -> dict:
    """Sign the *canonical* arguments: what ``zitadel-ops-approve sign`` produces.

    The signer normalises before hashing, so an approval is always bound to the
    values that will execute. Use this for "the proper approval" and
    :func:`_approve` for "an approval bound to a noncanonical rendering".
    """
    return _approve(private, operation, normalize(operation, arguments), **kwargs)


def _server(tmp_path: Path, *, audit: Path | None = None):
    verifier, private = _verifier(tmp_path)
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
    return server, client, private


async def _call(server, name: str, arguments: dict) -> tuple[dict, bool]:
    from mcp.types import CallToolResult

    result = await server.call_tool(name, arguments)
    if isinstance(result, CallToolResult):
        return result.structured_content or {}, bool(result.is_error)
    return result[0] if isinstance(result, tuple) else (result or {}), False


# -- normalisation ---------------------------------------------------------


def test_whitespace_and_clean_forms_are_one_canonical_value():
    op = REGISTRY_BY_NAME["zitadel_create_human_user"]
    padded = {"email": "  ada@example.test ", "given_name": " Ada\t", "family_name": "Lovelace  "}
    clean = {"email": "ada@example.test", "given_name": "Ada", "family_name": "Lovelace"}
    assert normalize_arguments(op, padded) == normalize_arguments(op, clean)
    assert canonical_digest(op.name, normalize_arguments(op, padded)) == canonical_digest(
        op.name, normalize_arguments(op, clean)
    )


def test_normalisation_does_not_change_meaning():
    op = REGISTRY_BY_NAME["zitadel_create_human_user"]
    assert normalize_arguments(op, {"given_name": "Ada"}) != normalize_arguments(op, {"given_name": "ada"})
    assert normalize_arguments(op, {"given_name": "Ada"}) != normalize_arguments(op, {"given_name": "Ada Lovelace"})


def test_string_vs_list_forms_are_one_canonical_value():
    op = REGISTRY_BY_NAME["zitadel_create_authorization"]
    as_string = normalize_arguments(
        op, {"user_id": "1", "project_id": "2", "organization_id": "3", "role_keys": " a , b "}
    )
    as_list = normalize_arguments(
        op, {"user_id": "1", "project_id": "2", "organization_id": "3", "role_keys": ["a", "b"]}
    )
    assert as_string == as_list
    assert as_string["role_keys"] == ["a", "b"]
    assert canonical_digest(op.name, as_string) == canonical_digest(op.name, as_list)


def test_the_handler_coerces_role_keys_to_exactly_the_normalised_list():
    """LIST_FIELDS and the handler must not disagree: plan and execution differ otherwise."""
    assert "role_keys" in LIST_FIELDS["zitadel_create_authorization"]
    for raw in ("a, b", " a ,b ", ["a", "b"], [" a ", "b"]):
        assert _role_keys(raw) == normalize("zitadel_create_authorization", {"role_keys": raw})["role_keys"]


def test_nested_values_are_normalised_at_every_depth():
    canonical = normalize("anything", {"human": {"profile": {"givenName": " Ada "}}, "tags": [" x ", " y"]})
    assert canonical == {"human": {"profile": {"givenName": "Ada"}}, "tags": ["x", "y"]}


@pytest.mark.parametrize(
    "arguments, needle",
    [
        ({"role_keys": [1, 2]}, "list of strings"),
        ({"role_keys": "a,,b"}, "empty value"),
        ({"role_keys": "a, a"}, "repeat"),
        ({"role_keys": ["a", "a"]}, "repeat"),
        ({"role_keys": "a,"}, "empty value"),
        ({"role_keys": 5}, "list of strings"),
        ({"role_keys": {"a": 1}}, "list of strings"),
    ],
)
def test_unnormalisable_list_shapes_are_refused(arguments, needle):
    with pytest.raises(ArgumentError) as caught:
        normalize("zitadel_create_authorization", arguments)
    assert needle in str(caught.value)


@pytest.mark.parametrize("text", ["Ada\rLovelace", "a\x00b", "x\x1besc", "tab\x0bvertical"])
def test_control_characters_are_refused(text):
    with pytest.raises(ArgumentError) as caught:
        normalize("anything", {"given_name": text})
    assert "control characters" in str(caught.value)


def test_unknown_argument_names_are_refused_when_the_accepted_set_is_known():
    with pytest.raises(ArgumentError):
        normalize("zitadel_deactivate_user", {"user_id": "1", "userID": "1"}, accepted=frozenset({"user_id"}))
    # The signer has no registry: it normalises generically and the server checks names.
    assert normalize("zitadel_deactivate_user", {"userID": "1"}) == {"userID": "1"}


REGISTRY_BY_NAME = {op.name: op for op in REGISTRY}


# -- dispatch: the plan is what executes ----------------------------------


async def test_a_padded_write_plans_the_trimmed_arguments_and_executes_them(tmp_path):
    server, client, _ = _server(tmp_path)
    plan, is_error = await _call(
        server,
        "zitadel_create_human_user",
        {"email": "  ada@example.test ", "given_name": " Ada ", "family_name": "Lovelace  "},
    )
    assert is_error is False and plan["executed"] is False
    assert plan["arguments"] == {"email": "ada@example.test", "given_name": "Ada", "family_name": "Lovelace"}
    # The plan's digest is the digest of the normalised values.
    assert plan["digest"] == canonical_digest(
        "zitadel_create_human_user",
        {"email": "ada@example.test", "given_name": "Ada", "family_name": "Lovelace"},
    )
    assert client.calls == [], "a plan must never reach the provider"


async def test_an_approval_for_the_padded_form_runs_the_trimmed_call(tmp_path):
    server, client, private = _server(tmp_path)
    padded = {"user_id": f"  {HUMAN_USER}  "}
    clean = {"user_id": HUMAN_USER}
    client.payload = {f"/v2/users/{HUMAN_USER}": {"user": {"userId": HUMAN_USER, "state": "USER_STATE_ACTIVE"}}}
    approval = _approve_canonical(private, "zitadel_reactivate_user", padded)
    payload, is_error = await _call(server, "zitadel_reactivate_user", {**padded, "approval": approval})
    assert is_error is False, payload
    assert payload["verified"] is True
    # Every path used the trimmed id; nothing carried the whitespace.
    assert all(" " not in call["path"] for call in client.calls)
    assert [call["path"] for call in client.calls] == [
        f"/v2/users/{HUMAN_USER}",
        f"/v2/users/{HUMAN_USER}/reactivate",
        f"/v2/users/{HUMAN_USER}",
    ]
    # A signer bound to the padded rendering would have produced a different
    # digest — and that approval is refused, because it describes a value that
    # is never what executes.
    assert approval["digest"] == canonical_digest("zitadel_reactivate_user", clean)
    legacy = _approve(private, "zitadel_reactivate_user", padded)
    assert legacy["digest"] != approval["digest"]
    refused, refused_error = await _call(
        server, "zitadel_reactivate_user", {**padded, "approval": legacy}
    )
    assert refused_error is True and refused["error"]["code"] == "approval_mismatch"


@pytest.mark.parametrize("form", ["a, b", " a ,b ", ["a", "b"], [" a ", "b"]])
async def test_every_role_keys_form_plans_and_executes_the_same_list(tmp_path, form):
    server, client, private = _server(tmp_path)
    client.payload = {"id": "600000000000000001"}
    arguments = {"user_id": "1", "project_id": "2", "organization_id": "3", "role_keys": form}
    plan, _ = await _call(server, "zitadel_create_authorization", arguments)
    assert plan["arguments"]["role_keys"] == ["a", "b"]
    assert plan["digest"] == canonical_digest(
        "zitadel_create_authorization",
        {"user_id": "1", "project_id": "2", "organization_id": "3", "role_keys": ["a", "b"]},
    )
    approval = _approve_canonical(private, "zitadel_create_authorization", arguments)
    assert approval["digest"] == plan["digest"]
    payload, is_error = await _call(server, "zitadel_create_authorization", {**arguments, "approval": approval})
    assert is_error is False, payload
    body = next(call["body"] for call in client.calls if call["path"].endswith("CreateAuthorization"))
    assert body["roleKeys"] == ["a", "b"]


async def test_an_approval_for_different_role_keys_does_not_authorise_this_call(tmp_path):
    server, client, private = _server(tmp_path)
    approval = _approve(
        private,
        "zitadel_create_authorization",
        {"user_id": "1", "project_id": "2", "organization_id": "3", "role_keys": ["a", "c"]},
    )
    payload, is_error = await _call(
        server,
        "zitadel_create_authorization",
        {"user_id": "1", "project_id": "2", "organization_id": "3", "role_keys": "a, b", "approval": approval},
    )
    assert is_error is True
    assert payload["error"]["code"] == "approval_mismatch"
    assert client.calls == []


@pytest.mark.parametrize(
    "arguments, needle",
    [
        ({"role_keys": "a,,b"}, "empty value"),
        ({"role_keys": "a, a"}, "repeat"),
        ({"role_keys": "a\rb"}, "control characters"),
        ({"role_keys": [1]}, "list of strings"),
    ],
)
async def test_noncanonical_arguments_are_refused_without_a_network_call(tmp_path, arguments, needle):
    audit = tmp_path / "audit.jsonl"
    server, client, private = _server(tmp_path, audit=audit)
    full = {"user_id": "1", "project_id": "2", "organization_id": "3", **arguments}
    # Plan path.
    plan_payload, plan_error = await _call(server, "zitadel_create_authorization", full)
    assert plan_error is True
    assert plan_payload["error"]["code"] == "invalid_request"
    assert needle in plan_payload["error"]["message"]
    # Approved path: even with a token, a refused shape executes nothing.
    approval = _approve(private, "zitadel_create_authorization", full)
    payload, is_error = await _call(server, "zitadel_create_authorization", {**full, "approval": approval})
    assert is_error is True
    assert payload["error"]["code"] == "invalid_request"
    assert client.calls == [], "a refused argument must never reach ZITADEL"
    lines = [json.loads(line) for line in audit.read_text().splitlines()]
    assert lines and all(line["outcome"] == "invalid_request" for line in lines)
    assert all(line["code"] == "noncanonical_argument" for line in lines)


async def test_a_refused_argument_does_not_consume_its_approval(tmp_path):
    """Refusal happens before the nonce is spent: nothing ran, so nothing is burnt."""
    server, client, private = _server(tmp_path)
    bad = {"user_id": "1", "project_id": "2", "organization_id": "3", "role_keys": "a, a"}
    nonce = new_nonce()
    approval = _approve(private, "zitadel_create_authorization", bad, nonce=nonce)
    _, is_error = await _call(server, "zitadel_create_authorization", {**bad, "approval": approval})
    assert is_error is True
    # The same nonce is still usable for a canonical approval with the same digest.
    client.payload = {"id": "600000000000000001"}
    good = {"user_id": "1", "project_id": "2", "organization_id": "3", "role_keys": "a"}
    approval2 = _approve_canonical(private, "zitadel_create_authorization", good, nonce=nonce)
    _, second_error = await _call(server, "zitadel_create_authorization", {**good, "approval": approval2})
    assert second_error is False


async def test_a_read_is_normalised_before_its_handler_too(tmp_path):
    server, client, _ = _server(tmp_path)
    client.payload = {"user": {"userId": HUMAN_USER, "state": "USER_STATE_ACTIVE"}}
    payload, is_error = await _call(server, "zitadel_get_user", {"user_id": f"  {HUMAN_USER} "})
    assert is_error is False, payload
    assert [call["path"] for call in client.calls] == [f"/v2/users/{HUMAN_USER}"]


# -- AddSecret overwrite warning ------------------------------------------


async def test_add_machine_secret_plan_warns_that_an_existing_secret_is_overwritten(tmp_path):
    server, client, _ = _server(tmp_path)
    plan, is_error = await _call(server, "zitadel_add_machine_secret", {"user_id": MACHINE_USER})
    assert is_error is False and plan["executed"] is False
    assert "overwritten" in plan["warning"].lower()
    assert any("overwritten" in warning.lower() for warning in plan["warnings"])
    assert "AddSecret" in plan["warning"]
    assert plan["irreversible"] is False, "the overwrite is warned about, not mislabelled as a delete"
    assert client.calls == []


async def test_an_irreversible_plan_keeps_its_warning_beside_the_operation_specific_ones(tmp_path):
    server, _, _ = _server(tmp_path)
    payload, _ = await _call(server, "zitadel_delete_user", {"user_id": HUMAN_USER})
    assert any("irreversible" in warning.lower() for warning in payload["warnings"])


async def test_add_machine_secret_reports_whether_an_existing_secret_was_replaced(tmp_path):
    server, client, private = _server(tmp_path)

    def machine(has_secret: bool) -> dict:
        return {
            f"/v2/users/{MACHINE_USER}": {"user": {"userId": MACHINE_USER, "username": "svc", "machine": {"name": "svc", "hasSecret": has_secret}}},
            f"/v2/users/{MACHINE_USER}/secret": {"clientSecret": "fresh-secret", "creationDate": "2026-01-01T00:00:00Z"},
        }

    for has_secret, expected in ((False, False), (True, True)):
        client.calls.clear()
        client.payload = machine(has_secret)
        arguments = {"user_id": MACHINE_USER}
        approval = _approve_canonical(private, "zitadel_add_machine_secret", arguments)
        payload, is_error = await _call(server, "zitadel_add_machine_secret", {**arguments, "approval": approval})
        assert is_error is False, payload
        assert payload["replacedExistingSecret"] is expected
        assert ("no longer valid" in payload["handling"]) is expected


async def test_the_add_machine_secret_warning_is_not_part_of_the_digest(tmp_path):
    server, _, _ = _server(tmp_path)
    plan, _ = await _call(server, "zitadel_add_machine_secret", {"user_id": MACHINE_USER})
    assert plan["digest"] == canonical_digest("zitadel_add_machine_secret", {"user_id": MACHINE_USER})


# -- the signer normalises before hashing ---------------------------------


def test_the_sign_cli_digests_the_normalised_arguments(tmp_path, capsys):
    from zitadel_ops.approve_cli import main

    assert main(["keygen", "--private", str(tmp_path / "a.key"), "--public", str(tmp_path / "a.pub")]) == 0
    typed = {"user_id": "1", "project_id": "2", "organization_id": "3", "role_keys": " a, b "}
    assert (
        main(
            [
                "sign",
                "--private", str(tmp_path / "a.key"),
                "--issuer", ISSUER,
                "--origin", ORIGIN,
                "--operation", "zitadel_create_authorization",
                "--arguments", json.dumps(typed),
                "--out", str(tmp_path / "approval.json"),
            ]
        )
        == 0
    )
    capsys.readouterr()
    approval = json.loads((tmp_path / "approval.json").read_text())
    assert approval["digest"] == canonical_digest(
        "zitadel_create_authorization",
        {"user_id": "1", "project_id": "2", "organization_id": "3", "role_keys": ["a", "b"]},
    )
    # The server recomputes the same digest from the plan's clean arguments.
    op = REGISTRY_BY_NAME["zitadel_create_authorization"]
    assert canonical_digest(op.name, normalize_arguments(op, typed)) == approval["digest"]


def test_the_sign_cli_refuses_unnormalisable_arguments(tmp_path, capsys):
    from zitadel_ops.approve_cli import main

    assert main(["keygen", "--private", str(tmp_path / "a.key"), "--public", str(tmp_path / "a.pub")]) == 0
    code = main(
        [
            "sign",
            "--private", str(tmp_path / "a.key"),
            "--issuer", ISSUER,
            "--origin", ORIGIN,
            "--operation", "zitadel_create_authorization",
            "--arguments", '{"role_keys": "a, a"}',
            "--out", str(tmp_path / "approval.json"),
        ]
    )
    assert code == 2
    assert "cannot be normalised" in capsys.readouterr().err
    assert not (tmp_path / "approval.json").exists()


# -- the handler still validates ------------------------------------------


def test_normalisation_is_not_a_substitute_for_handler_validation():
    """Normalise first, then the operation's own rules still apply."""
    op = REGISTRY_BY_NAME["zitadel_delete_user"]
    with pytest.raises(OperationError):
        op.handler(RecordingClient(), normalize_arguments(op, {"user_id": "not-an-id"}))
