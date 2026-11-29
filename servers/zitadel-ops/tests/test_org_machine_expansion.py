"""Organizations and machine-user credentials: contract shapes and handler rules.

What these tests establish, each against the exact JSON the server would send
(the shapes are quoted from ZITADEL's protobufs at the pinned release v4.20.5,
listed per test):

* ``AddOrganization`` posts ``{name}`` to ``/v2/organizations``, validates the
  provider-returned id before using it, and verifies the create by listing the
  organization by id — never claiming success it did not read back;
* ``UpdateOrganization`` is a **POST** to ``/v2/organizations/{id}`` (the proto
  declares ``post``, not ``patch``), carries the rename side effect as a plan
  warning, and a failed read-back is ``verified: false``, not an error;
* ``AddKey`` / ``AddPersonalAccessToken`` refuse a human user, a missing or
  malformed ``expiration_date`` and a private key pasted into ``public_key``
  *before* any write, and never put a key document or token in a result: the
  value goes to the sink and the result names the file;
* a sink failure after a key or PAT was issued is ``secret_delivery_failed``
  with ``providerWriteMayHaveOccurred`` — the credential exists and must be
  revoked, which the message says;
* ``ListKeys`` / ``ListPersonalAccessTokens`` go to the instance-wide
  ``POST /v2/users/{keys,pats}/search`` with a ``userIdFilter`` in the body, and
  project metadata only.

The client is a recording fake; ``test_server_http.py`` carries the same
operations over a real HTTPS transport and the real ``ZitadelClient``.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import os
from pathlib import Path

import pytest

from zitadel_ops.arguments import parse_timestamp
from zitadel_ops.client import ZitadelAPIError
from zitadel_ops.gate import SECRET_RETURNING_OPERATIONS, load_gate
from zitadel_ops.operations import REGISTRY, OperationError, project_machine_key, project_personal_access_token
from zitadel_ops.secret_sink import SecretSink
from zitadel_ops.server import AuditSink, build_server
from zitadel_ops.settings import ZitadelSettings, build_key_material

from fake_zitadel import make_key_pair

ORIGIN = "https://idp.example.org"
SERVICE_USER = "200000000000000001"
MACHINE_USER = "200000000000000001"
HUMAN_USER = "200000000000000002"
ORG = "100000000000000001"
EXPIRES = "2099-01-01T00:00:00Z"

REGISTRY_BY_NAME = {op.name: op for op in REGISTRY}


# -- a recording client with the same settings surface as the real one -----


class Recorder:
    """Answers each request from ``responses`` (path → payload) and records bodies."""

    def __init__(self, responses: dict[str, object] | None = None) -> None:
        self.calls: list[dict] = []
        self.responses = responses or {}
        self.users = {
            MACHINE_USER: {
                "userId": MACHINE_USER,
                "state": "USER_STATE_ACTIVE",
                "username": "svc-bot",
                "machine": {"name": "svc-bot", "hasSecret": False},
                "details": {"resourceOwner": ORG},
            },
            HUMAN_USER: {
                "userId": HUMAN_USER,
                "state": "USER_STATE_ACTIVE",
                "username": "ada@example.test",
                "human": {"profile": {"givenName": "Ada"}},
            },
        }
        self._settings = ZitadelSettings(
            base_url=ORIGIN,
            user_id=SERVICE_USER,
            private_key_file="/dev/null",
            key_id="k",
            max_page_size=100,
        )

    def attach_sink(self, directory: Path) -> None:
        self._settings = ZitadelSettings(
            base_url=ORIGIN,
            user_id=SERVICE_USER,
            private_key_file="/dev/null",
            key_id="k",
            max_page_size=100,
            secret_sink=SecretSink.load(str(directory)),
        )

    def request(self, method, path, *, params=None, json_body=None, operation, idempotent=True):
        self.calls.append(
            {"method": method, "path": path, "body": json_body, "operation": operation, "idempotent": idempotent}
        )
        if method == "GET" and path.startswith("/v2/users/"):
            user = self.users.get(path.rsplit("/", 1)[-1])
            if user is not None:
                return {"user": user}
            raise ZitadelAPIError(404, operation=operation, code="5", message="not found")
        if path in self.responses:
            answer = self.responses[path]
            if isinstance(answer, Exception):
                raise answer
            if callable(answer):
                return answer(method, path, json_body)
            return answer
        return {}


def run(name: str, arguments: dict, recorder: Recorder | None = None):
    recorder = recorder or Recorder()
    return REGISTRY_BY_NAME[name].handler(recorder, arguments), recorder


# =========================================================================
# Organizations
# =========================================================================


def test_create_organization_posts_the_name_and_verifies_by_id_query():
    org_row = {"id": "100000000000000099", "name": "Acme", "state": "ORGANIZATION_STATE_ACTIVE", "primaryDomain": "acme.test"}
    recorder = Recorder(
        {
            "/v2/organizations": {
                "details": {"sequence": 3, "creationDate": "2026-01-02T00:00:00Z"},
                "organizationId": "100000000000000099",
                "createdAdmins": [],
            },
            "/v2/organizations/_search": {"details": {"totalResult": 1}, "result": [org_row]},
        }
    )
    result, _ = run("zitadel_create_organization", {"name": "Acme"}, recorder)
    create, verify = recorder.calls
    assert create["method"] == "POST"
    assert create["path"] == "/v2/organizations"
    # AddOrganizationRequest: ``{name}`` only — no caller-chosen id, no admins.
    assert create["body"] == {"name": "Acme"}
    assert create["idempotent"] is False
    # The read-back is ListOrganizations with an id query (org/v2/query.proto).
    assert verify["path"] == "/v2/organizations/_search"
    assert verify["body"]["queries"] == [{"idQuery": {"id": "100000000000000099"}}]
    payload = result.payload
    assert payload["organizationId"] == "100000000000000099"
    assert payload["name"] == "Acme"
    assert payload["creationDate"] == "2026-01-02T00:00:00Z"
    assert payload["verified"] is True
    assert payload["organization"]["state"] == "ORGANIZATION_STATE_ACTIVE"


def test_create_organization_is_unverified_when_the_read_back_lists_something_else():
    recorder = Recorder(
        {
            "/v2/organizations": {"details": {}, "organizationId": "100000000000000099", "createdAdmins": []},
            # A provider that ignored the idQuery answers with an unrelated row.
            "/v2/organizations/_search": {"details": {"totalResult": 1}, "result": [{"id": "100000000000000001", "name": "Acme"}]},
        }
    )
    result, _ = run("zitadel_create_organization", {"name": "Acme"}, recorder)
    assert result.payload["verified"] is False
    assert "did not return the organization" in result.payload["verification"]
    assert result.payload["organization"] is None


def test_create_organization_read_back_error_is_not_a_create_failure():
    recorder = Recorder(
        {
            "/v2/organizations": {"details": {}, "organizationId": "100000000000000099", "createdAdmins": []},
            "/v2/organizations/_search": ZitadelAPIError(503, operation="x", code="unavailable"),
        }
    )
    result, _ = run("zitadel_create_organization", {"name": "Acme"}, recorder)
    assert result.payload["organizationId"] == "100000000000000099"
    assert result.payload["verified"] is False
    assert "read-back unavailable" in result.payload["verification"]


def test_a_non_numeric_organization_id_from_the_provider_is_refused_before_use():
    recorder = Recorder(
        {
            "/v2/organizations": {"details": {}, "organizationId": "../../v2/users", "createdAdmins": []},
        }
    )
    with pytest.raises(OperationError) as caught:
        run("zitadel_create_organization", {"name": "Acme"}, recorder)
    assert "invalid organization id" in str(caught.value)
    assert [c["path"] for c in recorder.calls] == ["/v2/organizations"], "no follow-up request with a hostile id"


def test_create_organization_requires_a_name():
    for arguments in ({}, {"name": "   "}):
        with pytest.raises(OperationError):
            run("zitadel_create_organization", arguments)
    assert REGISTRY_BY_NAME["zitadel_create_organization"].required == frozenset({"name"})


def test_update_organization_name_is_a_post_with_the_documented_side_effect_warning():
    recorder = Recorder(
        {
            "/v2/organizations/100000000000000001": {"changeDate": "2026-02-01T10:00:00Z"},
            "/v2/organizations/_search": {
                "details": {"totalResult": 1},
                "result": [{"id": ORG, "name": "Acme Holdings", "state": "ORGANIZATION_STATE_ACTIVE"}],
            },
        }
    )
    result, _ = run(
        "zitadel_update_organization_name", {"organization_id": ORG, "name": "Acme Holdings"}, recorder
    )
    update, verify = recorder.calls
    assert update["method"] == "POST", "UpdateOrganization is declared post:, not patch:"
    assert update["path"] == f"/v2/organizations/{ORG}"
    assert update["body"] == {"name": "Acme Holdings"}
    assert verify["body"]["queries"] == [{"idQuery": {"id": ORG}}]
    assert result.payload["verified"] is True
    assert result.payload["changeDate"] == "2026-02-01T10:00:00Z"

    op = REGISTRY_BY_NAME["zitadel_update_organization_name"]
    assert op.plan_warning and "login names" in op.plan_warning


def test_update_organization_refuses_a_non_numeric_id_before_any_request():
    recorder = Recorder()
    with pytest.raises(OperationError):
        run(
            "zitadel_update_organization_name",
            {"organization_id": "../v2/users", "name": "x"},
            recorder,
        )
    assert recorder.calls == []


# =========================================================================
# Expiration timestamps (AddKey / AddPersonalAccessToken: timestamp.required)
# =========================================================================


def test_timestamp_accepts_only_future_utc_instants_and_canonicalises_them():
    from zitadel_ops.arguments import canonical_timestamp

    now = dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc)
    assert parse_timestamp("2099-01-01T00:00:00Z", now=now)
    # Two spellings of one instant canonicalise to one string; sub-second
    # precision that is present is kept (dropping it would shift the expiry).
    one = canonical_timestamp("2099-01-01T00:00:00.500Z", now=now)
    assert one == canonical_timestamp("2099-01-01T00:00:00.5Z", now=now)
    assert one == "2099-01-01T00:00:00.500000Z"
    assert canonical_timestamp("2099-01-01T00:00:00Z", now=now) == "2099-01-01T00:00:00Z"
    for bad in (
        "2099-01-01T00:00:00+02:00",  # not UTC
        "2099-01-01",  # not a timestamp
        "2099-02-30T00:00:00Z",  # impossible date
        "2000-01-01T00:00:00Z",  # in the past
        "",
        12345,
    ):
        with pytest.raises(Exception) as caught:
            parse_timestamp(bad, now=now)
        assert "expiration_date" in str(caught.value)


def test_expiration_is_canonicalised_before_the_digest_and_the_body():
    """Two spellings of one instant must be one argument — or the plan and the
    body would disagree."""
    from zitadel_ops.operations import normalize_arguments

    op = REGISTRY_BY_NAME["zitadel_create_personal_access_token"]
    canonical = normalize_arguments(op, {"user_id": MACHINE_USER, "expiration_date": "2099-01-01T00:00:00.000Z"})
    assert canonical["expiration_date"] == "2099-01-01T00:00:00Z"

# =========================================================================
# Machine keys
# =========================================================================


def _key_document() -> str:
    return json.dumps(
        {
            "type": "serviceaccount",
            "keyId": "700000000000000001",
            "key": "-----BEGIN RSA PRIVATE KEY-----\nMIIfake\n-----END RSA PRIVATE KEY-----\n",
            "userId": MACHINE_USER,
        }
    )


def _key_recorder(tmp_path: Path, *, keys_before: list[dict] | None = None) -> Recorder:
    sink = tmp_path / "sink"
    sink.mkdir(mode=0o700, exist_ok=True)
    issued = {"done": False}

    def search(method, path, body):
        rows = list(keys_before or [])
        if issued["done"]:
            rows.append({"id": "700000000000000001", "userId": MACHINE_USER})
        return {"pagination": {"totalResult": len(rows), "appliedLimit": 1000}, "result": rows}

    def add(method, path, body):
        issued["done"] = True
        return {
            "creationDate": "2026-01-02T00:00:00Z",
            "keyId": "700000000000000001",
            "keyContent": base64.b64encode(_key_document().encode()).decode(),
        }

    recorder = Recorder(
        {
            "/v2/users/keys/search": search,
            f"/v2/users/{MACHINE_USER}/keys": add,
        }
    )
    recorder.attach_sink(sink)
    recorder.sink = sink  # type: ignore[attr-defined]
    return recorder


def test_create_machine_key_posts_the_protobuf_body_and_delivers_to_the_sink(tmp_path):
    recorder = _key_recorder(tmp_path)
    result, _ = run(
        "zitadel_create_machine_key",
        {"user_id": MACHINE_USER, "expiration_date": EXPIRES},
        recorder,
    )
    paths = [c["path"] for c in recorder.calls]
    assert paths == [
        f"/v2/users/{MACHINE_USER}",  # machine-user pre-check
        "/v2/users/keys/search",  # how many keys exist (reported, not blocking)
        f"/v2/users/{MACHINE_USER}/keys",  # AddKey
        "/v2/users/keys/search",  # read-back: the new key id is listed
    ]
    add = recorder.calls[2]
    assert add["method"] == "POST"
    assert add["idempotent"] is False
    # AddKeyRequest: user_id (path), expiration_date, public_key (absent here).
    assert add["body"] == {"userId": MACHINE_USER, "expirationDate": EXPIRES}

    payload = result.payload
    assert payload["keyId"] == "700000000000000001"
    assert payload["expirationDate"] == EXPIRES
    assert payload["secretReturnedInResponse"] is False
    assert payload["keysBeforeCreation"] == 0
    assert _key_document() not in json.dumps(payload)
    assert "MIIfake" not in json.dumps(payload)
    filed = Path(payload["secretFile"])
    assert filed.parent == recorder.sink.resolve()
    assert filed.read_text() == _key_document(), "the sink file is the decoded key document"
    assert filed.stat().st_mode & 0o077 == 0


def test_create_machine_key_reports_keys_that_were_already_there(tmp_path):
    recorder = _key_recorder(tmp_path, keys_before=[{"id": "700000000000000009", "userId": MACHINE_USER}])
    result, _ = run("zitadel_create_machine_key", {"user_id": MACHINE_USER, "expiration_date": EXPIRES}, recorder)
    assert result.payload["keysBeforeCreation"] == 1
    assert "did not revoke them" in result.payload["handling"]


def test_create_machine_key_refuses_a_human_user_before_any_write(tmp_path):
    recorder = _key_recorder(tmp_path)
    with pytest.raises(OperationError) as caught:
        run("zitadel_create_machine_key", {"user_id": HUMAN_USER, "expiration_date": EXPIRES}, recorder)
    assert "not a machine user" in str(caught.value)
    assert all(c["method"] == "GET" for c in recorder.calls), recorder.calls


def test_create_machine_key_requires_an_expiration_before_any_request(tmp_path):
    recorder = _key_recorder(tmp_path)
    with pytest.raises(OperationError) as caught:
        run("zitadel_create_machine_key", {"user_id": MACHINE_USER}, recorder)
    assert caught.value.field == "expiration_date"
    assert recorder.calls == []
    # The registry marks it required too, so the dispatcher refuses it as a
    # missing argument before the handler ever runs.
    assert "expiration_date" in REGISTRY_BY_NAME["zitadel_create_machine_key"].required


def test_create_machine_key_refuses_a_private_key_in_public_key(tmp_path):
    recorder = _key_recorder(tmp_path)
    with pytest.raises(OperationError) as caught:
        run(
            "zitadel_create_machine_key",
            {
                "user_id": MACHINE_USER,
                "expiration_date": EXPIRES,
                "public_key": "-----BEGIN PRIVATE KEY-----\nMIIfake\n-----END PRIVATE KEY-----\n",
            },
            recorder,
        )
    assert caught.value.field == "public_key"
    assert "PUBLIC half" in str(caught.value)
    assert all(c["method"] == "GET" for c in recorder.calls), "nothing private reached the wire"


def test_create_machine_key_with_a_caller_public_key_writes_nothing(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    public_pem = (
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    recorder = _key_recorder(tmp_path)
    result, _ = run(
        "zitadel_create_machine_key",
        {"user_id": MACHINE_USER, "expiration_date": EXPIRES, "public_key": public_pem},
        recorder,
    )
    add = next(c for c in recorder.calls if c["method"] == "POST" and c["path"].endswith("/keys"))
    # AddKeyRequest.public_key is ``bytes``: protojson carries it base64.
    assert base64.b64decode(add["body"]["publicKey"]).decode() == public_pem
    assert result.payload["publicKeySupplied"] is True
    assert "secretFile" not in result.payload
    assert list((tmp_path / "sink").iterdir()) == [], "no private key exists, so nothing is written"


def test_a_key_document_that_cannot_be_delivered_is_a_delivery_failure_not_a_success(tmp_path):
    recorder = _key_recorder(tmp_path)
    failing_sink = SecretSink.load(str(tmp_path / "sink"))

    def fault(point: str, _name: str) -> None:
        if point == "fsync":
            raise OSError(28, os.strerror(28))

    recorder._settings = ZitadelSettings(
        base_url=ORIGIN,
        user_id=SERVICE_USER,
        private_key_file="/dev/null",
        key_id="k",
        secret_sink=SecretSink(directory=failing_sink.directory, fault=fault),
    )
    from zitadel_ops.operations import SecretDeliveryError

    with pytest.raises(SecretDeliveryError) as caught:
        run("zitadel_create_machine_key", {"user_id": MACHINE_USER, "expiration_date": EXPIRES}, recorder)
    assert caught.value.effect_possible is True
    assert "cannot be retrieved" in str(caught.value)
    assert "MIIfake" not in str(caught.value)


# =========================================================================
# Personal access tokens
# =========================================================================


def _pat_recorder(tmp_path: Path, *, pats_before: list[dict] | None = None) -> Recorder:
    sink = tmp_path / "sink"
    sink.mkdir(mode=0o700, exist_ok=True)
    issued = {"done": False}

    def search(method, path, body):
        rows = list(pats_before or [])
        if issued["done"]:
            rows.append({"id": "800000000000000001", "userId": MACHINE_USER})
        return {"pagination": {"totalResult": len(rows), "appliedLimit": 1000}, "result": rows}

    def add(method, path, body):
        issued["done"] = True
        return {
            "creationDate": "2026-01-02T00:00:00Z",
            "tokenId": "800000000000000001",
            "token": "pat-token-value-SHOULD-NOT-LEAK",
        }

    recorder = Recorder(
        {
            "/v2/users/pats/search": search,
            f"/v2/users/{MACHINE_USER}/pats": add,
        }
    )
    recorder.attach_sink(sink)
    recorder.sink = sink  # type: ignore[attr-defined]
    return recorder


def test_create_pat_posts_user_and_expiry_and_delivers_the_token_to_the_sink(tmp_path):
    recorder = _pat_recorder(tmp_path)
    result, _ = run(
        "zitadel_create_personal_access_token",
        {"user_id": MACHINE_USER, "expiration_date": EXPIRES},
        recorder,
    )
    add = next(c for c in recorder.calls if c["path"] == f"/v2/users/{MACHINE_USER}/pats")
    assert add["method"] == "POST"
    assert add["body"] == {"userId": MACHINE_USER, "expirationDate": EXPIRES}
    payload = result.payload
    assert payload["tokenId"] == "800000000000000001"
    assert payload["secretReturnedInResponse"] is False
    assert "SHOULD-NOT-LEAK" not in json.dumps(payload)
    assert Path(payload["secretFile"]).read_text() == "pat-token-value-SHOULD-NOT-LEAK"


def test_create_pat_refuses_a_human_user_and_a_missing_expiry(tmp_path):
    recorder = _pat_recorder(tmp_path)
    with pytest.raises(OperationError) as caught:
        run("zitadel_create_personal_access_token", {"user_id": HUMAN_USER, "expiration_date": EXPIRES}, recorder)
    assert "not a machine user" in str(caught.value)
    with pytest.raises(OperationError) as caught:
        run("zitadel_create_personal_access_token", {"user_id": MACHINE_USER}, recorder)
    assert caught.value.field == "expiration_date"
    assert all(c["method"] == "GET" for c in recorder.calls)


def test_a_pat_with_no_value_in_the_response_is_reported_as_created_without_a_token(tmp_path):
    recorder = _pat_recorder(tmp_path)
    recorder.responses[f"/v2/users/{MACHINE_USER}/pats"] = {"tokenId": "800000000000000009"}
    with pytest.raises(OperationError) as caught:
        run("zitadel_create_personal_access_token", {"user_id": MACHINE_USER, "expiration_date": EXPIRES}, recorder)
    # The token exists at ZITADEL; the caller is told so, and that it must be revoked.
    assert "800000000000000009" in str(caught.value)
    assert "Remove it" in str(caught.value)


# =========================================================================
# Listings
# =========================================================================


def test_list_machine_keys_scopes_by_user_id_filter_in_the_body():
    recorder = Recorder(
        {
            "/v2/users/keys/search": {
                "pagination": {"totalResult": 2, "appliedLimit": 100},
                "result": [
                    {"id": "7001", "userId": MACHINE_USER, "organizationId": ORG, "expirationDate": EXPIRES, "keyContent": "leak"},
                    {"id": "7002", "userId": MACHINE_USER, "organizationId": ORG},
                ],
            }
        }
    )
    result, _ = run("zitadel_list_machine_keys", {"user_id": MACHINE_USER, "page_size": 50}, recorder)
    call = recorder.calls[0]
    assert call["method"] == "POST"
    assert call["path"] == "/v2/users/keys/search"
    # KeysSearchFilter.user_id_filter → {userIdFilter: {id}}.
    assert call["body"] == {"pagination": {"offset": 0, "limit": 50}, "filters": [{"userIdFilter": {"id": MACHINE_USER}}]}
    payload = result.payload
    assert payload["totalResult"] == 2
    assert [k["keyId"] for k in payload["keys"]] == ["7001", "7002"]
    assert "leak" not in json.dumps(payload)


def test_list_pats_scopes_by_user_id_filter_in_the_body():
    recorder = Recorder(
        {
            "/v2/users/pats/search": {
                "pagination": {"totalResult": 1, "appliedLimit": 100},
                "result": [{"id": "8001", "userId": MACHINE_USER, "token": "leak"}],
            }
        }
    )
    result, _ = run("zitadel_list_personal_access_tokens", {"user_id": MACHINE_USER}, recorder)
    call = recorder.calls[0]
    assert call["path"] == "/v2/users/pats/search"
    assert call["body"]["filters"] == [{"userIdFilter": {"id": MACHINE_USER}}]
    assert result.payload["personalAccessTokens"][0]["tokenId"] == "8001"
    assert "leak" not in json.dumps(result.payload)


@pytest.mark.parametrize(
    "projection, row, expected_keys",
    [
        (
            project_machine_key,
            {"id": "1", "userId": "2", "organizationId": "3", "keyContent": "x", "extra": "y"},
            {"keyId", "userId", "organizationId", "creationDate", "changeDate", "expirationDate"},
        ),
        (
            project_personal_access_token,
            {"id": "1", "userId": "2", "organizationId": "3", "token": "x"},
            {"tokenId", "userId", "organizationId", "creationDate", "changeDate", "expirationDate"},
        ),
    ],
)
def test_credential_projections_are_closed_sets(projection, row, expected_keys):
    assert set(projection(row)) == expected_keys


# =========================================================================
# Registry / policy wiring
# =========================================================================


def test_new_credential_writes_are_secret_returning_and_hidden_without_a_sink():
    assert {"zitadel_create_machine_key", "zitadel_create_personal_access_token"} <= SECRET_RETURNING_OPERATIONS
    from zitadel_ops.gate import mcp_tool_names

    gate = load_gate({"ZITADEL_MCP_MODE": "apply"})
    assert "zitadel_create_machine_key" not in mcp_tool_names(gate)
    assert "zitadel_create_personal_access_token" not in mcp_tool_names(gate)
    advertised = mcp_tool_names(gate, secret_sink=True)
    assert "zitadel_create_machine_key" in advertised
    assert "zitadel_create_personal_access_token" in advertised
    # Reads are served even with no sink: they carry metadata only.
    assert "zitadel_list_machine_keys" in mcp_tool_names(load_gate({}))


def test_returns_secret_is_per_call_for_the_public_key_form():
    from zitadel_ops.gate import returns_secret

    assert returns_secret("zitadel_create_personal_access_token", {"user_id": MACHINE_USER}) is True
    assert returns_secret("zitadel_create_machine_key", {"user_id": MACHINE_USER}) is True
    assert returns_secret("zitadel_create_machine_key", {"user_id": MACHINE_USER, "public_key": "x"}) is False
    assert returns_secret("zitadel_create_organization", {"name": "Acme"}) is False


def test_organization_and_key_deletes_remain_absent():
    from zitadel_ops.gate import DENIED_OPERATIONS, classify

    for name in (
        "zitadel_delete_organization",
        "zitadel_delete_organization_domain",
        "zitadel_delete_machine_key",
        "zitadel_delete_personal_access_token",
    ):
        assert name in DENIED_OPERATIONS
        with pytest.raises(Exception):
            classify(name)
    assert not any(op.name.startswith("zitadel_delete_machine") for op in REGISTRY)


# =========================================================================
# Through the real server object (dispatch, audit, sink-only delivery)
# =========================================================================


def _settings(tmp_path: Path) -> ZitadelSettings:
    private_pem, _ = make_key_pair(2048)
    sink = tmp_path / "sink"
    sink.mkdir(mode=0o700, exist_ok=True)
    return ZitadelSettings(
        base_url=ORIGIN,
        user_id=SERVICE_USER,
        private_key_file=str(tmp_path / "k"),
        key_id="42",
        key=build_key_material(user_id=SERVICE_USER, key_id="42", pem=private_pem),
        secret_sink=SecretSink.load(str(sink)),
    )


def _server(tmp_path: Path, recorder: Recorder, *, audit: Path | None = None):
    settings = _settings(tmp_path)
    recorder._settings = settings
    return build_server(
        settings=settings,
        gate=load_gate({"ZITADEL_MCP_MODE": "apply", "ZITADEL_MCP_APPROVAL": "agent"}),
        verifier=None,
        replay_store=None,
        client_factory=lambda _settings: recorder,
        audit=AuditSink(str(audit) if audit else None),
    )


async def _call(server, name: str, arguments: dict) -> tuple[dict, bool]:
    from mcp.types import CallToolResult

    result = await server.call_tool(name, arguments)
    if isinstance(result, CallToolResult):
        return result.structured_content or {}, bool(result.is_error)
    if isinstance(result, tuple):
        return (result[1] or {}), False
    return result or {}, False


async def test_dispatch_executes_the_new_writes_and_never_echoes_a_credential(tmp_path):
    recorder = _pat_recorder(tmp_path)
    audit = tmp_path / "audit.jsonl"
    server = _server(tmp_path, recorder, audit=audit)
    payload, is_error = await _call(
        server, "zitadel_create_personal_access_token", {"user_id": MACHINE_USER, "expiration_date": EXPIRES}
    )
    assert is_error is False, payload
    token = "pat-token-value-SHOULD-NOT-LEAK"
    assert token not in json.dumps(payload)
    assert token not in audit.read_text()
    lines = [json.loads(line) for line in audit.read_text().splitlines()]
    assert lines[-1]["operation"] == "zitadel_create_personal_access_token"
    assert lines[-1]["outcome"] == "ok"
    assert lines[-1]["resultNote"] == "response contained a secret; value not logged"


async def test_dispatch_refuses_a_past_expiry_before_any_provider_write(tmp_path):
    recorder = _pat_recorder(tmp_path)
    server = _server(tmp_path, recorder)
    payload, is_error = await _call(
        server,
        "zitadel_create_personal_access_token",
        {"user_id": MACHINE_USER, "expiration_date": "2001-01-01T00:00:00Z"},
    )
    assert is_error is True
    assert payload["error"]["code"] == "invalid_request"
    assert payload["error"]["field"] == "expiration_date"
    assert recorder.calls == []
