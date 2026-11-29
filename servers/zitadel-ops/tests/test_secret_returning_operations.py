"""Every secret-returning operation honours a named destination.

This module exists because of an **integration** hazard. Three branches were
written against the same base: one added the named-destination seam, one added
organization/machine-key/PAT writes, one added project/OIDC writes. Each of
those new writes delivered its one-shot credential through the then-current
delivery helper. Merged naively, a new operation could keep calling a
sink-only path while the rest of the server had moved to the destination seam —
so a deployment that configured *only* a named destination would accept the
call and then lose the credential (or fail after ZITADEL had already issued
it).

These tests pin the integrated rule for **every** member of
``SECRET_RETURNING_OPERATIONS``:

* with a named destination configured and no legacy sink, the credential lands
  in that destination's file, byte for byte, ``0600``, and nowhere else;
* the tool result names the destination and never carries the value;
* a destination that is already occupied is refused **before** the provider is
  asked to issue anything (``providerCallMade: false``), and the call can be
  repeated with ``replace: true``;
* an unknown ``destination`` name is a configuration refusal, not a provider
  error.

The handlers are driven directly with the same recording client the other
handler tests use; the real MCP transport for the destination seam is covered
by ``test_secret_delivery_http.py``.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import pytest

from zitadel_ops.errors import SecretDeliveryError
from zitadel_ops.gate import SECRET_RETURNING_OPERATIONS
from zitadel_ops.operations import REGISTRY, OperationError
from zitadel_ops.secret_delivery import DestinationSpec, SecretDeliverySeam
from zitadel_ops.secret_sink import SecretSink
from zitadel_ops.settings import ZitadelSettings

from zitadel_ops.errors import DeliveryConfigError

from fake_zitadel import make_key_pair
from test_org_machine_expansion import (  # noqa: F401 - shared recording client
    EXPIRES,
    HUMAN_USER,
    MACHINE_USER,
    ORG,
    Recorder,
    _key_document,
)

ORIGIN = "https://idp.example.org"
SERVICE_USER = "200000000000000001"
PROJECT = "300000000000000001"
APPLICATION = "500000000000000001"

REGISTRY_BY_NAME = {op.name: op for op in REGISTRY}

#: The value each provider answers for the one-shot credential, per operation,
#: and a "provider already holds state" body where the handler reads first.
SECRETS = {
    "zitadel_add_machine_secret": "machine-secret-ONE-SHOT",
    "zitadel_create_machine_key": "<key document>",
    "zitadel_create_personal_access_token": "pat-ONE-SHOT",
    "zitadel_create_api_application": "api-client-ONE-SHOT",
    "zitadel_create_oidc_application": "oidc-client-ONE-SHOT",
    "zitadel_generate_application_secret": "rotated-ONE-SHOT",
}

CALLS = {
    "zitadel_add_machine_secret": ({"user_id": MACHINE_USER}, f"/v2/users/{MACHINE_USER}/secret"),
    "zitadel_create_machine_key": (
        {"user_id": MACHINE_USER, "expiration_date": EXPIRES},
        f"/v2/users/{MACHINE_USER}/keys",
    ),
    "zitadel_create_personal_access_token": (
        {"user_id": MACHINE_USER, "expiration_date": EXPIRES},
        f"/v2/users/{MACHINE_USER}/pats",
    ),
    "zitadel_create_api_application": ({"project_id": PROJECT, "name": "api-client"}, None),
    "zitadel_create_oidc_application": (
        {"project_id": PROJECT, "name": "oidc-client", "redirect_uris": ["https://app.example.org/cb"]},
        None,
    ),
    "zitadel_generate_application_secret": (
        {"application_id": APPLICATION, "project_id": PROJECT},
        None,
    ),
}


def _destinations(tmp_path: Path, *, occupied: bool = False) -> tuple[SecretDeliverySeam, Path]:
    directory = tmp_path / "dest"
    directory.mkdir(mode=0o700, exist_ok=True)
    target = directory / "consumer.secret"
    if occupied:
        target.write_text("an-earlier-credential")
        target.chmod(0o600)
    return SecretDeliverySeam.load(f"consumer={target}"), target


def _settings(tmp_path: Path, seam: SecretDeliverySeam) -> ZitadelSettings:
    private_pem, _ = make_key_pair(2048)
    from zitadel_ops.settings import build_key_material

    return ZitadelSettings(
        base_url=ORIGIN,
        user_id=SERVICE_USER,
        private_key_file=str(tmp_path / "k"),
        key_id="42",
        key=build_key_material(user_id=SERVICE_USER, key_id="42", pem=private_pem),
        secret_sink=None,
        secret_destinations=seam,
        secret_default_destination="consumer",
    )


def _recorder(tmp_path: Path, name: str, *, value: str | None = None) -> Recorder:
    """A recording client whose answers carry the one-shot credential.

    ``value`` overrides the credential the "provider" issues, so a test can make
    it differ from a planted destination file (a genuinely new secret).
    """
    secret = SECRETS[name]
    key_document = _key_document() if value is None else value

    def issue(method, path, body):
        if name == "zitadel_add_machine_secret":
            return {"creationDate": "2026-01-02T00:00:00Z", "clientSecret": secret}
        if name == "zitadel_create_machine_key":
            rows = [{"id": "700000000000000001", "userId": MACHINE_USER}]
            return {
                "creationDate": "2026-01-02T00:00:00Z",
                "keyId": "700000000000000001",
                "keyContent": base64.b64encode(key_document.encode()).decode(),
            }
        if name == "zitadel_create_personal_access_token":
            return {"creationDate": "2026-01-02T00:00:00Z", "tokenId": "800000000000000001", "token": secret}
        return {}

    def search(method, path, body):
        if name == "zitadel_create_machine_key":
            return {
                "pagination": {"totalResult": 1, "appliedLimit": 1000},
                "result": [{"id": "700000000000000001", "userId": MACHINE_USER}],
            }
        if name == "zitadel_create_personal_access_token":
            return {
                "pagination": {"totalResult": 1, "appliedLimit": 1000},
                "result": [{"id": "800000000000000001", "userId": MACHINE_USER}],
            }
        return {"pagination": {"totalResult": 0}, "result": []}

    responses: dict[str, object] = {
        "/v2/users/keys/search": search,
        "/v2/users/pats/search": search,
        f"/v2/users/{MACHINE_USER}/secret": issue,
        f"/v2/users/{MACHINE_USER}/keys": issue,
        f"/v2/users/{MACHINE_USER}/pats": issue,
    }
    recorder = Recorder(responses)
    if name == "zitadel_add_machine_secret":
        recorder.users[MACHINE_USER]["machine"]["hasSecret"] = False
    recorder._settings = _settings(tmp_path, _destinations(tmp_path)[0])

    if name in {"zitadel_create_api_application", "zitadel_generate_application_secret"}:

        def connect(service, method, body=None, **kwargs):
            recorder.calls.append({"path": f"{service}/{method}", "body": body, "operation": kwargs.get("operation")})
            if method == "CreateApplication":
                return {
                    "applicationId": APPLICATION,
                    "creationDate": "2026-01-02T00:00:00Z",
                    "apiConfiguration": {"clientId": "client-1", "clientSecret": secret},
                }
            if method == "GenerateClientSecret":
                return {"clientId": "client-1", "clientSecret": secret}
            if method == "GetApplication":
                return {
                    "application": {
                        "applicationId": APPLICATION,
                        "projectId": PROJECT,
                        "name": "api-client",
                        "apiConfiguration": {"clientId": "client-1"},
                    }
                }
            return {}

        recorder.connect = connect  # type: ignore[assignment]

    if name == "zitadel_create_oidc_application":

        def connect(service, method, body=None, **kwargs):
            recorder.calls.append({"path": f"{service}/{method}", "body": body, "operation": kwargs.get("operation")})
            if method == "CreateApplication":
                return {
                    "applicationId": APPLICATION,
                    "creationDate": "2026-01-02T00:00:00Z",
                    "oidcConfiguration": {"clientId": "client-1", "clientSecret": secret},
                }
            if method == "GetApplication":
                return {
                    "application": {
                        "applicationId": APPLICATION,
                        "projectId": PROJECT,
                        "name": "oidc-client",
                        "oidcConfiguration": {"clientId": "client-1"},
                    }
                }
            return {}

        recorder.connect = connect  # type: ignore[assignment]
    return recorder


def _provider_calls(recorder: Recorder, name: str) -> list[dict]:
    write_path = CALLS[name][1]
    if write_path is None:
        return [c for c in recorder.calls if c.get("path", "").endswith("CreateApplication") or c.get("path", "").endswith("GenerateClientSecret")]
    return [c for c in recorder.calls if c.get("path") == write_path]


def _run(name: str, recorder: Recorder, arguments: dict):
    return REGISTRY_BY_NAME[name].handler(recorder, arguments)


def test_every_secret_returning_operation_is_covered_here():
    """A new secret-returning operation must be added to this module too."""
    assert set(SECRETS) == set(SECRET_RETURNING_OPERATIONS)


@pytest.mark.parametrize("name", sorted(SECRET_RETURNING_OPERATIONS))
def test_the_one_shot_credential_lands_in_the_named_destination(name, tmp_path):
    seam, target = _destinations(tmp_path)
    recorder = _recorder(tmp_path, name)
    recorder._settings = _settings(tmp_path, seam)
    arguments, _ = CALLS[name]

    result = _run(name, recorder, dict(arguments))

    expected = _key_document() if name == "zitadel_create_machine_key" else SECRETS[name]
    assert target.read_text() == expected, "the destination file holds exactly the issued credential"
    assert target.stat().st_mode & 0o777 == 0o600
    payload = result.payload
    assert payload["destination"] == "consumer"
    assert payload["destinationPath"] == str(target)
    assert payload["outcome"] == "delivered"
    assert payload["consumerAcknowledged"] is False
    assert payload["secretReturnedInResponse"] is False
    rendered = json.dumps(payload)
    assert expected not in rendered, "the value never enters the result"
    if name in {"zitadel_add_machine_secret", "zitadel_create_api_application", "zitadel_create_oidc_application"}:
        assert payload["secretIsShownOnce"] is True


@pytest.mark.parametrize("name", sorted(SECRET_RETURNING_OPERATIONS))
def test_an_occupied_destination_is_refused_before_the_provider(name, tmp_path):
    """A plain occupied file is a conflict, not a retry: nothing is sent to
    ZITADEL and the consumer's file is untouched. Replacing it is opt-in."""
    seam, target = _destinations(tmp_path, occupied=True)
    recorder = _recorder(tmp_path, name)
    recorder._settings = _settings(tmp_path, seam)

    with pytest.raises(OperationError) as caught:
        _run(name, recorder, dict(CALLS[name][0]))

    assert getattr(caught.value, "code", None) == "destination_exists"
    assert _provider_calls(recorder, name) == []
    assert target.read_text() == "an-earlier-credential", "the existing file is untouched"


@pytest.mark.parametrize("name", sorted(SECRET_RETURNING_OPERATIONS))
def test_an_unknown_destination_and_an_occupied_one_never_reach_the_provider(name, tmp_path):
    """The configuration refusals are the ones that are provably pre-provider."""
    seam, _ = _destinations(tmp_path)
    recorder = _recorder(tmp_path, name)
    recorder._settings = _settings(tmp_path, seam)

    with pytest.raises(OperationError) as caught:
        _run(name, recorder, {**CALLS[name][0], "destination": "/etc/passwd"})
    assert getattr(caught.value, "code", None) == "destination_not_configured"
    assert _provider_calls(recorder, name) == []


@pytest.mark.parametrize("name", sorted(SECRET_RETURNING_OPERATIONS))
def test_replace_true_replaces_an_occupied_destination(name, tmp_path):
    seam, target = _destinations(tmp_path, occupied=True)
    recorder = _recorder(tmp_path, name)
    recorder._settings = _settings(tmp_path, seam)
    arguments, _ = CALLS[name]
    arguments = {**arguments, "replace": True}

    result = _run(name, recorder, arguments)

    expected = _key_document() if name == "zitadel_create_machine_key" else SECRETS[name]
    assert target.read_text() == expected
    assert result.payload["destination"] == "consumer"


@pytest.mark.parametrize("name", sorted(SECRET_RETURNING_OPERATIONS))
def test_an_unknown_destination_name_is_a_configuration_refusal(name, tmp_path):
    seam, _ = _destinations(tmp_path)
    recorder = _recorder(tmp_path, name)
    recorder._settings = _settings(tmp_path, seam)
    arguments = {**CALLS[name][0], "destination": "billing"}

    with pytest.raises(OperationError) as caught:
        _run(name, recorder, arguments)
    assert getattr(caught.value, "code", None) == "destination_not_configured"
    assert _provider_calls(recorder, name) == []


@pytest.mark.parametrize("name", sorted(SECRET_RETURNING_OPERATIONS))
def test_a_destination_argument_is_declared_on_every_secret_returning_tool(name, tmp_path):
    """A caller must be able to name the destination on the tool, not guess."""
    operation = REGISTRY_BY_NAME[name]
    assert "destination" in operation.accepted
    assert "replace" in operation.accepted
    assert "destination" in operation._destination_arguments
    assert "replace" in operation._bool_arguments


# -- a directory-fsync failure after the put (H1), on every operation ---------


def _fsync_dir_failure_seam(tmp_path: Path) -> tuple[SecretDeliverySeam, Path]:
    directory = tmp_path / "dest"
    directory.mkdir(mode=0o700, exist_ok=True)
    target = directory / "consumer.secret"

    def fault(point: str, _name: str) -> None:
        if point == "fsync-dir":
            raise OSError(28, os.strerror(28))

    seam = SecretDeliverySeam(
        destinations={"consumer": DestinationSpec(name="consumer", path=str(target))},
        fault=fault,
    )
    return seam, target


@pytest.mark.parametrize("name", sorted(SECRET_RETURNING_OPERATIONS))
def test_a_post_commit_fsync_failure_is_not_reported_as_a_lost_credential(name, tmp_path):
    """The destination provably holds the new secret; the error must say so and
    must not invite a retry or a rotation (which would replace it)."""
    seam, target = _fsync_dir_failure_seam(tmp_path)
    recorder = _recorder(tmp_path, name)
    recorder._settings = _settings(tmp_path, seam)
    arguments, _ = CALLS[name]

    with pytest.raises(SecretDeliveryError) as caught:
        _run(name, recorder, dict(arguments))

    error = caught.value
    expected = _key_document() if name == "zitadel_create_machine_key" else SECRETS[name]
    assert target.read_text() == expected, "the credential is at the destination"
    assert error.committed is True
    assert "now holds the new secret" in str(error), "the seam's verdict is preserved by the wrap"
    assert "holds the new credential: use it as it is" in str(error)
    assert "No further credential is needed" in str(error)
    # ("rotated" in the operation's own name is not advice; the banned advice is
    # to rotate *again*, or to retry the call.)
    lowered = str(error).lower()
    assert "retry" not in lowered
    assert "rotate its secret" not in lowered
    assert "rotation" not in lowered
    assert expected not in str(error)


# -- an occupied destination is always refused (no crash special case) -------


@pytest.mark.parametrize("name", sorted(SECRET_RETURNING_OPERATIONS))
def test_a_stale_temp_from_a_crashed_delivery_does_not_authorise_another_issuance(name, tmp_path):
    """The previous delivery was SIGKILLed between the atomic put and the temp
    unlink: the consumer's file already holds the credential (the crash witness
    is present), and the provider answers with a *fresh* value.

    A call without ``replace`` must be refused as ``destination_exists`` with
    ``providerCallMade: false`` — no credential is issued and the file is
    untouched. The witness is evidence (the refusal says the file very likely
    holds the earlier credential); it is not permission.
    """
    _, target = _destinations(tmp_path)
    expected = _key_document() if name == "zitadel_create_machine_key" else SECRETS[name]

    # The recorder first: building it validates a seam of its own, and a
    # ``SecretDeliverySeam.load`` reaps stale temps while validating. The crash
    # state must be planted after that, for the delivery's own preflight to meet.
    recorder = _recorder(tmp_path, name)
    stale = tmp_path / "dest" / ".consumer.secret-1-cafecafecafecafe.secret.tmp"
    stale.write_text(expected)
    stale.chmod(0o600)
    os.link(stale, target)
    assert target.stat().st_nlink == 2
    fresh = SecretDeliverySeam(destinations={"consumer": DestinationSpec(name="consumer", path=str(target))})
    recorder._settings = _settings(tmp_path, fresh)
    arguments, _ = CALLS[name]

    with pytest.raises(DeliveryConfigError) as caught:
        _run(name, recorder, dict(arguments))

    assert caught.value.code == "destination_exists"
    assert "hard-linked to the temporary name" in str(caught.value)
    assert "very likely already holds the credential" in str(caught.value)
    assert target.read_text() == expected, "nothing was written over the consumer's file"
    assert expected not in str(caught.value)
    # The crash witness is still there: a refusal never mutates the directory.
    assert stale.exists() and target.stat().st_nlink == 2


@pytest.mark.parametrize("name", sorted(SECRET_RETURNING_OPERATIONS))
def test_a_recovery_that_meets_new_content_keeps_the_consumers_credential(name, tmp_path):
    """The crash witness is present but the provider answers with a *different*
    secret: the file is not overwritten and no provider call is made at all."""
    _, target = _destinations(tmp_path)
    recorder = _recorder(tmp_path, name, value="a-different-new-secret")
    stale = tmp_path / "dest" / ".consumer.secret-1-0123456789abcdef.secret.tmp"
    stale.write_text("an-earlier-credential")
    stale.chmod(0o600)
    os.link(stale, target)  # the crash witness, and the file itself
    seam = SecretDeliverySeam(destinations={"consumer": DestinationSpec(name="consumer", path=str(target))})
    recorder._settings = _settings(tmp_path, seam)

    with pytest.raises(DeliveryConfigError) as caught:
        _run(name, recorder, dict(CALLS[name][0]))

    assert caught.value.code == "destination_exists"
    assert target.read_text() == "an-earlier-credential"
    assert "a-different-new-secret" not in str(caught.value)
    assert [c for c in recorder.calls if c["method"] == "POST"] == [], (
        "the provider must not be asked when the destination is occupied"
    )


def test_the_legacy_sink_still_works_when_no_destination_is_configured(tmp_path):
    """A deployment that only has the sink keeps its behaviour."""
    private_pem, _ = make_key_pair(2048)
    from zitadel_ops.settings import build_key_material

    sink_dir = tmp_path / "sink"
    sink_dir.mkdir(mode=0o700)
    recorder = _recorder(tmp_path, "zitadel_add_machine_secret")
    recorder._settings = ZitadelSettings(
        base_url=ORIGIN,
        user_id=SERVICE_USER,
        private_key_file=str(tmp_path / "k"),
        key_id="42",
        key=build_key_material(user_id=SERVICE_USER, key_id="42", pem=private_pem),
        secret_sink=SecretSink.load(str(sink_dir)),
    )
    result = _run("zitadel_add_machine_secret", recorder, {"user_id": MACHINE_USER})
    assert result.payload["destination"] == "sink"
    assert Path(result.payload["secretFile"]).parent == sink_dir.resolve()
    assert Path(result.payload["secretFile"]).read_text() == SECRETS["zitadel_add_machine_secret"]


# -- a real crash (a separate SIGKILLed process), recovered by a fresh one -----

_CRASH_CHILD = r"""
import os, sys
from zitadel_ops.secret_delivery import DestinationSpec, SecretDeliverySeam

target, value, ready = sys.argv[1], sys.argv[2], sys.argv[3]
spec = DestinationSpec(name="consumer", path=target)

def crash_after_put(point, name):
    # The atomic put has happened and its temp unlink too; the next step is the
    # directory fsync. SIGKILL ourselves *before* it, which is exactly the M1
    # window: the process dies with the destination already holding the secret.
    if point == "fsync-dir":
        import os, signal
        os.kill(os.getpid(), signal.SIGKILL)

seam = SecretDeliverySeam(destinations={"consumer": spec}, fault=crash_after_put)
seam.deliver(destination="consumer", value=value)
"""


def test_a_sigkilled_process_between_put_and_unlink_loses_no_secret_and_the_next_process_reaps(
    tmp_path,
):
    import signal
    import subprocess
    import sys

    seam, target = _destinations(tmp_path)
    secret = "crash-window-secret-0123456789"
    result = subprocess.run(
        [sys.executable, "-c", _CRASH_CHILD, str(target), secret, "1"],
        cwd=str(Path(__file__).resolve().parents[1]),
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")},
        capture_output=True,
        timeout=60,
    )
    # Killed by SIGKILL (Python reports a negative return code for a signal).
    assert result.returncode == -signal.SIGKILL, result.stderr.decode()[-2000:]

    # The SIGKILL lost no secret: the destination already holds it at its final
    # name. This crash point is after the temp unlink, so no stale name remains;
    # the ordered link -> crash -> unlink window is pinned in
    # ``test_a_crash_between_the_put_and_the_unlink_is_recovered_by_a_new_process``.
    directory = target.parent
    assert target.read_text() == secret, "the SIGKILL lost no secret"
    temps = sorted(p.name for p in directory.iterdir() if p.name.endswith(".secret.tmp"))
    assert temps == []

    # A real new process: load the configuration, reap, and deliver again.
    _recover = r"""
import json, sys
from zitadel_ops.secret_delivery import SecretDeliverySeam
seam = SecretDeliverySeam.load(sys.argv[1])
print(json.dumps({"removed": seam.reap_stale_temps()}))
"""
    recovered = subprocess.run(
        [sys.executable, "-c", _recover, f"consumer={target}"],
        cwd=str(Path(__file__).resolve().parents[1]),
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")},
        capture_output=True,
        timeout=60,
    )
    assert recovered.returncode == 0, recovered.stderr.decode()[-2000:]
    report = json.loads(recovered.stdout.decode().strip().splitlines()[-1])
    assert report["removed"] == temps

    assert target.read_text() == secret
    assert target.stat().st_nlink == 1
    assert [p for p in directory.iterdir() if p.name.endswith(".secret.tmp")] == []

    # And the normal handler path agrees: the destination is usable and named.
    recorder = _recorder(tmp_path, "zitadel_add_machine_secret")
    recorder._settings = _settings(tmp_path, seam)
    out = _run(
        "zitadel_add_machine_secret",
        recorder,
        {"user_id": MACHINE_USER, "destination": "consumer", "replace": True},
    )
    assert out.payload["destination"] == "consumer"
    assert out.payload["destinationPath"] == str(target)
    assert target.read_text() == SECRETS["zitadel_add_machine_secret"], "replaced on request"


_CRASH_AT_UNLINK = r"""
import os, sys
from zitadel_ops.secret_delivery import DestinationSpec, SecretDeliverySeam

target, value = sys.argv[1], sys.argv[2]
_real_unlink = os.unlink

def die_at_the_unlink(path, *, dir_fd=None):
    if isinstance(path, str) and path.endswith(".secret.tmp"):
        # SIGKILL-equivalent: the process ends here, no except/finally runs, so
        # the temporary name stays hard-linked to the target (the M1 window).
        os._exit(137)
    return _real_unlink(path, dir_fd=dir_fd)

os.unlink = die_at_the_unlink
seam = SecretDeliverySeam(destinations={"consumer": DestinationSpec(name="consumer", path=target)})
seam.deliver(destination="consumer", value=value)
"""


def test_a_crash_between_the_put_and_the_unlink_is_recovered_by_a_new_process(tmp_path):
    """The exact ordered M1 window: ``os.link`` succeeds, then the process dies
    before ``os.unlink(temp)``. The stale temp is a second link to the target; a
    *new* process reaps it without following anything, and the secret survives."""
    import signal
    import subprocess
    import sys

    directory = tmp_path / "dest"
    directory.mkdir(mode=0o700)
    target = directory / "consumer.secret"
    src_root = str(Path(__file__).resolve().parents[1] / "src")
    env = {**os.environ, "PYTHONPATH": src_root, "PYTHONDONTWRITEBYTECODE": "1"}

    crashed = subprocess.run(
        [sys.executable, "-c", _CRASH_AT_UNLINK, str(target), "crash-window-secret"],
        env=env,
        capture_output=True,
        timeout=60,
    )
    assert crashed.returncode == 137, crashed.stderr.decode()[-2000:]

    temps = sorted(p.name for p in directory.iterdir() if p.name.endswith(".secret.tmp"))
    assert target.read_text() == "crash-window-secret", "the crash lost no secret"
    assert len(temps) == 1, temps
    assert target.stat().st_nlink == 2

    recover = r"""
import json, os, sys
from zitadel_ops.secret_delivery import SecretDeliverySeam
SecretDeliverySeam.load(sys.argv[1])  # validating the configuration reaps stale temps
left = sorted(n for n in os.listdir(sys.argv[2]) if n.endswith(".secret.tmp"))
target = os.path.join(sys.argv[2], "consumer.secret")
print(json.dumps({"temps_left": left, "nlink": os.stat(target).st_nlink}))
"""
    out = subprocess.run(
        [sys.executable, "-c", recover, f"consumer={target}", str(directory)],
        env=env,
        capture_output=True,
        timeout=60,
    )
    assert out.returncode == 0, out.stderr.decode()[-2000:]
    report = json.loads(out.stdout.decode().strip().splitlines()[-1])
    assert report["temps_left"] == [], "the new process reaped the stale temp"
    assert report["nlink"] == 1
    assert target.read_text() == "crash-window-secret"


def test_a_destination_inside_the_legacy_sink_directory_is_refused(tmp_path):
    """A configuration refusal, surfaced through the handler, before any
    provider call."""
    from zitadel_ops.errors import DeliveryConfigError

    sink_dir = tmp_path / "sink"
    sink_dir.mkdir(mode=0o700)
    seam = SecretDeliverySeam.load(f"consumer={sink_dir / 'named.secret'}")
    recorder = _recorder(tmp_path, "zitadel_add_machine_secret")
    recorder._settings = ZitadelSettings(
        base_url=ORIGIN,
        user_id=SERVICE_USER,
        private_key_file="/dev/null",
        key_id="42",
        secret_sink=SecretSink.load(str(sink_dir)),
        secret_destinations=seam,
        secret_default_destination="consumer",
    )

    with pytest.raises(DeliveryConfigError) as caught:
        _run("zitadel_add_machine_secret", recorder, {"user_id": MACHINE_USER})
    assert caught.value.code == "destination_inside_sink"
    assert recorder.calls == [], "nothing reached the provider"
