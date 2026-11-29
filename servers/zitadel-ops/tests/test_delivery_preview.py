"""Review findings B1 and M2: what a ``dry_run`` delivery preview claims.

``writesAnything`` in a plan's ``delivery`` block answers one question — *would
executing this exact call, as given, write a secret file?* — and it must agree
with what the handler's own preflight would do, because an agent reads the plan
to decide whether to execute. Before the fix it was hard-coded ``True`` for
every resolvable destination, so an occupied destination (whose execution is
refused before ZITADEL is asked) and an interrupted delivery (whose execution is
a no-op) both told the agent a file would be written.

Each property is checked at the MCP ``tools/call`` entry point — the surface a
caller uses — not at the internal helper. The HTTP transport is covered by
``test_delivery_preview_http.py``.

M2 — the documented resolution order (an explicit ``destination`` name, then
``ZITADEL_MCP_SECRET_DEFAULT_DESTINATION``, then the only configured
destination, then the legacy sink) is pinned against the resolver itself, and a
destination inside the sink directory is refused rather than moved or guessed.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from zitadel_ops.delivery import DeliveryConfigError, resolve_target
from zitadel_ops.gate import load_gate
from zitadel_ops.secret_delivery import SecretDeliverySeam
from zitadel_ops.secret_sink import SecretSink
from zitadel_ops.server import AuditSink, build_server
from zitadel_ops.settings import ZitadelSettings

from fake_zitadel import make_key_pair
from test_server import FakeClient, ORIGIN, SERVICE_USER, call

pytestmark = pytest.mark.anyio

MACHINE_USER = "200000000000000002"


def _private_dir(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.chmod(0o700)
    return path


def _settings(
    tmp_path: Path,
    *,
    destinations: dict[str, Path] | None = None,
    default: str | None = None,
    sink: Path | None = None,
) -> ZitadelSettings:
    private_pem, _ = make_key_pair(2048)
    seam = (
        SecretDeliverySeam.load(",".join(f"{name}={path}" for name, path in destinations.items()))
        if destinations
        else None
    )
    return ZitadelSettings(
        base_url=ORIGIN,
        user_id=SERVICE_USER,
        private_key_file=str(tmp_path / "k"),
        key_id="42",
        key=None,
        secret_sink=SecretSink.load(str(sink)) if sink else None,
        secret_destinations=seam,
        secret_default_destination=default,
    )


def _server(settings: ZitadelSettings, workdir: Path):
    client = FakeClient()
    client._settings = settings
    client.users[MACHINE_USER] = {
        "userId": MACHINE_USER,
        "state": "USER_STATE_ACTIVE",
        "machine": {"name": "svc"},
    }
    server = build_server(
        settings=settings,
        gate=load_gate({"ZITADEL_MCP_MODE": "apply", "ZITADEL_MCP_APPROVAL": "agent"}),
        verifier=None,
        replay_store=None,
        client_factory=lambda _settings: client,
        audit=AuditSink(str(workdir / "audit.jsonl")),
    )
    return server, client


async def _plan(server, arguments: dict) -> dict:
    payload, is_error = await call(server, "zitadel_add_machine_secret", {**arguments, "dry_run": True})
    assert is_error is False, payload
    assert payload["executed"] is False
    return payload


# -- B1: an occupied destination writes nothing -----------------------------


async def test_a_plan_for_an_occupied_destination_says_nothing_would_be_written(tmp_path):
    dest_dir = _private_dir(tmp_path / "dest")
    target = dest_dir / "app-client.secret"
    target.write_text("the-credential-the-consumer-uses-today")
    target.chmod(0o600)
    settings = _settings(tmp_path, destinations={"app": target})
    server, client = _server(settings, tmp_path)

    plan = await _plan(server, {"user_id": MACHINE_USER, "destination": "app"})

    delivery = plan["delivery"]
    assert delivery["resolvable"] is True
    assert delivery["target"]["name"] == "app"
    assert delivery["existing"] is True
    assert delivery["code"] == "destination_exists"
    assert delivery["wouldWrite"] is False
    assert delivery["writesAnything"] is False, "execution is refused before ZITADEL is asked"
    assert client.calls == [], "a plan contacts nothing"
    assert target.read_text() == "the-credential-the-consumer-uses-today"

    # And executing it is refused exactly as the plan said, with no provider call.
    refused, is_error = await call(server, "zitadel_add_machine_secret", {"user_id": MACHINE_USER, "destination": "app"})
    assert is_error is True
    assert refused["error"]["code"] == "destination_exists"
    assert refused["error"]["providerCallMade"] is False
    assert client.calls == []


async def test_a_plan_with_replace_on_an_occupied_destination_says_it_would_write(tmp_path):
    dest_dir = _private_dir(tmp_path / "dest")
    target = dest_dir / "app-client.secret"
    target.write_text("an-earlier-credential")
    target.chmod(0o600)
    settings = _settings(tmp_path, destinations={"app": target})
    server, _ = _server(settings, tmp_path)

    delivery = (await _plan(server, {"user_id": MACHINE_USER, "destination": "app", "replace": True}))["delivery"]

    assert delivery["resolvable"] is True
    assert delivery["existing"] is True
    assert delivery["writesAnything"] is True
    assert "code" not in delivery


async def test_a_plan_for_a_missing_destination_says_it_would_write(tmp_path):
    dest_dir = _private_dir(tmp_path / "dest")
    settings = _settings(tmp_path, destinations={"app": dest_dir / "app-client.secret"})
    server, _ = _server(settings, tmp_path)

    delivery = (await _plan(server, {"user_id": MACHINE_USER, "destination": "app"}))["delivery"]

    assert delivery["writesAnything"] is True
    assert delivery["existing"] is False
    assert list(dest_dir.iterdir()) == []


async def test_a_plan_for_an_interrupted_delivery_says_it_refuses(tmp_path):
    """A crash witness is reported as evidence, and the plan still refuses.

    The file very likely holds the credential the interrupted delivery wrote,
    but executing the call would be refused before ZITADEL is asked, so the
    plan must not claim a no-op or a write.
    """
    dest_dir = _private_dir(tmp_path / "dest")
    target = dest_dir / "app-client.secret"
    # Settings first: ``SecretDeliverySeam.load`` validates the directory and
    # reaps stale temps, so the crash state has to be planted after it.
    settings = _settings(tmp_path, destinations={"app": target})
    target.write_text("what-the-interrupted-delivery-wrote")
    target.chmod(0o600)
    # The exact on-disk witness of a SIGKILL between link and unlink: a temp name
    # for this destination that is a second hard link to the very same inode.
    witness = dest_dir / f".{target.name}-{'ab' * 16}.secret.tmp"
    os.link(target, witness)
    assert target.stat().st_nlink == 2

    server, client = _server(settings, tmp_path)

    delivery = (await _plan(server, {"user_id": MACHINE_USER, "destination": "app"}))["delivery"]

    assert delivery["resolvable"] is True
    assert delivery["interruptedDeliveryDetected"] is True
    assert delivery["wouldWrite"] is False
    assert delivery["writesAnything"] is False
    assert delivery["code"] == "destination_exists"
    note = delivery["note"]
    assert "no secret is issued" in note
    assert "very likely already holds the credential" in note
    assert "no-op" not in note, "the plan must not promise a provider no-op"
    assert "unchanged" not in note
    assert client.calls == []
    assert target.read_text() == "what-the-interrupted-delivery-wrote"


async def test_a_plan_for_an_unconfigured_name_is_not_resolvable(tmp_path):
    dest_dir = _private_dir(tmp_path / "dest")
    settings = _settings(tmp_path, destinations={"app": dest_dir / "app-client.secret"})
    server, _ = _server(settings, tmp_path)

    delivery = (await _plan(server, {"user_id": MACHINE_USER, "destination": "billing"}))["delivery"]

    assert delivery["resolvable"] is False
    assert delivery["code"] == "destination_not_configured"
    assert delivery["writesAnything"] is False
    # The refusal names the configured names and never invents a path.
    assert "app" in delivery["reason"]


async def test_a_plan_for_a_sink_with_replace_says_it_would_not_write(tmp_path):
    sink = _private_dir(tmp_path / "sink")
    settings = _settings(tmp_path, sink=sink)
    server, _ = _server(settings, tmp_path)

    delivery = (await _plan(server, {"user_id": MACHINE_USER, "replace": True}))["delivery"]

    assert delivery["resolvable"] is True
    assert delivery["code"] == "replace_not_supported"
    assert delivery["writesAnything"] is False
    assert list(sink.iterdir()) == []


async def test_a_plan_for_a_call_that_issues_no_secret_does_not_apply(tmp_path):
    dest_dir = _private_dir(tmp_path / "dest")
    settings = _settings(tmp_path, destinations={"app": dest_dir / "app.client.secret"})
    server, _ = _server(settings, tmp_path)

    plan = await call(
        server,
        "zitadel_create_api_application",
        {
            "project_id": "300000000000000001",
            "name": "pk-jwt",
            "auth_method_type": "API_AUTH_METHOD_TYPE_PRIVATE_KEY_JWT",
            "dry_run": True,
        },
    )
    payload, is_error = plan
    assert is_error is False, payload
    assert payload["delivery"] == {
        "applies": False,
        "reason": "this call issues no provider-created secret, so no destination is written",
        "writesAnything": False,
    }


# -- M2: the documented resolution order is the implemented one -------------


def _resolver_settings(tmp_path: Path, **kwargs) -> ZitadelSettings:
    return _settings(tmp_path, **kwargs)


def test_resolution_order_explicit_name_beats_the_default(tmp_path):
    dest_dir = _private_dir(tmp_path / "dest")
    settings = _resolver_settings(
        tmp_path,
        destinations={"app": dest_dir / "a.secret", "billing": dest_dir / "b.secret"},
        default="app",
    )
    assert resolve_target(settings, "billing").name == "billing"
    assert resolve_target(settings, None).name == "app"


def test_resolution_order_default_beats_the_only_destination(tmp_path):
    """With two destinations the default decides; with one it is the default."""
    dest_dir = _private_dir(tmp_path / "dest")
    settings = _resolver_settings(
        tmp_path,
        destinations={"app": dest_dir / "a.secret", "billing": dest_dir / "b.secret"},
        default="billing",
    )
    assert resolve_target(settings, None).name == "billing"
    only = _resolver_settings(tmp_path / "only", destinations={"app": dest_dir / "a.secret"})
    assert resolve_target(only, None).name == "app"


def test_resolution_order_several_destinations_without_a_default_is_refused(tmp_path):
    dest_dir = _private_dir(tmp_path / "dest")
    settings = _resolver_settings(
        tmp_path,
        destinations={"app": dest_dir / "a.secret", "billing": dest_dir / "b.secret"},
    )
    with pytest.raises(DeliveryConfigError) as caught:
        resolve_target(settings, None)
    assert caught.value.code == "destination_required"


def test_resolution_order_named_destinations_beat_the_sink(tmp_path):
    """A named destination wins over the legacy sink; the sink is the fallback."""
    dest_dir = _private_dir(tmp_path / "dest")
    sink = _private_dir(tmp_path / "sink")
    both = _resolver_settings(tmp_path, destinations={"app": dest_dir / "a.secret"}, sink=sink)
    assert resolve_target(both, None).name == "app"
    assert resolve_target(both, None).kind == "destination"
    sink_only = _resolver_settings(tmp_path, sink=sink)
    assert resolve_target(sink_only, None).name == "sink"
    with pytest.raises(DeliveryConfigError) as caught:
        resolve_target(_resolver_settings(tmp_path), None)
    assert caught.value.code == "destination_not_configured"


def test_a_destination_inside_the_sink_directory_is_refused_not_moved(tmp_path):
    sink = _private_dir(tmp_path / "sink")
    inside = sink / "app.secret"
    settings = _resolver_settings(tmp_path, destinations={"app": inside}, sink=sink)
    with pytest.raises(DeliveryConfigError) as caught:
        resolve_target(settings, "app")
    assert caught.value.code == "destination_inside_sink"
    assert inside.exists() is False, "resolution never creates, moves or writes anything"


def test_an_explicit_destination_cannot_escape_the_table(tmp_path):
    """A path-looking argument is a *name*, and an unknown name is refused."""
    dest_dir = _private_dir(tmp_path / "dest")
    settings = _resolver_settings(tmp_path, destinations={"app": dest_dir / "a.secret"})
    for requested in ("/etc/passwd", str(dest_dir / "a.secret"), "../app", "  "):
        with pytest.raises(DeliveryConfigError):
            resolve_target(settings, requested)
    assert sorted(p.name for p in dest_dir.iterdir()) == []
