"""The occupied-destination rule, over the real MCP HTTP transport.

The defect these pin: a crash *witness* (a destination file still hard-linked to
a ``*secret.tmp`` name from an interrupted delivery) used to be treated as
permission to call the provider, on the assumption that a repeat
``AddSecret``/``GenerateClientSecret`` is a no-op. It is not safe to assume that:
the provider may return the same value or may rotate (invalidate) the one the
consumer is using, and this server cannot tell which. So the rule is now:

* an occupied destination — witness or not — is refused with
  ``destination_exists`` and **zero** provider issuance calls;
* the refusal says the file may already hold the credential and reports a
  witness honestly as evidence;
* only an explicit ``replace: true`` issues, and it reports that it rotated.

What makes these tests real:
* the server runs as a subprocess and is reached through the real MCP client
  and Streamable HTTP transport;
* the provider is the fake ZITADEL, and its own request log is the call counter
  (``upstream.requests(...)``), not a mock inside the server process;
* the witness is planted *while the server is running* (so no startup reap
  removes it) and also *before* a fresh server starts (so the startup reap path
  is covered);
* when ``replace: true`` does issue, the value on disk is asserted to be a
  value the provider actually issued, different from the one planted.

Nothing here uses a real credential or a real instance.
"""

from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path

import pytest

pytestmark = pytest.mark.anyio

from fake_zitadel import FakeZitadel  # noqa: E402
from test_server_http import (  # noqa: E402
    KEY_ID,
    SERVICE_USER,
    client_for,
    free_port,
    server_env,
    spawn_http,
)

PROJECT_ID = "300000000000000001"
#: The value already on disk when the tests start: a credential the consumer is
#: using, written by whatever delivered it last.
HELD = "the-credential-the-consumer-uses-today"
TOKEN = "0" * 32


@pytest.fixture(scope="module")
def upstream():
    fake = FakeZitadel(service_user_id=SERVICE_USER, key_id=KEY_ID)
    fake.start()
    try:
        yield fake
    finally:
        fake.stop()


def _env(upstream, workdir, target, port):
    return server_env(
        upstream,
        workdir,
        port=port,
        with_approver=False,
        ZITADEL_MCP_APPROVAL="agent",
        ZITADEL_MCP_SECRET_SINK_DIR=None,
        ZITADEL_MCP_SECRET_DESTINATIONS=f"app={target}",
    )


def _add_secret_calls(upstream, user_id: str) -> int:
    return len(upstream.requests(method="POST", path_prefix=f"/v2/users/{user_id}/secret"))


def _generate_client_secret_calls(upstream) -> int:
    return len(
        upstream.requests(
            method="POST",
            path_prefix="/zitadel.application.v2.ApplicationService/GenerateClientSecret",
        )
    )


def _plant_witness(target: Path) -> Path:
    """The exact on-disk state of a SIGKILL between the put and the temp unlink."""
    witness = target.parent / f".{target.name}-{TOKEN}.secret.tmp"
    os.link(target, witness)
    assert target.stat().st_nlink == 2
    return witness


@contextlib.asynccontextmanager
async def _session(url: str, upstream: FakeZitadel):
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    async with client_for(upstream) as http_client:
        async with streamable_http_client(url, http_client=http_client) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                yield session


# -- AddSecret (machine client secret) ---------------------------------------


async def test_add_secret_with_a_witness_and_no_replace_refuses_with_zero_provider_calls(
    upstream, tmp_path
):
    """Witness for AddSecret: refused, ``providerCallMade: false``, real counter unchanged."""
    directory = tmp_path / "dest"
    directory.mkdir(mode=0o700)
    directory.chmod(0o700)
    target = directory / "app-client.secret"
    target.write_text(HELD)
    target.chmod(0o600)

    port = free_port()
    env = _env(upstream, tmp_path, target, port)
    url = f"http://127.0.0.1:{port}/mcp"

    with spawn_http(env, tmp_path, port):
        witness = _plant_witness(target)
        async with _session(url, upstream) as session:
            created = await session.call_tool("zitadel_create_machine_user", {"name": "svc-wit-add"})
            user_id = created.structured_content["userId"]

            # The plan must say it refuses, with the witness reported honestly.
            plan = await session.call_tool(
                "zitadel_add_machine_secret", {"user_id": user_id, "dry_run": True}
            )
            plan_delivery = plan.structured_content["delivery"]
            assert plan.structured_content["executed"] is False
            assert plan_delivery["interruptedDeliveryDetected"] is True
            assert plan_delivery["writesAnything"] is False
            assert plan_delivery["code"] == "destination_exists"
            assert "no-op" not in plan_delivery["note"]

            before = _add_secret_calls(upstream, user_id)
            result = await session.call_tool("zitadel_add_machine_secret", {"user_id": user_id})
            after = _add_secret_calls(upstream, user_id)

            assert result.is_error is True, result
            error = result.structured_content["error"]
            assert error["code"] == "destination_exists"
            assert error["providerCallMade"] is False
            assert after == before, "a witnessed destination must not reach the provider"
            assert after == 0, "no AddSecret call at all for this machine user"
            message = error["message"]
            assert "may already hold the credential" in message
            assert "very likely already holds the credential" in message
            assert witness.name in message
            assert "replace=true" in message
            assert HELD not in message, "the refusal must never echo the value"

            # The credential the consumer holds is untouched, link and all.
            assert target.read_text() == HELD
            assert witness.exists()

            # Only an explicit replace issues — and the value it writes is one
            # the provider really issued, different from the planted one.
            replaced = await session.call_tool(
                "zitadel_add_machine_secret", {"user_id": user_id, "replace": True}
            )
            assert replaced.is_error is False, replaced
            assert replaced.structured_content["outcome"] == "delivered"
            assert replaced.structured_content["replaced"] is True
            rotated = target.read_text()
            assert rotated != HELD
            assert rotated in upstream.state.secrets
            assert rotated not in json.dumps(replaced.structured_content)
            assert _add_secret_calls(upstream, user_id) == before + 1, "exactly one issuance"
            assert not witness.exists(), "the replace cleared the stale witness link"
            assert target.stat().st_nlink == 1


async def test_a_witness_that_survived_a_restart_still_refuses(upstream, tmp_path):
    """The witness is planted *before* the server starts, so startup sees it."""
    directory = tmp_path / "dest"
    directory.mkdir(mode=0o700)
    directory.chmod(0o700)
    target = directory / "app-client.secret"
    target.write_text(HELD)
    target.chmod(0o600)
    witness = _plant_witness(target)

    port = free_port()
    env = _env(upstream, tmp_path, target, port)
    url = f"http://127.0.0.1:{port}/mcp"

    with spawn_http(env, tmp_path, port):
        async with _session(url, upstream) as session:
            created = await session.call_tool("zitadel_create_machine_user", {"name": "svc-wit-restart"})
            user_id = created.structured_content["userId"]
            before = _add_secret_calls(upstream, user_id)
            result = await session.call_tool("zitadel_add_machine_secret", {"user_id": user_id})
            assert result.is_error is True, result
            error = result.structured_content["error"]
            assert error["code"] == "destination_exists"
            assert error["providerCallMade"] is False
            assert _add_secret_calls(upstream, user_id) == before
            assert target.read_text() == HELD
        # The started server reaped its own stale link at load: the file is now
        # a plain single-link credential, still refused.
        assert not witness.exists()
        assert target.stat().st_nlink == 1
        assert target.read_text() == HELD


# -- GenerateClientSecret (application secret) -------------------------------


async def test_generate_client_secret_with_a_witness_and_no_replace_refuses(
    upstream, tmp_path
):
    """The same defect for GenerateClientSecret: zero rotations on a witness."""
    directory = tmp_path / "dest"
    directory.mkdir(mode=0o700)
    directory.chmod(0o700)
    target = directory / "app-client.secret"

    port = free_port()
    env = _env(upstream, tmp_path, target, port)
    url = f"http://127.0.0.1:{port}/mcp"

    with spawn_http(env, tmp_path, port):
        async with _session(url, upstream) as session:
            # Creating the application delivers its first secret: the file now
            # holds a real provider-issued credential, single link.
            created = await session.call_tool(
                "zitadel_create_api_application", {"project_id": PROJECT_ID, "name": "wit-gen"}
            )
            assert created.is_error is False, created
            application_id = created.structured_content["applicationId"]
            held = target.read_text()
            assert held.startswith("app-secret-") and held in upstream.state.secrets
            assert target.stat().st_nlink == 1

            # The crash state: the same inode is still linked from a temp name.
            witness = _plant_witness(target)

            before = _generate_client_secret_calls(upstream)
            refused = await session.call_tool(
                "zitadel_generate_application_secret",
                {"application_id": application_id, "project_id": PROJECT_ID},
            )
            after = _generate_client_secret_calls(upstream)

            assert refused.is_error is True, refused
            error = refused.structured_content["error"]
            assert error["code"] == "destination_exists"
            assert error["providerCallMade"] is False
            assert after == before, "a witnessed destination must not rotate the credential"
            assert "very likely already holds the credential" in error["message"]
            assert held not in error["message"]
            assert target.read_text() == held
            assert witness.exists()

            # Explicit rotation is the only path that issues, once.
            replaced = await session.call_tool(
                "zitadel_generate_application_secret",
                {"application_id": application_id, "project_id": PROJECT_ID, "replace": True},
            )
            assert replaced.is_error is False, replaced
            assert replaced.structured_content["replaced"] is True
            rotated = target.read_text()
            assert rotated != held
            assert rotated.startswith("app-secret-"), "a fresh, provider-issued value"
            assert rotated in upstream.state.secrets
            assert rotated not in json.dumps(replaced.structured_content)
            assert _generate_client_secret_calls(upstream) == before + 1
            assert not witness.exists()


async def test_a_stray_temp_that_is_not_a_witness_also_refuses(upstream, tmp_path):
    """A pre-put crash leaves a temp of its own inode: still refused, no call."""
    directory = tmp_path / "dest"
    directory.mkdir(mode=0o700)
    directory.chmod(0o700)
    target = directory / "app-client.secret"
    target.write_text(HELD)
    target.chmod(0o600)
    stray = directory / f".{target.name}-{'1' * 32}.secret.tmp"
    stray.write_text("a-secret-that-never-got-committed")
    stray.chmod(0o600)

    port = free_port()
    env = _env(upstream, tmp_path, target, port)
    url = f"http://127.0.0.1:{port}/mcp"

    with spawn_http(env, tmp_path, port):
        async with _session(url, upstream) as session:
            created = await session.call_tool("zitadel_create_machine_user", {"name": "svc-stray"})
            user_id = created.structured_content["userId"]
            result = await session.call_tool("zitadel_add_machine_secret", {"user_id": user_id})

            assert result.is_error is True, result
            error = result.structured_content["error"]
            assert error["code"] == "destination_exists"
            assert error["providerCallMade"] is False
            assert _add_secret_calls(upstream, user_id) == 0
            assert "very likely already holds the credential" not in error["message"], (
                "a stray temp is not a witness and must not be described as one"
            )
            assert target.read_text() == HELD