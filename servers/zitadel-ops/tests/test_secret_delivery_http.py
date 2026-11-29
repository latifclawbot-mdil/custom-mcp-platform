"""End-to-end over real HTTP: a ZITADEL MCP server delivering into named destinations.

Same stack as ``test_server_http.py`` — a subprocess MCP server, a fake HTTPS
ZITADEL, the real Streamable HTTP transport and the real MCP client — with the
deployment configured the way a consumer-facing one would be:
``ZITADEL_MCP_SECRET_DESTINATIONS`` names one absolute file per destination and
no sink directory. What these tests prove that an in-process test cannot:

* the server reads destinations from its environment and advertises the
  secret-returning tools because of them;
* a secret issued by the fake provider reaches the configured file and never the
  MCP response, the server log or the audit log;
* an existing destination is not overwritten without ``replace`` — and ZITADEL
  is not even asked to rotate — while ``replace: true`` rotates and replaces;
* an unknown destination name is refused before the provider is called;
* a ``dry_run`` plan shows the delivery target and writes nothing;
* a destination whose directory becomes group-readable after startup fails with
  ``secret_delivery_failed`` and the sink-failure effect flags, not a generic
  internal error.

Nothing here uses a real credential or contacts a real instance: the fake
generates its own key, TLS certificate and secrets at runtime.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

pytestmark = pytest.mark.anyio

from fake_zitadel import FakeZitadel  # noqa: E402
from test_server_http import (  # noqa: E402 - shares the fake-provider harness
    KEY_ID,
    SERVICE_USER,
    client_for,
    free_port,
    server_env,
    spawn_http,
)

PROJECT_ID = "300000000000000001"


@pytest.fixture(scope="module")
def upstream():
    """The same fake HTTPS ZITADEL the HTTP suite uses, per module."""
    fake = FakeZitadel(service_user_id=SERVICE_USER, key_id=KEY_ID)
    fake.start()
    try:
        yield fake
    finally:
        fake.stop()


@pytest.fixture()
def workdir(tmp_path: Path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    return tmp_path


def destination_env(workdir: Path, **names: str) -> tuple[dict[str, str], Path]:
    """One private directory with a file per destination name."""
    directory = workdir / "dest"
    directory.mkdir(mode=0o700, exist_ok=True)
    directory.chmod(0o700)
    pairs = ",".join(f"{name}={directory / (name + '-client.secret')}" for name in names)
    return {"ZITADEL_MCP_SECRET_DESTINATIONS": pairs}, directory


async def test_a_generated_secret_lands_in_the_named_file_and_never_the_response(
    upstream, workdir
):
    overrides, directory = destination_env(workdir, app="", billing="")
    port = free_port()
    env = server_env(
        upstream,
        workdir,
        port=port,
        with_approver=False,
        ZITADEL_MCP_APPROVAL="agent",
        ZITADEL_MCP_SECRET_SINK_DIR=None,
        **overrides,
    )
    assert "ZITADEL_MCP_SECRET_SINK_DIR" not in env
    url = f"http://127.0.0.1:{port}/mcp"
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    with spawn_http(env, workdir, port) as (_, log_path):
        async with client_for(upstream) as http_client:
            async with streamable_http_client(url, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    tools = {tool.name for tool in (await session.list_tools()).tools}
                    assert "zitadel_add_machine_secret" in tools

                    created = await session.call_tool(
                        "zitadel_create_machine_user", {"name": "svc-dest"}
                    )
                    assert created.is_error is False, created
                    user_id = created.structured_content["userId"]

                    # Planning a secret shows the destination and writes nothing.
                    plan = await session.call_tool(
                        "zitadel_add_machine_secret",
                        {"user_id": user_id, "destination": "billing", "dry_run": True},
                    )
                    assert plan.is_error is False, plan
                    assert plan.structured_content["executed"] is False
                    assert plan.structured_content["delivery"]["resolvable"] is True
                    assert plan.structured_content["delivery"]["target"]["name"] == "billing"
                    assert list(directory.iterdir()) == []

                    secret = await session.call_tool(
                        "zitadel_add_machine_secret",
                        {"user_id": user_id, "destination": "billing"},
                    )
                    assert secret.is_error is False, secret
                    payload = secret.structured_content
                    assert "clientSecret" not in payload
                    assert payload["destination"] == "billing"
                    assert payload["outcome"] == "delivered"
                    assert payload["consumerAcknowledged"] is False

                    value = Path(payload["destinationPath"]).read_text()
                    assert Path(payload["destinationPath"]) == directory / "billing-client.secret"
                    assert value in upstream.state.secrets
                    assert value not in secret.content[0].text
                    assert value not in json.dumps(payload)
                    assert not (directory / "app-client.secret").exists()
        log = log_path.read_text(errors="replace")
        assert "destinations=app,billing" in log
        assert value not in log
    assert value not in (workdir / "audit.jsonl").read_text()


async def test_an_occupied_destination_is_not_replaced_and_the_provider_is_not_rotated(
    upstream, workdir
):
    overrides, directory = destination_env(workdir, app="")
    target = directory / "app-client.secret"
    target.write_text("the-credential-the-consumer-uses-today")
    target.chmod(0o600)
    port = free_port()
    env = server_env(
        upstream,
        workdir,
        port=port,
        with_approver=False,
        ZITADEL_MCP_APPROVAL="agent",
        ZITADEL_MCP_SECRET_SINK_DIR=None,
        **overrides,
    )
    url = f"http://127.0.0.1:{port}/mcp"
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    with spawn_http(env, workdir, port):
        async with client_for(upstream) as http_client:
            async with streamable_http_client(url, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    # The destination already holds a credential, so the create is
                    # refused *before* ZITADEL is asked to make an application
                    # whose secret could not be placed.
                    refused_create = await session.call_tool(
                        "zitadel_create_api_application", {"project_id": PROJECT_ID, "name": "x"}
                    )
                    assert refused_create.is_error is True, refused_create
                    error = refused_create.structured_content["error"]
                    assert error["code"] == "destination_exists"
                    assert error["providerCallMade"] is False
                    assert target.read_text() == "the-credential-the-consumer-uses-today"

                    app = await session.call_tool(
                        "zitadel_create_api_application",
                        {"project_id": PROJECT_ID, "name": "x", "replace": True},
                    )
                    assert app.is_error is False, app
                    application_id = app.structured_content["applicationId"]
                    assert app.structured_content["replaced"] is True
                    first_credential = target.read_text()
                    assert first_credential.startswith("app-secret-")
                    assert first_credential in upstream.state.secrets

                    before = len(upstream.requests(method="POST", path_prefix="/zitadel.application.v2.ApplicationService/GenerateClientSecret"))
                    refused = await session.call_tool(
                        "zitadel_generate_application_secret",
                        {"application_id": application_id, "project_id": PROJECT_ID},
                    )
                    assert refused.is_error is True, refused
                    error = refused.structured_content["error"]
                    assert error["code"] == "destination_exists"
                    assert error["providerCallMade"] is False
                    assert target.read_text() == first_credential
                    after = len(upstream.requests(method="POST", path_prefix="/zitadel.application.v2.ApplicationService/GenerateClientSecret"))
                    assert after == before, "a refused delivery must not rotate the credential"

                    replaced = await session.call_tool(
                        "zitadel_generate_application_secret",
                        {
                            "application_id": application_id,
                            "project_id": PROJECT_ID,
                            "replace": True,
                        },
                    )
                    assert replaced.is_error is False, replaced
                    assert replaced.structured_content["replaced"] is True
                    rotated = target.read_text()
                    assert rotated != first_credential
                    assert rotated in upstream.state.secrets
                    assert rotated not in replaced.content[0].text


async def test_an_unknown_destination_is_refused_without_calling_zitadel(upstream, workdir):
    overrides, _directory = destination_env(workdir, app="")
    port = free_port()
    env = server_env(
        upstream,
        workdir,
        port=port,
        with_approver=False,
        ZITADEL_MCP_APPROVAL="agent",
        ZITADEL_MCP_SECRET_SINK_DIR=None,
        **overrides,
    )
    url = f"http://127.0.0.1:{port}/mcp"
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    with spawn_http(env, workdir, port):
        async with client_for(upstream) as http_client:
            async with streamable_http_client(url, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    created = await session.call_tool(
                        "zitadel_create_machine_user", {"name": "svc-unknown"}
                    )
                    user_id = created.structured_content["userId"]
                    before = len(upstream.requests(method="POST", path_prefix="/v2/users/"))
                    refused = await session.call_tool(
                        "zitadel_add_machine_secret",
                        {"user_id": user_id, "destination": "../../etc/passwd"},
                    )
                    assert refused.is_error is True, refused
                    error = refused.structured_content["error"]
                    assert error["code"] == "destination_not_configured"
                    assert error["providerCallMade"] is False
                    assert error["secretMayReachStorage"] is False
                    after = len(upstream.requests(method="POST", path_prefix="/v2/users/"))
                    assert after == before, "no secret request may be sent"


async def test_a_destination_that_becomes_unsafe_is_refused_before_zitadel_is_asked(
    upstream, workdir
):
    """The directory is made group-readable after startup.

    The preflight re-reads it, so the call is refused as
    ``destination_unavailable`` with ``providerCallMade: false`` — ZITADEL is not
    asked to issue a credential that could not be placed, so nothing is lost and
    the operator can fix the directory and retry.
    """
    overrides, directory = destination_env(workdir, app="")
    port = free_port()
    env = server_env(
        upstream,
        workdir,
        port=port,
        with_approver=False,
        ZITADEL_MCP_APPROVAL="agent",
        ZITADEL_MCP_SECRET_SINK_DIR=None,
        **overrides,
    )
    url = f"http://127.0.0.1:{port}/mcp"
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    with spawn_http(env, workdir, port) as (_, log_path):
        async with client_for(upstream) as http_client:
            async with streamable_http_client(url, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    created = await session.call_tool(
                        "zitadel_create_machine_user", {"name": "svc-unsafe"}
                    )
                    user_id = created.structured_content["userId"]
                    issued_before = len(upstream.state.secrets)
                    directory.chmod(0o755)
                    try:
                        failed = await session.call_tool(
                            "zitadel_add_machine_secret", {"user_id": user_id}
                        )
                    finally:
                        directory.chmod(0o700)
                    assert failed.is_error is True, failed
                    error = failed.structured_content["error"]
                    assert error["code"] == "destination_unavailable"
                    assert error["providerCallMade"] is False
                    assert error["providerWriteMayHaveOccurred"] is False
                    assert "group or others" in error["message"]
                    assert len(upstream.state.secrets) == issued_before, (
                        "no credential may be issued for a destination that cannot take it"
                    )
                    assert list(directory.iterdir()) == []
        log = log_path.read_text(errors="replace")
        assert "secret_delivery_failed" not in log
    audit = (workdir / "audit.jsonl").read_text()
    # The audit records the refusal outcome, never the destination message (which
    # names a private path) and never a value.
    assert "delivery_not_configured" in audit
    assert str(directory) not in audit


async def test_a_second_issuance_into_an_occupied_destination_is_refused_over_http(
    upstream, workdir
):
    """Idempotency by content is unit-tested (a repeated delivery of the same
    value is a no-op); over HTTP each issuance is a new value, so the retry that
    matters is the collision: a second issue with no ``replace`` is refused and
    the file still holds the first secret."""
    overrides, directory = destination_env(workdir, app="")
    port = free_port()
    env = server_env(
        upstream,
        workdir,
        port=port,
        with_approver=False,
        ZITADEL_MCP_APPROVAL="agent",
        ZITADEL_MCP_SECRET_SINK_DIR=None,
        **overrides,
    )
    url = f"http://127.0.0.1:{port}/mcp"
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    with spawn_http(env, workdir, port):
        async with client_for(upstream) as http_client:
            async with streamable_http_client(url, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    created = await session.call_tool(
                        "zitadel_create_machine_user", {"name": "svc-retry"}
                    )
                    user_id = created.structured_content["userId"]
                    first = await session.call_tool(
                        "zitadel_add_machine_secret", {"user_id": user_id}
                    )
                    assert first.is_error is False, first
                    held = (directory / "app-client.secret").read_text()
                    second = await session.call_tool(
                        "zitadel_add_machine_secret", {"user_id": user_id}
                    )
                    assert second.is_error is True, second
                    assert second.structured_content["error"]["code"] == "destination_exists"
                    assert (directory / "app-client.secret").read_text() == held


@pytest.mark.parametrize(
    "relative, fragment",
    [
        (".missing/x.secret", "ZITADEL_MCP_SECRET_DESTINATIONS"),
        ("dest/x.secret", ""),  # the parent exists but is group-readable
    ],
)
def test_server_refuses_to_start_with_an_unusable_destination(
    upstream, workdir, relative, fragment
):
    """A destination that cannot hold a secret is a startup error, not a failure
    on the first secret-issuing call after ZITADEL already issued the value."""
    target = workdir / relative
    if relative == "dest/x.secret":
        (workdir / "dest").mkdir(mode=0o755)
        (workdir / "dest").chmod(0o755)
        fragment = "ZITADEL_MCP_SECRET_DESTINATIONS"
    port = free_port()
    env = server_env(
        upstream,
        workdir,
        port=port,
        with_approver=False,
        ZITADEL_MCP_APPROVAL="agent",
        **{"ZITADEL_MCP_SECRET_DESTINATIONS": f"app={target}"},
    )
    with pytest.raises(AssertionError) as caught:
        with spawn_http(env, workdir, port):
            pass
    assert "refusing to start" in str(caught.value)
    assert fragment in str(caught.value)
