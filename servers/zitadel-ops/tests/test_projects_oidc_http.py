"""Project / project-role / OIDC-application management over the real MCP HTTP stack.

A subprocess server (``python -m zitadel_ops.http_main``) in agent-directed
mode against an independent fake ZITADEL that verifies the RS256 assertion,
driven through the MCP streamable-HTTP client. What this proves that the
in-process suite cannot:

* the new tools are advertised over ``tools/list`` and execute on the first
  call with no approver configured;
* the whole project → role → OIDC-client chain works over HTTP with real
  request bodies, and every step is audited;
* the OIDC client secret exists only in the sink file: not in the ``tools/call``
  response, the JSON-RPC body, the server log, or the audit log;
* the tools/call middleware refuses a JSON-object argument in a scalar slot —
  a check the in-process ``MCPServer.call_tool`` path does not run — and the
  instance receives nothing;
* a read-only deployment advertises ``zitadel_list_project_roles`` but none of
  the project writes.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from fake_zitadel import FakeZitadel

from test_server_http import (
    SERVICE_USER,
    client_for,
    free_port,
    initialize_and_list,
    server_env,
    spawn_http,
)

pytestmark = pytest.mark.anyio

ORG = "100000000000000001"
PROJECT = "300000000000000001"
NEW_TOOLS = (
    "zitadel_list_project_roles",
    "zitadel_create_project",
    "zitadel_update_project",
    "zitadel_add_project_role",
    "zitadel_create_oidc_application",
)


@pytest.fixture()
def upstream(tmp_path: Path):
    fake = FakeZitadel(service_user_id=SERVICE_USER, key_id="123456789012345678")
    fake.start()
    try:
        yield fake
    finally:
        fake.stop()


@pytest.fixture()
def workdir(tmp_path: Path) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    return tmp_path


async def test_project_role_and_oidc_chain_executes_on_first_call_over_http(upstream, workdir):
    port = free_port()
    env = server_env(
        upstream, workdir, port=port, with_approver=False, ZITADEL_MCP_APPROVAL="agent"
    )
    url = f"http://127.0.0.1:{port}/mcp"
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    with spawn_http(env, workdir, port) as (_, log_path):
        async with client_for(upstream) as http_client:
            async with streamable_http_client(url, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    tools = {tool.name for tool in (await session.list_tools()).tools}
                    assert set(NEW_TOOLS) <= tools

                    project = await session.call_tool(
                        "zitadel_create_project",
                        {"organization_id": ORG, "name": "http-portal", "authorization_required": True},
                    )
                    assert project.is_error is False, project
                    project_id = project.structured_content["projectId"]
                    assert project.structured_content["verified"] is True

                    role = await session.call_tool(
                        "zitadel_add_project_role",
                        {"project_id": project_id, "role_key": "portal.user", "display_name": "Portal user"},
                    )
                    assert role.is_error is False, role
                    assert role.structured_content["verified"] is True

                    roles = await session.call_tool(
                        "zitadel_list_project_roles", {"project_id": project_id}
                    )
                    assert roles.is_error is False, roles
                    assert [r["key"] for r in roles.structured_content["roles"]] == ["portal.user"]

                    app = await session.call_tool(
                        "zitadel_create_oidc_application",
                        {
                            "project_id": project_id,
                            "name": "http-portal-client",
                            "redirect_uris": ["https://portal.example.test/auth/callback"],
                            "auth_method_type": "OIDC_AUTH_METHOD_TYPE_BASIC",
                        },
                    )
                    assert app.is_error is False, app
                    app_payload = app.structured_content
                    assert app_payload["verified"] is True
                    secret = Path(app_payload["secretFile"]).read_text()
                    assert secret in upstream.state.secrets
                    rendered = app.content[0].text + json.dumps(app_payload)
                    assert secret not in rendered
                    assert "clientSecret" not in rendered
                    assert app_payload["secretSha256Prefix"]

        log = log_path.read_text(errors="replace")
        assert secret not in log
    audit = (workdir / "audit.jsonl").read_text()
    assert secret not in audit
    lines = [json.loads(line) for line in audit.splitlines()]
    executed = [line["operation"] for line in lines if line["outcome"] == "ok"]
    assert executed == [
        "zitadel_create_project",
        "zitadel_add_project_role",
        "zitadel_create_oidc_application",
    ]
    assert {line["approvalPolicy"] for line in lines} == {"agent"}
    oidc_line = next(line for line in lines if line["operation"] == "zitadel_create_oidc_application")
    assert oidc_line["resultNote"] == "response contained a secret; value not logged"


async def test_a_json_object_argument_is_refused_by_the_http_middleware(upstream, workdir):
    port = free_port()
    env = server_env(
        upstream, workdir, port=port, with_approver=False, ZITADEL_MCP_APPROVAL="agent"
    )
    url = f"http://127.0.0.1:{port}/mcp"
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    before = len(upstream.requests(method="POST", path_prefix="/zitadel.project.v2.ProjectService/"))
    with spawn_http(env, workdir, port):
        async with client_for(upstream) as http_client:
            async with streamable_http_client(url, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    # ``arguments`` is typed loosely by the client, so the raw
                    # object reaches the server exactly as written.
                    result = await session.call_tool(
                        "zitadel_create_project",
                        {"organization_id": ORG, "name": {"nested": "x"}},
                    )
                    assert result.is_error is True
                    error = result.structured_content["error"]
                    assert error["code"] == "invalid_request"
                    assert error["field"] == "name"
    after = len(upstream.requests(method="POST", path_prefix="/zitadel.project.v2.ProjectService/"))
    assert after == before, "a malformed arguments object reached the instance"


async def test_read_only_http_deployment_advertises_role_listing_only(upstream, workdir):
    port = free_port()
    env = server_env(upstream, workdir, port=port, mode="read", with_approver=False)
    url = f"http://127.0.0.1:{port}/mcp"
    with spawn_http(env, workdir, port):
        async with client_for(upstream) as http_client:
            _, tools = await initialize_and_list(url, http_client)
    assert "zitadel_list_project_roles" in tools
    for write in NEW_TOOLS[1:]:
        assert write not in tools
    assert tools["zitadel_list_project_roles"].annotations.read_only_hint is True
