"""End-to-end over the real stack: a subprocess MCP server, a fake HTTPS ZITADEL.

What this proves that the in-process suite cannot:

* the server binary starts from environment only, signs a real RS256 assertion,
  and a *verifying* fake accepts it — the private-key JWT path is real;
* ``initialize`` and ``tools/list`` work before any ZITADEL credential is used;
* the MCP HTTP endpoint requires its own bearer token;
* an unapproved write sends **zero** requests to ZITADEL, and an approved one
  sends exactly the expected sequence;
* a read-only deployment refuses to start if asked to require no approver, and
  an ``apply`` deployment refuses to start with no approver at all;
* no response body, log line or error ever contains the private key, the
  assertion, or the access token.

The fake generates its own RSA key at runtime and publishes a throwaway TLS
certificate; nothing here is a real credential or a real instance.
"""

from __future__ import annotations

import contextlib
import json
import os
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

from fake_zitadel import FakeZitadel

pytestmark = pytest.mark.anyio

REPO_ROOT = Path(__file__).resolve().parents[3]
SERVER_SRC = REPO_ROOT / "servers" / "zitadel-ops" / "src"
TRANSPORT_SRC = REPO_ROOT / "packages" / "mcp_http_transport" / "src"

TEST_TOKEN = "zitadel-ops-test-token-0123456789abcdef"
APPROVER_ISSUER = "approver@example.org"
SERVICE_USER = "200000000000000001"
KEY_ID = "123456789012345678"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def port_is_open(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.1)
        return sock.connect_ex(("127.0.0.1", port)) == 0


@contextlib.contextmanager
def wait_for_port(port: int, log_path: Path, proc: subprocess.Popen, timeout: float = 30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise AssertionError(
                f"server exited with {proc.returncode} before listening:\n"
                f"{log_path.read_text(errors='replace') if log_path.exists() else '<no log>'}"
            )
        if port_is_open(port):
            yield
            return
        time.sleep(0.05)
    raise AssertionError(f"port {port} never opened:\n{log_path.read_text(errors='replace')}")


def approver_keypair(directory: Path) -> tuple[Path, Path]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    directory.mkdir(parents=True, exist_ok=True)
    key = ed25519.Ed25519PrivateKey.generate()
    private = directory / "approver.key"
    private.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    private.chmod(0o600)
    public = directory / "approver.pub"
    public.write_bytes(
        key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    public.chmod(0o644)
    return private, public


@pytest.fixture(scope="module")
def upstream():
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


def write_key_file(upstream: FakeZitadel, directory: Path) -> Path:
    return upstream.key_file(directory)


def server_env(upstream: FakeZitadel, workdir: Path, *, mode: str = "apply", public_key: Path | None = None, port: int, with_approver: bool = True, **overrides: str | None) -> dict[str, str]:
    key_file = write_key_file(upstream, workdir)
    sink = workdir / "secrets"
    sink.mkdir(mode=0o700, exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONPATH": f"{SERVER_SRC}:{TRANSPORT_SRC}",
        "PYTHONDONTWRITEBYTECODE": "1",
        "MCP_HTTP_AUTH_TOKEN": TEST_TOKEN,
        "MCP_HTTP_HOST": "127.0.0.1",
        "MCP_HTTP_PORT": str(port),
        "MCP_HTTP_ALLOWED_HOSTS": "127.0.0.1",
        "ZITADEL_BASE_URL": upstream.origin,
        "ZITADEL_SERVICE_USER_ID": SERVICE_USER,
        "ZITADEL_PRIVATE_KEY_FILE": str(key_file),
        "ZITADEL_MCP_MODE": mode,
        "ZITADEL_MCP_AUDIT_LOG": str(workdir / "audit.jsonl"),
        "ZITADEL_MCP_APPROVAL_STORE_DIR": str(workdir / "approval-replay"),
        # Secret-returning tools are advertised only with a sink; every HTTP
        # scenario except the explicit "no sink" one gets a private directory.
        "ZITADEL_MCP_SECRET_SINK_DIR": overrides.get("ZITADEL_MCP_SECRET_SINK_DIR", str(sink)),
        "ZITADEL_MCP_LOG_LEVEL": "INFO",
        # The fake's certificate is self-signed: trust it, and only it. Set as
        # an explicit setting rather than SSL_CERT_FILE because the client
        # deliberately does not read TLS trust from the environment.
        "ZITADEL_CA_BUNDLE": upstream.ca_bundle,
    }
    if mode == "apply" and with_approver:
        private, public = approver_keypair(workdir)
        env["ZITADEL_MCP_APPROVER_ISSUER"] = APPROVER_ISSUER
        env["ZITADEL_MCP_APPROVER_PUBLIC_KEY_FILE"] = str(public_key or public)
        env["_APPROVER_PRIVATE"] = str(private)
    # An override of None, or "" for a signed-approval key, removes the
    # variable; anything else replaces it.
    for name, value in overrides.items():
        if value is None:
            env.pop(name, None)
        else:
            env[name] = value
    return env


@contextlib.contextmanager
def spawn_http(env: dict[str, str], workdir: Path, port: int):
    log_path = workdir / f"server-{port}.log"
    with open(log_path, "wb") as log:
        proc = subprocess.Popen(
            [sys.executable, "-m", "zitadel_ops.http_main"],
            env=env,
            cwd=str(REPO_ROOT),
            stdout=log,
            stderr=subprocess.STDOUT,
        )
    try:
        with wait_for_port(port, log_path, proc):
            yield proc, log_path
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:  # pragma: no cover
            proc.kill()


def sign_approval(private_path: Path, operation: str, arguments: dict, *, origin: str, issuer: str = APPROVER_ISSUER, digest: str | None = None) -> dict:
    """Run the real approver CLI — a separate program with the signing key.

    The CLI recomputes the digest from the operation and arguments; ``digest``
    is only passed when a test wants the CLI to *check* a digest it was shown.
    """
    out = private_path.parent / f"approval-{time.time_ns()}.json"
    argv = [
        "sign",
        "--private", str(private_path),
        "--issuer", issuer,
        "--origin", origin,
        "--operation", operation,
        "--arguments", json.dumps(arguments),
        "--out", str(out),
    ]
    if digest is not None:
        argv += ["--digest", digest]
    from zitadel_ops.approve_cli import main

    assert main(argv) == 0, "the approver CLI refused to sign"
    return json.loads(out.read_text())


def _tls_context(upstream: FakeZitadel) -> ssl.SSLContext:
    return ssl.create_default_context(cafile=upstream.ca_bundle)


def client_for(upstream: FakeZitadel, token: str = TEST_TOKEN) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        headers={"authorization": f"Bearer {token}"},
        timeout=30.0,
        verify=_tls_context(upstream),
        trust_env=False,
    )


async def initialize_and_list(url: str, http_client: httpx.AsyncClient) -> tuple[str, dict]:
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    async with streamable_http_client(url, http_client=http_client) as (read, write):
        async with ClientSession(read, write) as session:
            init = await session.initialize()
            tools = await session.list_tools()
            return init.server_info.name, {tool.name: tool for tool in tools.tools}


# -- tests -----------------------------------------------------------------


async def test_real_stack_reads_through_a_verified_jwt(upstream, workdir):
    port = free_port()
    env = server_env(upstream, workdir, port=port)
    url = f"http://127.0.0.1:{port}/mcp"
    before = len(upstream.non_token_requests())
    with spawn_http(env, workdir, port):
        async with client_for(upstream) as http_client:
            name, tools = await initialize_and_list(url, http_client)
            assert name == "zitadel-ops"
            assert "zitadel_get_user" in tools
            assert "zitadel_delete_user" in tools

            # initialize/tools/list must not have contacted ZITADEL
            assert len(upstream.non_token_requests()) == before == 0

            from mcp.client.session import ClientSession
            from mcp.client.streamable_http import streamable_http_client

            async with streamable_http_client(url, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    me = await session.call_tool("zitadel_whoami", {})
                    assert me.is_error is False, me
                    payload = me.structured_content
                    assert payload["serviceUserId"] == SERVICE_USER
                    assert payload["instance"] == upstream.origin
                    assert len(payload["keyFingerprint"]) == 16

                    users = await session.call_tool("zitadel_list_users", {"page_size": 3})
                    assert users.is_error is False, users
                    assert users.structured_content["totalResult"] >= 3

                    one = await session.call_tool("zitadel_get_user", {"user_id": "200000000000000002"})
                    assert one.structured_content["human"]["givenName"] == "Ada"

    # The fake verified the RS256 assertion before issuing a token.
    assert upstream.state.tokens, "no token was issued"
    token_requests = upstream.requests(path_prefix="/oauth/v2/token")
    assert token_requests and "assertion=" in token_requests[0]["body"]
    assert "scope=openid+urn%3Azitadel%3Aiam%3Aorg%3Aproject%3Aid%3Azitadel%3Aaud" in token_requests[0]["body"]


async def test_unapproved_write_is_fail_closed_over_http(upstream, workdir):
    port = free_port()
    env = server_env(upstream, workdir, port=port)
    url = f"http://127.0.0.1:{port}/mcp"
    before = len(upstream.non_token_requests())
    with spawn_http(env, workdir, port):
        async with client_for(upstream) as http_client:
            from mcp.client.session import ClientSession
            from mcp.client.streamable_http import streamable_http_client

            async with streamable_http_client(url, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    plan = await session.call_tool("zitadel_deactivate_user", {"user_id": "200000000000000002"})
                    assert plan.is_error is False
                    assert plan.structured_content["executed"] is False
                    assert plan.structured_content["digest"]
                    assert "approval" not in plan.structured_content

                    forged = await session.call_tool(
                        "zitadel_deactivate_user",
                        {
                            "user_id": "200000000000000002",
                            "approval": {
                                "digest": plan.structured_content["digest"],
                                "origin": upstream.origin,
                                "iss": APPROVER_ISSUER,
                                "nonce": "0" * 32,
                                "iat": int(time.time()),
                                "exp": int(time.time()) + 60,
                                "signature": "AAAA",
                            },
                        },
                    )
                    assert forged.is_error is True
                    assert forged.structured_content["error"]["code"] == "approval_invalid_signature"
    assert len(upstream.non_token_requests()) == before, "an unapproved write reached ZITADEL"
    assert upstream.state.users["200000000000000002"]["state"] == "USER_STATE_ACTIVE"


async def test_approved_write_executes_over_http_and_is_audited(upstream, workdir):
    port = free_port()
    env = server_env(upstream, workdir, port=port)
    url = f"http://127.0.0.1:{port}/mcp"
    private = Path(env["_APPROVER_PRIVATE"])
    before = len(upstream.non_token_requests())
    with spawn_http(env, workdir, port):
        async with client_for(upstream) as http_client:
            from mcp.client.session import ClientSession
            from mcp.client.streamable_http import streamable_http_client

            async with streamable_http_client(url, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()

                    args = {
                        "email": "newhire@example.test",
                        "given_name": "New",
                        "family_name": "Hire",
                        "organization_id": "100000000000000001",
                    }
                    approval = sign_approval(private, "zitadel_create_human_user", args, origin=upstream.origin)
                    created = await session.call_tool("zitadel_create_human_user", {**args, "approval": approval})
                    assert created.is_error is False, created
                    new_id = created.structured_content["userId"]
                    assert new_id in upstream.state.users

                    # The exact request ZITADEL received, checked against the contract.
                    create_requests = [r for r in upstream.requests(method="POST", path_prefix="/v2/users/new")]
                    assert len(create_requests) == 1
                    body = json.loads(create_requests[0]["body"])
                    assert body["human"]["email"] == {"email": "newhire@example.test", "sendCode": {}}
                    assert body["organizationId"] == "100000000000000001"
                    assert "password" not in create_requests[0]["body"]

                    # Replaying the same approval is refused.
                    replay = await session.call_tool("zitadel_create_human_user", {**args, "approval": approval})
                    assert replay.is_error is True
                    assert replay.structured_content["error"]["code"] == "approval_replayed"

    assert len(upstream.non_token_requests()) == before + 2  # create + readback
    audit_lines = (workdir / "audit.jsonl").read_text().splitlines()
    assert len(audit_lines) >= 2
    audit = [json.loads(line) for line in audit_lines]
    assert [line["outcome"] for line in audit] == ["ok", "refused"]
    assert audit[0]["approvalIssuer"] == APPROVER_ISSUER
    assert audit[0]["operation"] == "zitadel_create_human_user"


async def test_agent_mode_creates_on_the_first_call_with_no_approver(upstream, workdir):
    """The explicit opt-in: apply + approval=agent, no approver key, no store.

    The write executes on the first call. This is the behaviour the user asked
    for; the signed tests above still pass unchanged, which is what "retain
    signed mode as an option" means in practice.
    """
    port = free_port()
    env = server_env(
        upstream, workdir, port=port, with_approver=False, ZITADEL_MCP_APPROVAL="agent"
    )
    assert "ZITADEL_MCP_APPROVER_ISSUER" not in env
    assert "ZITADEL_MCP_APPROVER_PUBLIC_KEY_FILE" not in env
    url = f"http://127.0.0.1:{port}/mcp"
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    with spawn_http(env, workdir, port) as (_, log_path):
        async with client_for(upstream) as http_client:
            async with streamable_http_client(url, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    tools = (await session.list_tools()).tools
                    assert "zitadel_create_human_user" in {tool.name for tool in tools}

                    args = {
                        "email": "agent-http@example.test",
                        "given_name": "Agent",
                        "family_name": "Http",
                        "organization_id": "100000000000000001",
                    }
                    created = await session.call_tool("zitadel_create_human_user", args)
                    assert created.is_error is False, created
                    assert created.structured_content["userId"] in upstream.state.users

        log = log_path.read_text(errors="replace")
        assert "agent-directed writes are enabled" in log

    creates = upstream.requests(method="POST", path_prefix="/v2/users/new")
    assert [json.loads(r["body"])["human"]["email"]["email"] for r in creates].count(
        "agent-http@example.test"
    ) == 1
    audit = [json.loads(line) for line in (workdir / "audit.jsonl").read_text().splitlines()]
    agent_lines = [line for line in audit if line["operation"] == "zitadel_create_human_user"]
    assert agent_lines[-1]["approvalPolicy"] == "agent"
    assert agent_lines[-1]["approvalIssuer"] is None


async def test_agent_mode_secret_never_reaches_the_http_response(upstream, workdir):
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
                    created = await session.call_tool(
                        "zitadel_create_machine_user", {"name": "svc-agent-http"}
                    )
                    assert created.is_error is False, created
                    user_id = created.structured_content["userId"]

                    secret = await session.call_tool(
                        "zitadel_add_machine_secret", {"user_id": user_id}
                    )
                    assert secret.is_error is False, secret
                    assert "clientSecret" not in secret.structured_content
                    value = Path(secret.structured_content["secretFile"]).read_text()
                    assert value in upstream.state.secrets
                    assert value not in secret.content[0].text
                    assert value not in json.dumps(secret.structured_content)
        log = log_path.read_text(errors="replace")
        assert value not in log
    assert value not in (workdir / "audit.jsonl").read_text()


async def test_no_secret_appears_in_a_response(upstream, workdir):
    port = free_port()
    env = server_env(upstream, workdir, port=port)
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    with spawn_http(env, workdir, port) as (_, log_path):
        async with client_for(upstream) as http_client:
            async with streamable_http_client(f"http://127.0.0.1:{port}/mcp", http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    result = await session.call_tool("zitadel_whoami", {})
                    assert result.is_error is False
                    body = result.content[0].text
        assert upstream.state.tokens, "whoami should have obtained a token"
        access_token = upstream.state.tokens[-1]["value"]
        pem_body = upstream.private_pem.splitlines()[2]
        log = log_path.read_text(errors="replace")
        for surface in (log, body):
            assert "PRIVATE KEY" not in surface
            assert pem_body not in surface
            assert access_token not in surface
            assert "eyJ" not in surface, "a JWT-shaped string (assertion) leaked"


async def test_http_endpoint_requires_its_own_bearer(upstream, workdir):
    port = free_port()
    env = server_env(upstream, workdir, port=port)
    with spawn_http(env, workdir, port):
        async with httpx.AsyncClient(timeout=10) as raw:
            response = await raw.post(
                f"http://127.0.0.1:{port}/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                headers={"accept": "application/json, text/event-stream"},
            )
            assert response.status_code == 401
            assert "www-authenticate" in {k.lower() for k in response.headers}
            wrong = await raw.post(
                f"http://127.0.0.1:{port}/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                headers={
                    "accept": "application/json, text/event-stream",
                    "authorization": f"Bearer {TEST_TOKEN}x",
                },
            )
            assert wrong.status_code == 401


@pytest.mark.parametrize(
    "overrides, needle",
    [
        # apply + approval=none: refusal must name the reason, not just fail.
        ({"with_approver": False, "ZITADEL_MCP_APPROVAL": "none"}, "no stated policy"),
        # apply with no approver issuer configured at all.
        ({"with_approver": False}, "ZITADEL_MCP_APPROVER_ISSUER is required"),
        # plaintext instance URL
        ({"ZITADEL_BASE_URL": "http://idp.example.org"}, "https"),
        # a mode that does not exist (and no admin escape hatch)
        ({"ZITADEL_MCP_MODE": "admin"}, "ZITADEL_MCP_MODE"),
        # an unclassifiable mode value must not be treated as "read"
        ({"ZITADEL_MCP_MODE": "READ;DROP"}, "ZITADEL_MCP_MODE"),
    ],
)
def test_startup_fails_closed_on_unsafe_config(upstream, workdir, overrides, needle):
    port = free_port()
    env = server_env(upstream, workdir, port=port, **overrides)
    result = subprocess.run(
        [sys.executable, "-m", "zitadel_ops.http_main"],
        env=env,
        cwd=str(REPO_ROOT),
        capture_output=True,
        timeout=60,
    )
    stderr = result.stderr.decode()
    assert result.returncode == 2, (result.returncode, stderr)
    assert "refusing to start" in stderr
    assert needle in stderr
    assert not port_is_open(port)


async def test_read_only_mode_advertises_only_reads_and_needs_no_approver(upstream, workdir):
    port = free_port()
    env = server_env(upstream, workdir, mode="read", with_approver=False, port=port)
    assert "ZITADEL_MCP_APPROVER_ISSUER" not in env
    with spawn_http(env, workdir, port):
        async with client_for(upstream) as http_client:
            _, tools = await initialize_and_list(f"http://127.0.0.1:{port}/mcp", http_client)
    assert "zitadel_list_users" in tools
    assert "zitadel_delete_user" not in tools
    assert "zitadel_create_human_user" not in tools


def test_private_key_is_never_in_the_server_log_or_process_startup_line(upstream, workdir):
    port = free_port()
    env = server_env(upstream, workdir, port=port)
    with spawn_http(env, workdir, port) as (_, log_path):
        time.sleep(0.2)
        log = log_path.read_text(errors="replace")
        # The startup line names the method and a credential fingerprint, never
        # the key: the fingerprint identifies which key loaded, not its bytes.
        assert "auth=private_key_jwt" in log
        assert "credential_fingerprint=" in log
        assert "PRIVATE KEY" not in log
        pem_body = upstream.private_pem.splitlines()[3]
        assert pem_body not in log


# -- delete verification over the real stack -------------------------------


async def test_delete_verified_by_404_readback_over_http(upstream, workdir):
    upstream.state.delete_readback = "404"
    port = free_port()
    env = server_env(upstream, workdir, port=port)
    url = f"http://127.0.0.1:{port}/mcp"
    private = Path(env["_APPROVER_PRIVATE"])
    try:
        with spawn_http(env, workdir, port):
            async with client_for(upstream) as http_client:
                from mcp.client.session import ClientSession
                from mcp.client.streamable_http import streamable_http_client

                async with streamable_http_client(url, http_client=http_client) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        args = {"user_id": "200000000000000003"}
                        approval = sign_approval(private, "zitadel_delete_user", args, origin=upstream.origin)
                        result = await session.call_tool("zitadel_delete_user", {**args, "approval": approval})
                        assert result.is_error is False, result
                        assert result.structured_content["deleted"] is True
                        assert result.structured_content["verified"] is True
                        assert result.structured_content["stateAfter"] == "not_found"
    finally:
        upstream.state.delete_readback = "state"


async def test_delete_denied_by_provider_is_not_reported_as_deleted(upstream, workdir):
    upstream.state.delete_status = 403
    port = free_port()
    env = server_env(upstream, workdir, port=port)
    url = f"http://127.0.0.1:{port}/mcp"
    private = Path(env["_APPROVER_PRIVATE"])
    try:
        with spawn_http(env, workdir, port):
            async with client_for(upstream) as http_client:
                from mcp.client.session import ClientSession
                from mcp.client.streamable_http import streamable_http_client

                async with streamable_http_client(url, http_client=http_client) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        args = {"user_id": "200000000000000002"}
                        approval = sign_approval(private, "zitadel_delete_user", args, origin=upstream.origin)
                        result = await session.call_tool("zitadel_delete_user", {**args, "approval": approval})
                        assert result.is_error is True
                        error = result.structured_content["error"]
                        assert error["code"] == "provider_error"
                        assert error["httpStatus"] == 403
                        assert error["denied"] is True
    finally:
        upstream.state.delete_status = None


# -- durable replay across restart ----------------------------------------


async def test_an_approval_cannot_be_replayed_after_a_server_restart(upstream, workdir):
    port = free_port()
    env = server_env(upstream, workdir, port=port)
    url = f"http://127.0.0.1:{port}/mcp"
    private = Path(env["_APPROVER_PRIVATE"])
    args = {"email": "restart@example.test", "given_name": "Re", "family_name": "Start"}
    approval = sign_approval(private, "zitadel_create_human_user", args, origin=upstream.origin)

    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    with spawn_http(env, workdir, port):
        async with client_for(upstream) as http_client:
            async with streamable_http_client(url, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    first = await session.call_tool("zitadel_create_human_user", {**args, "approval": approval})
                    assert first.is_error is False, first

    # Same directory, same approval, a brand-new process (port re-used after exit).
    with spawn_http(env, workdir, port):
        async with client_for(upstream) as http_client:
            async with streamable_http_client(url, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    replay = await session.call_tool("zitadel_create_human_user", {**args, "approval": approval})
                    assert replay.is_error is True
                    assert replay.structured_content["error"]["code"] == "approval_replayed"


async def test_two_concurrent_calls_with_one_approval_execute_once(upstream, workdir):
    import asyncio

    port = free_port()
    env = server_env(upstream, workdir, port=port)
    url = f"http://127.0.0.1:{port}/mcp"
    private = Path(env["_APPROVER_PRIVATE"])
    args = {"email": "concurrent@example.test", "given_name": "Con", "family_name": "Current"}
    approval = sign_approval(private, "zitadel_create_human_user", args, origin=upstream.origin)

    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    with spawn_http(env, workdir, port):
        async with client_for(upstream) as http_client:
            async with streamable_http_client(url, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    results = await asyncio.gather(
                        session.call_tool("zitadel_create_human_user", {**args, "approval": approval}),
                        session.call_tool("zitadel_create_human_user", {**args, "approval": approval}),
                    )
    successes = [r for r in results if not r.is_error]
    failures = [r for r in results if r.is_error]
    assert len(successes) == 1, results
    assert len(failures) == 1
    assert failures[0].structured_content["error"]["code"] == "approval_replayed"


# -- secrets -----------------------------------------------------------------


# -- review blockers: dry_run null, effect propagation, provider text ---------


async def test_explicit_dry_run_null_is_refused_over_real_http(upstream, workdir):
    """``dry_run: null`` must not execute. Absent must still execute.

    A JSON ``null`` is a value the caller sent: treating it as "absent" would
    run the write they meant to plan. Over the real streamable-HTTP stack, the
    SDK validates every declared parameter and would fill an omitted one with
    ``None``, so this exercises the middleware marker end to end.
    """
    port = free_port()
    env = server_env(upstream, workdir, port=port, ZITADEL_MCP_APPROVAL="agent", with_approver=False)
    url = f"http://127.0.0.1:{port}/mcp"
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    base = {
        "email": "null-plan@example.test",
        "given_name": "N",
        "family_name": "P",
        "organization_id": "100000000000000001",
    }
    before = len(upstream.requests(method="POST", path_prefix="/v2/users/new"))
    (workdir / "absent").mkdir(mode=0o700, exist_ok=True)
    with spawn_http(env, workdir, port):
        async with client_for(upstream) as http_client:
            async with streamable_http_client(url, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()

                    null_call = await session.call_tool(
                        "zitadel_create_human_user", {**base, "dry_run": None}
                    )
                    assert null_call.is_error is True, null_call
                    error = null_call.structured_content["error"]
                    assert error["code"] == "invalid_request"
                    assert error["field"] == "dry_run"
                    assert "null" in error["message"]

                    string_call = await session.call_tool(
                        "zitadel_create_human_user", {**base, "dry_run": "true"}
                    )
                    assert string_call.is_error is True
                    assert string_call.structured_content["error"]["field"] == "dry_run"

    after_refusals = upstream.requests(method="POST", path_prefix="/v2/users/new")
    assert len(after_refusals) == before, "a malformed dry_run must never reach ZITADEL"

    # Absent means execute — the documented default is unchanged.
    port2 = free_port()
    env2 = server_env(upstream, workdir / "absent", port=port2, ZITADEL_MCP_APPROVAL="agent", with_approver=False)
    url2 = f"http://127.0.0.1:{port2}/mcp"
    with spawn_http(env2, workdir / "absent", port2):
        async with client_for(upstream) as http_client:
            async with streamable_http_client(url2, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    created = await session.call_tool("zitadel_create_human_user", base)
                    assert created.is_error is False, created
                    assert created.structured_content["userId"]


@pytest.mark.parametrize(
    "operation, args, failure_key",
    [
        ("zitadel_add_machine_secret", {"user_id": "200000000000000010"}, "AddMachineSecret"),
        (
            "zitadel_create_api_application",
            {"project_id": "300000000000000001", "name": "fault-app"},
            "CreateApplication",
        ),
        (
            "zitadel_generate_application_secret",
            {"application_id": "500000000000000001", "project_id": "300000000000000001"},
            "GenerateClientSecret",
        ),
    ],
)
async def test_provider_error_on_a_secret_operation_withholds_provider_text(
    upstream, workdir, operation, args, failure_key
):
    """A provider body on a secret-returning call may carry the new secret.

    The fake echoes a sentinel secret in the error body — the worst case, and
    exactly what scrubbing "known" credentials cannot catch. Nothing of it may
    reach the MCP response, the audit log or the server log; the status still
    must, so the caller can react.
    """
    # The machine identity the fake has, so AddSecret reaches the injected failure.
    args = {"user_id": "200000000000000001"} if failure_key == "AddMachineSecret" else args
    sentinel = "LEAKED-SECRET-SENTINEL-0f9a2b7c"
    upstream.state.connect_failures[failure_key] = (
        500,
        {"code": "internal", "message": f"failed after issuing clientSecret={sentinel}"},
    )
    try:
        port = free_port()
        env = server_env(upstream, workdir, port=port, ZITADEL_MCP_APPROVAL="agent", with_approver=False)
        url = f"http://127.0.0.1:{port}/mcp"
        from mcp.client.session import ClientSession
        from mcp.client.streamable_http import streamable_http_client

        with spawn_http(env, workdir, port) as (_, log_path):
            async with client_for(upstream) as http_client:
                async with streamable_http_client(url, http_client=http_client) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        result = await session.call_tool(operation, args)
                        assert result.is_error is True, result
                        error = result.structured_content["error"]
                        assert error["code"] == "provider_error"
                        assert error["httpStatus"] == 500
                        assert error["denied"] is False
                        assert error["providerTextWithheld"] is True
                        assert error.get("providerCode") == "internal"
                        assert sentinel not in result.content[0].text
                        assert sentinel not in json.dumps(result.structured_content)
            log = log_path.read_text(errors="replace")
            assert sentinel not in log
        assert sentinel not in (workdir / "audit.jsonl").read_text()
    finally:
        upstream.state.connect_failures.pop(failure_key, None)


async def test_a_free_text_provider_code_is_dropped_too(upstream, workdir):
    """The ``code`` field is provider data like any other; only identifiers survive."""
    sentinel = "CODE-FIELD-SENTINEL-42f1"
    upstream.state.connect_failures["GenerateClientSecret"] = (
        400,
        {"code": f"invalid clientSecret={sentinel}", "message": "ignored"},
    )
    try:
        port = free_port()
        env = server_env(upstream, workdir, port=port, ZITADEL_MCP_APPROVAL="agent", with_approver=False)
        url = f"http://127.0.0.1:{port}/mcp"
        from mcp.client.session import ClientSession
        from mcp.client.streamable_http import streamable_http_client

        with spawn_http(env, workdir, port):
            async with client_for(upstream) as http_client:
                async with streamable_http_client(url, http_client=http_client) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        result = await session.call_tool(
                            "zitadel_generate_application_secret",
                            {"application_id": "500000000000000001", "project_id": "300000000000000001"},
                        )
                        assert result.is_error is True
                        error = result.structured_content["error"]
                        assert error["httpStatus"] == 400
                        assert error["providerCode"] is None
                        assert sentinel not in json.dumps(result.structured_content)
                        assert sentinel not in result.content[0].text
    finally:
        upstream.state.connect_failures.pop("GenerateClientSecret", None)


async def test_sink_failure_after_rotation_is_reported_with_its_effect_flag(upstream, workdir):
    """The rethrow that wraps a delivery failure must keep the sink's verdict.

    ZITADEL rotates the secret (the old one is now dead) and the sink refuses
    the write because its directory is no longer private. The tool must report
    ``secret_delivery_failed`` and carry the sink's ``secretMayReachStorage``
    through the operation's own rethrow, not drop it to the default ``False``.
    """
    port = free_port()
    env = server_env(upstream, workdir, port=port, ZITADEL_MCP_APPROVAL="agent", with_approver=False)
    url = f"http://127.0.0.1:{port}/mcp"
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    sink = workdir / "secrets"
    with spawn_http(env, workdir, port):
        async with client_for(upstream) as http_client:
            async with streamable_http_client(url, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    created = await session.call_tool(
                        "zitadel_create_api_application",
                        {"project_id": "300000000000000001", "name": "rotate-me"},
                    )
                    assert created.is_error is False, created
                    application_id = created.structured_content["applicationId"]
                    # Rotate once successfully so the operation is proven live.
                    ok = await session.call_tool(
                        "zitadel_generate_application_secret",
                        {"application_id": application_id, "project_id": "300000000000000001"},
                    )
                    assert ok.is_error is False, ok
                    sink.chmod(0o755)
                    refused = await session.call_tool(
                        "zitadel_generate_application_secret",
                        {"application_id": application_id, "project_id": "300000000000000001"},
                    )
                    sink.chmod(0o700)
                    assert refused.is_error is True, refused
                    error = refused.structured_content["error"]
                    assert error["code"] == "secret_delivery_failed"
                    assert error["providerWriteMayHaveOccurred"] is True
                    # The sink refused before any byte was written.
                    assert error["secretMayReachStorage"] is False


async def test_generated_client_secrets_never_reach_the_log_or_audit(upstream, workdir):
    port = free_port()
    env = server_env(upstream, workdir, port=port)
    url = f"http://127.0.0.1:{port}/mcp"
    private = Path(env["_APPROVER_PRIVATE"])
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    with spawn_http(env, workdir, port) as (_, log_path):
        async with client_for(upstream) as http_client:
            async with streamable_http_client(url, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    machine_args = {"name": "svc-m2m", "organization_id": "100000000000000001"}
                    approval = sign_approval(private, "zitadel_create_machine_user", machine_args, origin=upstream.origin)
                    created = await session.call_tool("zitadel_create_machine_user", {**machine_args, "approval": approval})
                    assert created.is_error is False, created
                    user_id = created.structured_content["userId"]

                    secret_args = {"user_id": user_id}
                    approval = sign_approval(private, "zitadel_add_machine_secret", secret_args, origin=upstream.origin)
                    secret = await session.call_tool("zitadel_add_machine_secret", {**secret_args, "approval": approval})
                    assert secret.is_error is False, secret
                    value = Path(secret.structured_content["secretFile"]).read_text()
                    assert value in upstream.state.secrets
                    assert "clientSecret" not in secret.structured_content
                    assert value not in secret.content[0].text

                    app_args = {"project_id": "300000000000000001", "name": "svc-m2m-client"}
                    approval = sign_approval(private, "zitadel_create_api_application", app_args, origin=upstream.origin)
                    app = await session.call_tool("zitadel_create_api_application", {**app_args, "approval": approval})
                    assert app.is_error is False, app
                    app_secret = Path(app.structured_content["secretFile"]).read_text()
                    assert app_secret in upstream.state.secrets
                    assert "clientSecret" not in app.structured_content
                    assert app_secret not in app.content[0].text

        log = log_path.read_text(errors="replace")
        audit = (workdir / "audit.jsonl").read_text()
        for surface in (log, audit):
            assert value not in surface
            assert app_secret not in surface
        assert "secretIsShownOnce" in secret.structured_content


async def test_a_write_server_without_a_replay_store_refuses_to_start(upstream, workdir):
    port = free_port()
    env = server_env(upstream, workdir, port=port, ZITADEL_MCP_APPROVAL_STORE_DIR="")
    result = subprocess.run(
        [sys.executable, "-m", "zitadel_ops.http_main"],
        env=env,
        cwd=str(REPO_ROOT),
        capture_output=True,
        timeout=60,
    )
    stderr = result.stderr.decode()
    assert result.returncode == 2
    assert "ZITADEL_MCP_APPROVAL_STORE_DIR is required" in stderr
    assert not port_is_open(port)


# -- client credentials over the real HTTP stack ----------------------------

CC_CLIENT_ID = "synthetic-client-opaque-id"
CC_CLIENT_SECRET = "cc-secret-0123456789abcdef-do-not-log"


def cc_server_env(upstream: FakeZitadel, workdir: Path, *, port: int, mode: str = "read", **overrides: str | None) -> dict[str, str]:
    """A read-only deployment authenticated with client credentials only.

    No service user id: the live client id is opaque, and this server must not
    assume it is a user id.
    """
    credentials = workdir / "provisioner-client.json"
    credentials.write_text(json.dumps({"client_id": CC_CLIENT_ID, "client_secret": CC_CLIENT_SECRET}))
    credentials.chmod(0o600)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONPATH": f"{SERVER_SRC}:{TRANSPORT_SRC}",
        "PYTHONDONTWRITEBYTECODE": "1",
        "MCP_HTTP_AUTH_TOKEN": TEST_TOKEN,
        "MCP_HTTP_HOST": "127.0.0.1",
        "MCP_HTTP_PORT": str(port),
        "MCP_HTTP_ALLOWED_HOSTS": "127.0.0.1",
        "ZITADEL_BASE_URL": upstream.origin,
        "ZITADEL_CLIENT_CREDENTIALS_FILE": str(credentials),
        "ZITADEL_MCP_MODE": mode,
        "ZITADEL_CA_BUNDLE": upstream.ca_bundle,
        "ZITADEL_MCP_LOG_LEVEL": "INFO",
    }
    for name, value in overrides.items():
        if value is None:
            env.pop(name, None)
        else:
            env[name] = value
    return env


async def test_client_credentials_deployment_reads_and_redacts(upstream, workdir):
    """The deployment shape: opaque client id, no user id, whoami stays honest."""
    upstream.state.client_id = CC_CLIENT_ID
    upstream.state.client_secret = CC_CLIENT_SECRET
    port = free_port()
    env = cc_server_env(upstream, workdir, port=port)
    assert "ZITADEL_SERVICE_USER_ID" not in env
    url = f"http://127.0.0.1:{port}/mcp"
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    before_tokens = len(upstream.requests(path_prefix="/oauth/v2/token"))
    try:
        with spawn_http(env, workdir, port) as (_, log_path):
            async with client_for(upstream) as http_client:
                async with streamable_http_client(url, http_client=http_client) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        me = await session.call_tool("zitadel_whoami", {})
                        assert me.is_error is False, me
                        payload = me.structured_content
                        assert payload["authenticationMethod"] == "client_credentials"
                        assert payload["serviceUserId"] is None
                        assert payload["serviceUserLookup"] == "not_configured"
                        assert payload["user"] is None

                        users = await session.call_tool("zitadel_list_users", {"page_size": 2})
                        assert users.is_error is False, users
                        assert users.structured_content["totalResult"] >= 2

                        orgs = await session.call_tool("zitadel_list_organizations", {})
                        assert orgs.is_error is False, orgs

                        projects = await session.call_tool("zitadel_list_projects", {})
                        assert projects.is_error is False, projects
                        assert projects.structured_content["totalResult"] >= 1

                        body = me.content[0].text + users.content[0].text
            log = log_path.read_text(errors="replace")
        token_requests = upstream.requests(path_prefix="/oauth/v2/token")[before_tokens:]
        assert token_requests, "the client-credentials exchange must have happened"
        for request in token_requests:
            assert request["headers"]["authorization"].startswith("Basic ")
            assert CC_CLIENT_SECRET not in request["body"]
            assert request["body"].startswith("grant_type=client_credentials")
        for surface in (log, body):
            assert CC_CLIENT_SECRET not in surface
            assert CC_CLIENT_ID not in surface
        assert "auth=client_credentials" in log
        assert "service_user=unset" in log
    finally:
        upstream.state.client_id = "78366401571920522@acme"
        upstream.state.client_secret = "veryweaksecret!"


def test_a_client_credentials_deployment_refuses_to_start_with_a_readable_credentials_file(upstream, workdir):
    upstream.state.client_id = CC_CLIENT_ID
    upstream.state.client_secret = CC_CLIENT_SECRET
    try:
        port = free_port()
        env = cc_server_env(upstream, workdir, port=port)
        Path(env["ZITADEL_CLIENT_CREDENTIALS_FILE"]).chmod(0o644)
        result = subprocess.run(
            [sys.executable, "-m", "zitadel_ops.http_main"],
            env=env,
            cwd=str(REPO_ROOT),
            capture_output=True,
            timeout=60,
        )
    finally:
        upstream.state.client_id = "78366401571920522@acme"
        upstream.state.client_secret = "veryweaksecret!"
    stderr = result.stderr.decode()
    assert result.returncode == 2, stderr
    assert "group or others" in stderr
    assert CC_CLIENT_SECRET not in stderr
    assert not port_is_open(port)


# -- organizations and machine credentials over the real transport ---------


async def test_organizations_and_machine_credentials_over_http(upstream, workdir):
    """The full path: real HTTP client, real JSON, fake ZITADEL, sink only.

    Proves what the in-process tests cannot: the 201 from ``AddOrganization`` is
    accepted, the request bodies survive ``httpx`` JSON encoding with the
    declared field names, the base64 ``keyContent`` is decoded before delivery,
    and no key document or PAT appears in the response, the log or the audit
    file.
    """
    port = free_port()
    env = server_env(
        upstream, workdir, port=port, with_approver=False, ZITADEL_MCP_APPROVAL="agent"
    )
    url = f"http://127.0.0.1:{port}/mcp"
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    org_name = f"Expansion {time.time_ns()}"
    renamed = org_name + " Renamed"
    expires = "2099-01-01T00:00:00Z"

    with spawn_http(env, workdir, port) as (_, log_path):
        async with client_for(upstream) as http_client:
            async with streamable_http_client(url, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()

                    created = await session.call_tool("zitadel_create_organization", {"name": org_name})
                    assert created.is_error is False, created
                    org_id = created.structured_content["organizationId"]
                    assert created.structured_content["verified"] is True
                    assert created.structured_content["organization"]["name"] == org_name

                    renamed_result = await session.call_tool(
                        "zitadel_update_organization_name",
                        {"organization_id": org_id, "name": renamed},
                    )
                    assert renamed_result.is_error is False, renamed_result
                    assert renamed_result.structured_content["verified"] is True
                    assert renamed_result.structured_content["name"] == renamed

                    machine = await session.call_tool(
                        "zitadel_create_machine_user", {"name": f"svc-expansion-{org_id}"}
                    )
                    assert machine.is_error is False, machine
                    user_id = machine.structured_content["userId"]

                    key = await session.call_tool(
                        "zitadel_create_machine_key",
                        {"user_id": user_id, "expiration_date": expires},
                    )
                    assert key.is_error is False, key
                    key_payload = key.structured_content
                    assert key_payload["keyId"] in upstream.state.keys
                    assert key_payload["verified"] is True
                    key_file = Path(key_payload["secretFile"])
                    assert key_file.read_text() == upstream.state.issued_key_documents[-1]
                    assert key_file.stat().st_mode & 0o077 == 0

                    pat = await session.call_tool(
                        "zitadel_create_personal_access_token",
                        {"user_id": user_id, "expiration_date": expires},
                    )
                    assert pat.is_error is False, pat
                    pat_payload = pat.structured_content
                    assert pat_payload["tokenId"] in upstream.state.pats
                    assert pat_payload["verified"] is True
                    pat_file = Path(pat_payload["secretFile"])
                    assert pat_file.read_text() == upstream.state.issued_pats[-1]

                    keys = await session.call_tool("zitadel_list_machine_keys", {"user_id": user_id})
                    assert keys.is_error is False, keys
                    assert [k["keyId"] for k in keys.structured_content["keys"]] == [key_payload["keyId"]]

                    tokens = await session.call_tool(
                        "zitadel_list_personal_access_tokens", {"user_id": user_id}
                    )
                    assert tokens.is_error is False, tokens
                    assert [t["tokenId"] for t in tokens.structured_content["personalAccessTokens"]] == [
                        pat_payload["tokenId"]
                    ]

                    body = key.content[0].text + pat.content[0].text
        log = log_path.read_text(errors="replace")

    # What reached the fake, checked against the v4.20.5 request contracts.
    org_creates = upstream.requests(method="POST", path_prefix="/v2/organizations")
    create_body = next(
        json.loads(r["body"]) for r in org_creates if json.loads(r["body"]).get("name") == org_name
    )
    assert create_body == {"name": org_name}
    update_body = next(
        json.loads(r["body"]) for r in org_creates if json.loads(r["body"]).get("name") == renamed
    )
    assert update_body == {"name": renamed}

    key_request = next(
        r for r in upstream.requests(method="POST") if r["path"].endswith(f"/v2/users/{user_id}/keys")
    )
    assert json.loads(key_request["body"]) == {"userId": user_id, "expirationDate": expires}
    pat_request = next(
        r for r in upstream.requests(method="POST") if r["path"].endswith(f"/v2/users/{user_id}/pats")
    )
    assert json.loads(pat_request["body"]) == {"userId": user_id, "expirationDate": expires}

    # The listing requests carry the user scope in the body, not the path.
    for search_path in ("/v2/users/keys/search", "/v2/users/pats/search"):
        search = next(r for r in upstream.requests(method="POST") if r["path"] == search_path)
        assert json.loads(search["body"])["filters"] == [{"userIdFilter": {"id": user_id}}]

    # No credential value anywhere a caller or an operator can read it.
    audit = (workdir / "audit.jsonl").read_text()
    for secret in (upstream.state.issued_key_documents[-1], upstream.state.issued_pats[-1]):
        assert secret not in body
        assert secret not in log
        assert secret not in audit
        # The key document contains a PEM block; no line of it may appear.
        for line in secret.splitlines():
            if line and "PRIVATE KEY" not in line:
                assert line not in body
                assert line not in log
    assert "response contained a secret; value not logged" in audit
