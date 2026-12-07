"""Over the real MCP HTTP transport: the plan's delivery block, and PEM public keys.

Two review findings are pinned here on the surface a caller actually uses — a
subprocess ``python -m zitadel_ops.http_main`` server, the Streamable-HTTP
transport and the MCP client, against the fake HTTPS ZITADEL:

**B1 — a ``dry_run`` plan must not claim a write it would not make.** An occupied
named destination is refused *before* ZITADEL is asked, and the plan has to say
``writesAnything: false`` (it said ``true``). The same call with ``replace``
says true, and executing the occupied one is refused with no provider request.

**B2 — a standard multi-line public PEM must be accepted where the tool requires
one.** ``zitadel_create_machine_key`` takes a detached public key; the canonical
form refused every value with a line break, so the only legal input was
impossible to send. The transport test sends a real 2048-bit RSA public key as a
multi-line PEM, asserts the key reaches the provider (base64 ``publicKey`` in the
``AddKey`` body), that the call succeeds with no secret file, and that neither
half of the key pair appears in the response, the log or the audit log. A private
key is refused before any request is sent.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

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


def _destination_env(workdir: Path, name: str = "app") -> tuple[dict[str, str], Path, Path]:
    directory = workdir / "dest"
    directory.mkdir(mode=0o700, exist_ok=True)
    directory.chmod(0o700)
    target = directory / f"{name}-client.secret"
    return {"ZITADEL_MCP_SECRET_DESTINATIONS": f"{name}={target}"}, directory, target


def _rsa_pair() -> tuple[str, str]:
    """A throwaway 2048-bit RSA pair: the standard multi-line PEM form."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    assert public.count("\n") >= 5, "the fixture must be a genuinely multi-line PEM"
    return public, private


def _env(upstream, workdir: Path, port: int, **overrides: str | None) -> dict[str, str]:  # noqa: ANN001 - harness types
    return server_env(
        upstream,
        workdir,
        port=port,
        with_approver=False,
        ZITADEL_MCP_APPROVAL="agent",
        ZITADEL_MCP_SECRET_SINK_DIR=None,
        **overrides,
    )


async def test_a_plan_over_http_does_not_claim_a_write_for_an_occupied_destination(upstream, workdir):
    overrides, directory, target = _destination_env(workdir)
    target.write_text("the-credential-the-consumer-uses-today")
    target.chmod(0o600)
    port = free_port()
    env = _env(upstream, workdir, port, **overrides)
    url = f"http://127.0.0.1:{port}/mcp"
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    with spawn_http(env, workdir, port) as (_, log_path):
        async with client_for(upstream) as http_client:
            async with streamable_http_client(url, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    created = await session.call_tool(
                        "zitadel_create_machine_user", {"name": "svc-plan"}
                    )
                    assert created.is_error is False, created
                    user_id = created.structured_content["userId"]

                    before = len(upstream.requests(method="POST", path_prefix="/v2/users/"))
                    plan = await session.call_tool(
                        "zitadel_add_machine_secret",
                        {"user_id": user_id, "dry_run": True},
                    )
                    assert plan.is_error is False, plan
                    delivery = plan.structured_content["delivery"]
                    assert delivery["resolvable"] is True
                    assert delivery["existing"] is True
                    assert delivery["code"] == "destination_exists"
                    assert delivery["writesAnything"] is False
                    assert delivery["wouldWrite"] is False
                    assert len(upstream.requests(method="POST", path_prefix="/v2/users/")) == before

                    # Executing the same call is refused before ZITADEL is asked.
                    refused = await session.call_tool(
                        "zitadel_add_machine_secret", {"user_id": user_id}
                    )
                    assert refused.is_error is True, refused
                    error = refused.structured_content["error"]
                    assert error["code"] == "destination_exists"
                    assert error["providerCallMade"] is False
                    assert len(upstream.requests(method="POST", path_prefix="/v2/users/")) == before
                    assert target.read_text() == "the-credential-the-consumer-uses-today"
        assert "the-credential-the-consumer-uses-today" not in log_path.read_text(errors="replace")


async def test_a_plan_over_http_says_it_would_write_for_a_replaceable_destination(upstream, workdir):
    overrides, _directory, target = _destination_env(workdir)
    target.write_text("an-earlier-credential")
    target.chmod(0o600)
    port = free_port()
    env = _env(upstream, workdir, port, **overrides)
    url = f"http://127.0.0.1:{port}/mcp"
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    with spawn_http(env, workdir, port):
        async with client_for(upstream) as http_client:
            async with streamable_http_client(url, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    created = await session.call_tool(
                        "zitadel_create_machine_user", {"name": "svc-plan-replace"}
                    )
                    user_id = created.structured_content["userId"]
                    plan = await session.call_tool(
                        "zitadel_add_machine_secret",
                        {"user_id": user_id, "replace": True, "dry_run": True},
                    )
                    assert plan.is_error is False, plan
                    delivery = plan.structured_content["delivery"]
                    assert delivery["writesAnything"] is True
                    assert delivery["existing"] is True
                    assert "code" not in delivery
                    assert target.read_text() == "an-earlier-credential"


async def test_a_multiline_public_pem_is_accepted_over_http_and_issues_no_secret(upstream, workdir):
    overrides, directory, _target = _destination_env(workdir)
    public, private = _rsa_pair()
    port = free_port()
    env = _env(upstream, workdir, port, **overrides)
    url = f"http://127.0.0.1:{port}/mcp"
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    with spawn_http(env, workdir, port) as (_, log_path):
        async with client_for(upstream) as http_client:
            async with streamable_http_client(url, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    created = await session.call_tool(
                        "zitadel_create_machine_user", {"name": "svc-pem"}
                    )
                    assert created.is_error is False, created
                    user_id = created.structured_content["userId"]

                    # The plan is reachable with the PEM in place (it used to be
                    # refused as an argument with line breaks).
                    plan = await session.call_tool(
                        "zitadel_create_machine_key",
                        {
                            "user_id": user_id,
                            "expiration_date": "2027-01-01T00:00:00Z",
                            "public_key": public,
                            "dry_run": True,
                        },
                    )
                    assert plan.is_error is False, plan
                    assert "delivery" not in plan.structured_content
                    assert private.splitlines()[1] not in json.dumps(plan.structured_content)

                    created_key = await session.call_tool(
                        "zitadel_create_machine_key",
                        {
                            "user_id": user_id,
                            "expiration_date": "2027-01-01T00:00:00Z",
                            "public_key": public,
                        },
                    )
                    assert created_key.is_error is False, created_key
                    payload = created_key.structured_content
                    assert payload["publicKeySupplied"] is True
                    assert payload["secretReturnedInResponse"] is False
                    assert "secretFile" not in payload
                    assert list(directory.iterdir()) == [], "a public key form writes no secret file"

                    # The provider received the public half, base64-encoded in the
                    # ``bytes`` field, and no private material.
                    adds = [
                        call
                        for call in upstream.requests(
                            method="POST", path_prefix=f"/v2/users/{user_id}/keys"
                        )
                    ]
                    assert len(adds) == 1, adds
                    body = json.loads(adds[0]["body"])
                    assert base64.b64decode(body["publicKey"]).decode("ascii") == public
                    assert "PRIVATE" not in json.dumps(body)

                    rendered = created_key.content[0].text + json.dumps(payload)
                    assert private.splitlines()[1] not in rendered
                    assert "PRIVATE KEY" not in rendered
        log = log_path.read_text(errors="replace")
        assert private.splitlines()[1] not in log
        assert "PRIVATE KEY" not in log
    audit = (workdir / "audit.jsonl").read_text()
    assert private.splitlines()[1] not in audit


async def test_a_private_key_in_the_public_key_slot_is_refused_over_http(upstream, workdir):
    overrides, directory, _target = _destination_env(workdir)
    _public, private = _rsa_pair()
    port = free_port()
    env = _env(upstream, workdir, port, **overrides)
    url = f"http://127.0.0.1:{port}/mcp"
    from mcp.client.session import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    with spawn_http(env, workdir, port) as (_, log_path):
        async with client_for(upstream) as http_client:
            async with streamable_http_client(url, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    created = await session.call_tool(
                        "zitadel_create_machine_user", {"name": "svc-pem-private"}
                    )
                    user_id = created.structured_content["userId"]
                    before = len(upstream.requests(method="POST", path_prefix=f"/v2/users/{user_id}/keys"))
                    refused = await session.call_tool(
                        "zitadel_create_machine_key",
                        {
                            "user_id": user_id,
                            "expiration_date": "2027-01-01T00:00:00Z",
                            "public_key": private,
                        },
                    )
                    assert refused.is_error is True, refused
                    error = refused.structured_content["error"]
                    assert error["code"] == "invalid_request"
                    assert error["field"] == "public_key"
                    assert "PUBLIC half only" in error["message"]
                    # The refusal never quotes the key material.
                    assert private.splitlines()[1] not in json.dumps(refused.structured_content)
                    after = len(upstream.requests(method="POST", path_prefix=f"/v2/users/{user_id}/keys"))
                    assert after == before, "a private key must never reach the instance"
                    assert list(directory.iterdir()) == []
        assert private.splitlines()[1] not in log_path.read_text(errors="replace")
