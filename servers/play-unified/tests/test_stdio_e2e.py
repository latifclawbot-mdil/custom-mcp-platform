"""End-to-end over the real stdio transport: ``python -m play_unified``.

Each test spawns the shipped entry point as a subprocess and drives it with the
SDK's ``ClientSession``: a real ``initialize`` handshake, ``tools/list`` and
``tools/call`` on the wire, against an in-process loopback fake upstream. The
subprocess has an empty ``HOME`` and no ADC, so it cannot reach a real account.

This is where the transport-level schema guard and the wire shape of an error
are proven, not just the in-process behaviour.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from mcp.client.session import ClientSession
from mcp.client.stdio import stdio_client

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mcp_harness import (  # noqa: E402
    ALLOWED,
    PKG,
    READ_ONLY_PKG,
    READ_PACKAGES_ENV,
    REPO_ROOT,
    SRC,
    WRITABLE,
    WRITE_PACKAGES_ENV,
    FakeUpstream,
    server_env,
    stdio_params,
)

pytestmark = pytest.mark.anyio


@pytest.fixture
def upstream():
    with FakeUpstream() as server:
        yield server


def payload_of(result) -> dict:
    texts = [b.text for b in result.content if getattr(b, "type", None) == "text"]
    assert texts, "tool result contained no text content"
    return json.loads(texts[0])


async def with_client(upstream, body, **extra):
    sp = stdio_params(upstream, **extra)
    async with stdio_client(sp) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            init = await session.initialize()
            return await body(session, init)


# ---------------------------------------------------------------------------
# Startup contract
# ---------------------------------------------------------------------------

def test_missing_read_scope_exits_before_serving():
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": str(SRC),
        "HOME": str(REPO_ROOT / "tests" / "_nohome_never_used"),
        WRITE_PACKAGES_ENV: WRITABLE,
    }
    env.pop("GOOGLE_APPLICATION_CREDENTIALS", None)
    completed = subprocess.run(
        [sys.executable, "-m", "play_unified"],
        input=b"",
        capture_output=True,
        env=env,
        cwd=str(REPO_ROOT),
        timeout=60,
    )
    assert completed.returncode == 2, completed.stderr
    assert READ_PACKAGES_ENV.encode() in completed.stderr


def test_missing_write_scope_exits_before_serving():
    """A read scope alone must not start a server that could write to it."""
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": str(SRC),
        "HOME": str(REPO_ROOT / "tests" / "_nohome_never_used"),
        READ_PACKAGES_ENV: ALLOWED,
    }
    env.pop("GOOGLE_APPLICATION_CREDENTIALS", None)
    completed = subprocess.run(
        [sys.executable, "-m", "play_unified"],
        input=b"",
        capture_output=True,
        env=env,
        cwd=str(REPO_ROOT),
        timeout=60,
    )
    assert completed.returncode == 2, completed.stderr
    assert WRITE_PACKAGES_ENV.encode() in completed.stderr


def test_unparseable_gate_exits_before_serving():
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": str(SRC),
        READ_PACKAGES_ENV: ALLOWED,
        WRITE_PACKAGES_ENV: WRITABLE,
        "PLAY_UNIFIED_ENABLE_RELEASE_GATE": "ture",
    }
    completed = subprocess.run(
        [sys.executable, "-m", "play_unified"],
        input=b"",
        capture_output=True,
        env=env,
        cwd=str(REPO_ROOT),
        timeout=60,
    )
    assert completed.returncode == 2, completed.stderr
    assert b"PLAY_UNIFIED_ENABLE_RELEASE_GATE" in completed.stderr


# ---------------------------------------------------------------------------
# Handshake, discovery, annotations
# ---------------------------------------------------------------------------

async def test_initialize_reports_the_unified_server(upstream):
    async def body(session, init):
        return init

    init = await with_client(upstream, body)
    assert init.server_info.name == "play-unified"


async def test_tools_list_has_reads_writes_and_no_commit(upstream):
    async def body(session, init):
        return await session.list_tools()

    listing = await with_client(upstream, body)
    names = {t.name for t in listing.tools}
    assert "list_reviews" in names
    assert "play_listing_update" in names
    assert "play_describe_capability" in names
    assert "play_edit_commit" not in names
    assert not any("commit" in n for n in names)
    for tool in listing.tools:
        assert tool.input_schema.get("additionalProperties") is False, tool.name


async def test_annotations_split_reads_from_writes_on_the_wire(upstream):
    async def body(session, init):
        return await session.list_tools()

    by_name = {t.name: t for t in (await with_client(upstream, body)).tools}
    assert by_name["list_reviews"].annotations.read_only_hint is True
    assert by_name["play_edit_get"].annotations.read_only_hint is True
    assert by_name["play_listing_update"].annotations.read_only_hint is False
    assert by_name["play_listing_delete"].annotations.destructive_hint is True


# ---------------------------------------------------------------------------
# Real calls over the wire
# ---------------------------------------------------------------------------

async def test_read_over_stdio(upstream):
    async def body(session, init):
        return await session.call_tool("get_order",
                                       {"package_name": PKG, "order_id": "GPA.1234"})

    result = await with_client(upstream, body)
    assert result.is_error is False
    payload = payload_of(result)
    assert payload["method_id"] == "orders.get"
    assert upstream.last().method == "GET"
    assert upstream.last().path.endswith("/orders/GPA.1234")


async def test_write_over_stdio_next_to_a_read(upstream):
    async def body(session, init):
        opened = payload_of(await session.call_tool(
            "play_edit_insert", {"package_name": PKG}))
        reply = await session.call_tool("play_review_reply", {
            "package_name": PKG, "review_id": "r-1", "reply_text": "thanks",
        })
        return opened, reply

    opened, reply = await with_client(upstream, body)
    assert opened["data"]["edit_id"] == "edit-1"
    assert reply.is_error is False
    assert [r.method for r in upstream.requests] == ["POST", "POST"]
    assert upstream.last().path.endswith("/reviews/r-1:reply")


async def test_schema_guard_rejects_an_extra_argument_on_the_wire(upstream):
    async def body(session, init):
        return await session.call_tool("list_reviews", {
            "package_name": PKG, "price": "9.99"})

    result = await with_client(upstream, body)
    assert result.is_error is True
    assert "price" in result.content[0].text
    assert upstream.requests == []


async def test_policy_refusal_is_an_error_result_on_the_wire(upstream):
    async def body(session, init):
        return await session.call_tool("play_edit_insert",
                                       {"package_name": "com.evil.app"})

    result = await with_client(upstream, body)
    assert result.is_error is True
    assert "not in" in result.content[0].text
    assert upstream.requests == []


async def test_read_only_package_is_refused_for_a_write_on_the_wire(upstream):
    """The end-to-end proof that a read scope does not grant write authority."""

    async def body(session, init):
        read = await session.call_tool(
            "list_reviews", {"package_name": READ_ONLY_PKG})
        write = await session.call_tool(
            "play_edit_insert", {"package_name": READ_ONLY_PKG})
        return read, write

    read, write = await with_client(upstream, body)
    assert read.is_error is False
    assert write.is_error is True
    assert WRITE_PACKAGES_ENV in write.content[0].text
    # Only the read reached the fake: the refused write sent nothing at all.
    assert [r.method for r in upstream.requests] == ["GET"]
    assert READ_ONLY_PKG in upstream.last().path


async def test_commit_refusal_has_no_tool_to_call(upstream):
    async def body(session, init):
        return await session.call_tool("play_edit_commit", {"package_name": PKG})

    result = await with_client(upstream, body)
    assert result.is_error is True
    assert "play_edit_commit" in result.content[0].text
    assert upstream.requests == []


async def test_capability_tool_over_stdio_reports_commit_unavailable(upstream):
    async def body(session, init):
        return await session.call_tool("play_describe_capability", {})

    payload = payload_of(await with_client(upstream, body))
    assert payload["data"]["commit_available"] is False
    assert payload["data"]["server"] == "play-unified"
