"""End-to-end tests over the real MCP stdio transport.

Each test spawns ``python -m gsc_unified`` through the SDK's own
``stdio_client`` and drives it with a real ``ClientSession``: a genuine
``initialize`` handshake, a genuine ``tools/list``, and genuine ``tools/call``
messages on the wire, including real ``PUT``/``DELETE`` requests to the loopback
fake provider.

Nothing here calls a tool function directly. The subprocess has an empty
``HOME``, no ADC file, and no service-account path, so it cannot reach a real
Google account; the only credentials it sees are the loopback-gated static
tokens — one per half.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mcp_harness import (  # noqa: E402
    ALLOWED_SITE,
    ALLOWED_URL_PREFIX,
    READ_ONLY_SITE,
    READ_STATIC_TOKEN,
    SITEMAP,
    WRITE_STATIC_TOKEN,
    FakeGscProvider,
    read_capture,
    read_write_capture,
    server_env,
)

pytestmark = pytest.mark.anyio

READ_TOOLS = ["gsc_inspect_url", "gsc_list_sitemaps", "gsc_list_sites", "gsc_search_analytics"]
WRITE_TOOLS = ["gsc_add_site", "gsc_delete_site", "gsc_delete_sitemap", "gsc_submit_sitemap"]
ALL_TOOLS = sorted(READ_TOOLS + WRITE_TOOLS)


@pytest.fixture
def provider():
    with FakeGscProvider() as server:
        yield server


@pytest.fixture
def capture_dir(tmp_path):
    path = tmp_path / "capture"
    path.mkdir()
    return path


@pytest.fixture
def write_capture_dir(tmp_path):
    path = tmp_path / "write-capture"
    path.mkdir()
    return path


def params(provider, capture_dir, write_capture_dir, **extra) -> StdioServerParameters:
    env = server_env(provider, capture_dir, write_capture_dir, **extra)
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "gsc_unified"],
        env=env,
        cwd=str(Path(__file__).resolve().parents[1]),
    )


def payload_of(result) -> dict:
    texts = [b.text for b in result.content if getattr(b, "type", None) == "text"]
    assert texts, "tool result contained no text content"
    return json.loads(texts[0])


async def with_client(provider, capture_dir, write_capture_dir, body, **extra):
    sp = params(provider, capture_dir, write_capture_dir, **extra)
    async with stdio_client(sp) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            init = await session.initialize()
            return await body(session, init)


# --------------------------------------------------------------------------
# Handshake and discovery: one server, eight tools, truthful annotations
# --------------------------------------------------------------------------


async def test_initialize_reports_a_single_unified_identity(
    provider, capture_dir, write_capture_dir
):
    async def body(session, init):
        return init

    init = await with_client(provider, capture_dir, write_capture_dir, body)
    assert init.server_info.name == "gsc-unified"
    assert init.protocol_version


async def test_tools_list_is_the_union_of_both_original_servers(
    provider, capture_dir, write_capture_dir
):
    async def body(session, init):
        return await session.list_tools()

    listing = await with_client(provider, capture_dir, write_capture_dir, body)
    assert sorted(t.name for t in listing.tools) == ALL_TOOLS
    # Exactly the eight: no generic request tool, no extra read or write.
    assert len(listing.tools) == 8
    for tool in listing.tools:
        assert tool.description and len(tool.description) > 40, tool.name
        assert tool.input_schema["type"] == "object"
        assert tool.input_schema.get("additionalProperties") is False


async def test_annotations_are_truthful_per_operation_on_one_wire(
    provider, capture_dir, write_capture_dir
):
    async def body(session, init):
        return await session.list_tools()

    listing = await with_client(provider, capture_dir, write_capture_dir, body)
    by_name = {t.name: t for t in listing.tools}
    for name in READ_TOOLS:
        assert by_name[name].annotations.read_only_hint is True, name
        assert by_name[name].annotations.destructive_hint is False, name
    for name in WRITE_TOOLS:
        assert by_name[name].annotations.read_only_hint is False, name
        assert by_name[name].annotations.idempotent_hint is True, name
    assert by_name["gsc_delete_site"].annotations.destructive_hint is True
    assert by_name["gsc_delete_sitemap"].annotations.destructive_hint is True
    assert by_name["gsc_add_site"].annotations.destructive_hint is False
    assert by_name["gsc_submit_sitemap"].annotations.destructive_hint is False


async def test_required_arguments_match_the_original_schemas(
    provider, capture_dir, write_capture_dir
):
    async def body(session, init):
        return await session.list_tools()

    by_name = {
        t.name: t
        for t in (await with_client(provider, capture_dir, write_capture_dir, body)).tools
    }
    assert by_name["gsc_list_sites"].input_schema["required"] == []
    assert by_name["gsc_search_analytics"].input_schema["required"] == [
        "site_url",
        "start_date",
        "end_date",
    ]
    assert by_name["gsc_inspect_url"].input_schema["required"] == ["site_url", "url"]
    assert by_name["gsc_add_site"].input_schema["required"] == ["site_url"]
    assert by_name["gsc_submit_sitemap"].input_schema["required"] == [
        "site_url",
        "sitemap_url",
    ]
    # Bounds survive the merge: the integer schema is not the SDK's `Any` default.
    row_limit = by_name["gsc_search_analytics"].input_schema["properties"]["row_limit"]
    assert row_limit == {
        "type": "integer",
        "minimum": 1,
        "maximum": 25000,
        "description": "Rows per API page, 1-25000 (default 1000).",
    }


# --------------------------------------------------------------------------
# The core requirement: one read and one write, through one server
# --------------------------------------------------------------------------


async def test_one_read_and_one_write_through_the_same_server(
    provider, capture_dir, write_capture_dir
):
    async def body(session, init):
        read = await session.call_tool(
            "gsc_list_sitemaps", {"site_url": ALLOWED_SITE}
        )
        write = await session.call_tool(
            "gsc_submit_sitemap", {"site_url": ALLOWED_SITE, "sitemap_url": SITEMAP}
        )
        return read, write

    read, write = await with_client(provider, capture_dir, write_capture_dir, body)
    read_payload = payload_of(read)
    write_payload = payload_of(write)

    assert read_payload["ok"] is True
    assert read_payload["tool"] == "gsc_list_sitemaps"
    assert read_payload["sitemaps_returned"] == 1
    assert read.is_error is False

    assert write_payload["ok"] is True
    assert write_payload["tool"] == "gsc_submit_sitemap"
    assert write_payload["operation"] == "sitemaps.submit"
    assert write_payload["applied"] is True
    assert write.is_error is False

    # The read hit the read shape and the write hit the write shape, in order.
    assert provider.verbs() == ["GET", "PUT"]
    read_req, write_req = provider.requests
    assert read_req.path == "/webmasters/v3/sites/sc-domain%3Aexample.com/sitemaps"
    assert write_req.path == (
        "/webmasters/v3/sites/sc-domain%3Aexample.com/sitemaps/"
        "https%3A%2F%2Fwww.example.com%2Fsitemap.xml"
    )


async def test_each_half_uses_its_own_credential(
    provider, capture_dir, write_capture_dir
):
    """The read call carries the read token and the write call the write token.

    A unified process must not end up presenting one half's credential for the
    other's traffic — that is the difference between packaging and permission.
    """

    async def body(session, init):
        await session.call_tool(
            "gsc_search_analytics",
            {"site_url": ALLOWED_SITE, "start_date": "2026-10-01", "end_date": "2026-10-07"},
        )
        await session.call_tool("gsc_add_site", {"site_url": ALLOWED_SITE})
        return True

    await with_client(provider, capture_dir, write_capture_dir, body)
    read_req, write_req = provider.requests
    assert read_req.authorization == f"Bearer {READ_STATIC_TOKEN}"
    assert write_req.authorization == f"Bearer {WRITE_STATIC_TOKEN}"


async def test_all_four_read_tools_send_only_get_and_post(
    provider, capture_dir, write_capture_dir
):
    async def body(session, init):
        await session.call_tool("gsc_list_sites", {})
        await session.call_tool(
            "gsc_search_analytics",
            {"site_url": ALLOWED_SITE, "start_date": "2026-10-01", "end_date": "2026-10-07"},
        )
        await session.call_tool("gsc_list_sitemaps", {"site_url": ALLOWED_SITE})
        await session.call_tool(
            "gsc_inspect_url", {"site_url": ALLOWED_SITE, "url": "https://example.com/pricing"}
        )
        return True

    await with_client(provider, capture_dir, write_capture_dir, body)
    assert provider.verbs() == ["GET", "POST", "GET", "POST"]
    assert not provider.writes()


async def test_all_four_write_tools_send_only_put_and_delete(
    provider, capture_dir, write_capture_dir
):
    async def body(session, init):
        await session.call_tool("gsc_add_site", {"site_url": ALLOWED_SITE})
        await session.call_tool("gsc_delete_site", {"site_url": ALLOWED_SITE})
        await session.call_tool(
            "gsc_submit_sitemap", {"site_url": ALLOWED_SITE, "sitemap_url": SITEMAP}
        )
        await session.call_tool(
            "gsc_delete_sitemap", {"site_url": ALLOWED_SITE, "sitemap_url": SITEMAP}
        )
        return True

    await with_client(provider, capture_dir, write_capture_dir, body)
    assert provider.verbs() == ["PUT", "DELETE", "PUT", "DELETE"]
    assert not provider.reads()


async def test_url_prefix_property_is_encoded_on_the_wire(
    provider, capture_dir, write_capture_dir
):
    async def body(session, init):
        return await session.call_tool("gsc_add_site", {"site_url": ALLOWED_URL_PREFIX})

    await with_client(provider, capture_dir, write_capture_dir, body)
    assert provider.requests[-1].path == (
        "/webmasters/v3/sites/https%3A%2F%2Fwww.example.com%2F"
    )


async def test_capture_proves_each_half_built_its_own_request(
    provider, capture_dir, write_capture_dir
):
    async def body(session, init):
        await session.call_tool(
            "gsc_search_analytics",
            {
                "site_url": ALLOWED_URL_PREFIX,
                "start_date": "2026-10-01",
                "end_date": "2026-10-07",
                "dimensions": ["query"],
            },
        )
        await session.call_tool("gsc_delete_site", {"site_url": ALLOWED_URL_PREFIX})
        return True

    await with_client(provider, capture_dir, write_capture_dir, body)
    reads = read_capture(capture_dir)
    writes = read_write_capture(write_capture_dir)
    assert [r["method"] for r in reads] == ["POST"]
    assert [w["method"] for w in writes] == ["DELETE"]
    for record in reads + writes:
        segment = record["url"].split("/sites/", 1)[1].split("/", 1)[0]
        assert "/" not in segment and ":" not in segment
        assert record["url"].startswith("http://127.0.0.1:")


# --------------------------------------------------------------------------
# Permission separation: readable does not imply writable, and vice versa
# --------------------------------------------------------------------------


async def test_property_readable_but_not_writable_is_refused_for_writes(
    provider, capture_dir, write_capture_dir
):
    async def body(session, init):
        allowed_read = await session.call_tool(
            "gsc_list_sitemaps", {"site_url": READ_ONLY_SITE}
        )
        refused_write = await session.call_tool(
            "gsc_submit_sitemap",
            {"site_url": READ_ONLY_SITE, "sitemap_url": "https://readonly.example.net/sitemap.xml"},
        )
        return allowed_read, refused_write

    allowed_read, refused_write = await with_client(
        provider, capture_dir, write_capture_dir, body
    )
    assert payload_of(allowed_read)["ok"] is True
    assert payload_of(allowed_read)["tool"] == "gsc_list_sitemaps"

    payload = payload_of(refused_write)
    assert payload["ok"] is False
    assert payload["error"]["code"] == "site_not_allowed"
    assert "write allowlist" in payload["error"]["message"]
    assert refused_write.is_error is True
    # The read reached the provider; the refused write sent nothing at all.
    assert provider.verbs() == ["GET"]


async def test_property_writable_but_not_readable_is_refused_for_reads(
    provider, capture_dir, write_capture_dir
):
    async def body(session, init):
        allowed_write = await session.call_tool(
            "gsc_submit_sitemap",
            {"site_url": ALLOWED_SITE, "sitemap_url": SITEMAP},
        )
        return allowed_write

    # A dedicated environment: ALLOWED_SITE is writable but *not* readable.
    env_read = f"{READ_ONLY_SITE}"
    result = await with_client(
        provider,
        capture_dir,
        write_capture_dir,
        body,
        GSC_ALLOWED_SITES=env_read,
    )
    assert payload_of(result)["ok"] is True
    assert provider.verbs() == ["PUT"]

    # Now the same property name through a read tool with the write-only
    # allowlist: refused, with the read wording.
    async def read_body(session, init):
        return await session.call_tool("gsc_list_sitemaps", {"site_url": ALLOWED_SITE})

    refused = await with_client(
        provider, capture_dir, write_capture_dir, read_body, GSC_ALLOWED_SITES=env_read
    )
    payload = payload_of(refused)
    assert payload["error"]["code"] == "site_not_allowed"
    assert "write allowlist" not in payload["error"]["message"]
    assert refused.is_error is True
    assert provider.verbs() == ["PUT"]


# --------------------------------------------------------------------------
# Refusals over the wire: no upstream request, MCP error set
# --------------------------------------------------------------------------


@pytest.mark.parametrize("tool", WRITE_TOOLS)
async def test_non_allowlisted_property_is_refused_before_any_upstream_write(
    provider, capture_dir, write_capture_dir, tool
):
    arguments = {"site_url": "sc-domain:not-mine.example"}
    if "sitemap" in tool:
        arguments["sitemap_url"] = "https://not-mine.example/sitemap.xml"

    async def body(session, init):
        return await session.call_tool(tool, arguments)

    result = await with_client(provider, capture_dir, write_capture_dir, body)
    payload = payload_of(result)
    assert payload["ok"] is False
    assert payload["error"]["code"] == "site_not_allowed"
    assert result.is_error is True
    assert provider.requests == []


@pytest.mark.parametrize("tool", ["gsc_search_analytics", "gsc_list_sitemaps", "gsc_inspect_url"])
async def test_non_allowlisted_property_is_refused_before_any_upstream_read(
    provider, capture_dir, write_capture_dir, tool
):
    arguments = {"site_url": "sc-domain:not-mine.example"}
    if tool == "gsc_search_analytics":
        arguments.update(start_date="2026-10-01", end_date="2026-10-07")
    if tool == "gsc_inspect_url":
        arguments.update(url="https://not-mine.example/pricing")

    async def body(session, init):
        return await session.call_tool(tool, arguments)

    result = await with_client(provider, capture_dir, write_capture_dir, body)
    assert payload_of(result)["error"]["code"] == "site_not_allowed"
    assert result.is_error is True
    assert provider.requests == []


async def test_out_of_scope_sitemap_is_refused_before_any_upstream_call(
    provider, capture_dir, write_capture_dir
):
    async def body(session, init):
        return await session.call_tool(
            "gsc_submit_sitemap",
            {"site_url": ALLOWED_SITE, "sitemap_url": "https://evil.example/sitemap.xml"},
        )

    result = await with_client(provider, capture_dir, write_capture_dir, body)
    payload = payload_of(result)
    assert payload["error"]["code"] == "invalid_argument"
    assert payload["error"]["details"]["reason"] == "host_out_of_scope"
    assert result.is_error is True
    assert provider.requests == []


async def test_a_sibling_path_sitemap_is_accepted_by_validation_only_with_boundaries():
    """In-process scope check, no transport: ``/blog-evil`` is not ``/blog/``.

    The subprocess harness uses ``sc-domain`` and whole-host URL-prefix
    properties, so the sibling-path case is asserted directly against the shared
    validator here and end-to-end against the loopback provider in
    ``test_http_unified.py``.
    """
    from gsc_unified.errors import InvalidArgumentError
    from gsc_unified.validation import validate_sitemap_url

    property_id = "https://www.example.com/blog/"
    with pytest.raises(InvalidArgumentError) as excinfo:
        validate_sitemap_url(property_id, "https://www.example.com/blog-evil/x.xml")
    assert excinfo.value.details["reason"] == "path_out_of_scope"
    assert (
        validate_sitemap_url(property_id, "https://www.example.com/blog/x.xml")
        == "https://www.example.com/blog/x.xml"
    )


async def test_out_of_scope_inspection_url_is_refused_before_any_upstream_call(
    provider, capture_dir, write_capture_dir
):
    async def body(session, init):
        return await session.call_tool(
            "gsc_inspect_url", {"site_url": ALLOWED_SITE, "url": "https://evil.example/x"}
        )

    result = await with_client(provider, capture_dir, write_capture_dir, body)
    payload = payload_of(result)
    assert payload["error"]["code"] == "invalid_argument"
    assert payload["error"]["details"]["reason"] == "host_out_of_scope"
    assert provider.requests == []


async def test_unknown_argument_is_refused_on_a_write(
    provider, capture_dir, write_capture_dir
):
    async def body(session, init):
        return await session.call_tool(
            "gsc_add_site", {"site_url": ALLOWED_SITE, "http_method": "POST"}
        )

    result = await with_client(provider, capture_dir, write_capture_dir, body)
    assert payload_of(result)["error"]["code"] == "invalid_argument"
    assert result.is_error is True
    assert provider.requests == []


async def test_unknown_argument_is_refused_on_a_read(
    provider, capture_dir, write_capture_dir
):
    async def body(session, init):
        return await session.call_tool(
            "gsc_search_analytics",
            {
                "site_url": ALLOWED_SITE,
                "start_date": "2026-10-01",
                "end_date": "2026-10-07",
                "host": "https://evil.example",
            },
        )

    result = await with_client(provider, capture_dir, write_capture_dir, body)
    assert payload_of(result)["error"]["code"] == "invalid_argument"
    assert result.is_error is True
    assert provider.requests == []


async def test_unknown_tool_is_refused_over_the_wire(
    provider, capture_dir, write_capture_dir
):
    async def body(session, init):
        return await session.call_tool("gsc_generic_request", {"url": "https://evil.example"})

    result = await with_client(provider, capture_dir, write_capture_dir, body)
    assert payload_of(result)["error"]["code"] == "invalid_argument"
    assert result.is_error is True
    assert provider.requests == []


async def test_read_only_tool_name_cannot_be_reached_through_the_write_half(
    provider, capture_dir, write_capture_dir
):
    """A tool name routes to exactly one half; there is no aliasing."""

    async def body(session, init):
        return await session.call_tool(
            "gsc_delete_site", {"site_url": READ_ONLY_SITE}
        )

    result = await with_client(provider, capture_dir, write_capture_dir, body)
    payload = payload_of(result)
    assert payload["error"]["code"] == "site_not_allowed"
    assert "write allowlist" in payload["error"]["message"]
    assert provider.requests == []


# --------------------------------------------------------------------------
# Upstream errors and redaction, on both halves
# --------------------------------------------------------------------------


async def test_write_upstream_403_is_mapped_and_redacted(
    provider, capture_dir, write_capture_dir
):
    provider.write_status = 403
    provider.write_error_message = (
        "Permission denied for 123456789012 "
        "https://www.googleapis.com/webmasters/v3/sites token ya29.SECRETTOKEN123456"
    )

    async def body(session, init):
        return await session.call_tool("gsc_add_site", {"site_url": ALLOWED_SITE})

    result = await with_client(provider, capture_dir, write_capture_dir, body)
    payload = payload_of(result)
    assert payload["error"]["code"] == "unauthorized"
    assert result.is_error is True
    text = result.content[0].text
    assert "ya29.SECRETTOKEN123456" not in text
    assert "googleapis.com" not in text
    assert "123456789012" not in text


async def test_read_upstream_403_is_mapped_and_redacted(
    provider, capture_dir, write_capture_dir
):
    provider.read_status = 403
    provider.read_error_message = (
        "Permission denied for 123456789012 "
        "https://www.googleapis.com/webmasters/v3/sites token ya29.SECRETTOKEN123456"
    )

    async def body(session, init):
        return await session.call_tool("gsc_list_sitemaps", {"site_url": ALLOWED_SITE})

    result = await with_client(provider, capture_dir, write_capture_dir, body)
    payload = payload_of(result)
    assert payload["error"]["code"] == "unauthorized"
    assert result.is_error is True
    text = result.content[0].text
    assert "ya29.SECRETTOKEN123456" not in text
    assert "googleapis.com" not in text
    assert "123456789012" not in text


async def test_write_upstream_500_is_not_retried(provider, capture_dir, write_capture_dir):
    provider.write_status = 500
    provider.write_error_message = "backend failure"

    async def body(session, init):
        return await session.call_tool(
            "gsc_submit_sitemap", {"site_url": ALLOWED_SITE, "sitemap_url": SITEMAP}
        )

    result = await with_client(provider, capture_dir, write_capture_dir, body)
    payload = payload_of(result)
    assert payload["error"]["code"] == "upstream_error"
    assert payload["error"]["details"]["may_have_applied"] == "true"
    assert result.is_error is True
    assert len(provider.writes()) == 1


async def test_write_redirect_is_never_followed(provider, capture_dir, write_capture_dir):
    provider.write_status = 307
    provider.redirect_location = "http://127.0.0.1:1/elsewhere"

    async def body(session, init):
        return await session.call_tool("gsc_delete_site", {"site_url": ALLOWED_SITE})

    result = await with_client(provider, capture_dir, write_capture_dir, body)
    payload = payload_of(result)
    assert payload["error"]["code"] == "unexpected_redirect"
    assert payload["error"]["details"]["may_have_applied"] == "false"
    assert result.is_error is True
    # Exactly one request: the redirect target was never contacted.
    assert provider.verbs() == ["DELETE"]


async def test_structured_error_envelopes_are_identical_in_shape_across_halves(
    provider, capture_dir, write_capture_dir
):
    provider.read_status = 429
    provider.write_status = 429

    async def body(session, init):
        read = await session.call_tool("gsc_list_sitemaps", {"site_url": ALLOWED_SITE})
        write = await session.call_tool("gsc_add_site", {"site_url": ALLOWED_SITE})
        return read, write

    read, write = await with_client(provider, capture_dir, write_capture_dir, body)
    for result in (read, write):
        payload = payload_of(result)
        assert payload["ok"] is False
        assert payload["error"]["code"] == "rate_limited"
        assert result.is_error is True


# --------------------------------------------------------------------------
# Startup fail-closed
# --------------------------------------------------------------------------


async def test_startup_exits_two_when_the_read_allowlist_is_missing():
    import asyncio
    import os

    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "gsc_unified",
        env={
            "PATH": os.environ.get("PATH", ""),
            "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
            "HOME": os.environ.get("HOME", ""),
            "GSC_WRITE_ALLOWED_SITES": ALLOWED_SITE,
        },
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        cwd=str(Path(__file__).resolve().parents[1]),
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=30)
    assert proc.returncode == 2
    assert b"refusing to start" in stderr
    assert b"GSC_ALLOWED_SITES" in stderr
    assert stdout == b""


async def test_startup_exits_two_when_the_write_allowlist_is_missing():
    import asyncio
    import os

    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "gsc_unified",
        env={
            "PATH": os.environ.get("PATH", ""),
            "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
            "HOME": os.environ.get("HOME", ""),
            "GSC_ALLOWED_SITES": ALLOWED_SITE,
        },
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        cwd=str(Path(__file__).resolve().parents[1]),
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=30)
    assert proc.returncode == 2
    assert b"refusing to start" in stderr
    assert b"GSC_WRITE_ALLOWED_SITES" in stderr
    assert stdout == b""
