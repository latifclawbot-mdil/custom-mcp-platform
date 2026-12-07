"""Failure cases at the seam: upstream errors, missing credentials, read-back.

The contract under test is the one a client depends on: a failure is an error
result, never a successful payload; a write that failed after send is never
described as cleanly failed; a failed read-back downgrades the outcome to
``applied_unverified`` instead of pretending the write landed.
"""
from __future__ import annotations

import pytest

from mcp_harness import PKG, ServerUnderTest
from seam import refusal

pytestmark = pytest.mark.anyio


async def test_a_failed_read_is_an_error_result_and_retries_only_gets(sut, upstream):
    upstream.overrides[("GET", "/reviews")] = (
        503, {"error": {"status": "UNAVAILABLE", "message": "backend down"}})

    text = await refusal(sut, "list_reviews", {"package_name": PKG})

    assert "503" in text or "UNAVAILABLE" in text
    assert len(upstream.requests) == 3
    assert all(r.method == "GET" for r in upstream.requests)


async def test_a_failed_write_is_not_retried(sut, upstream):
    await sut.call("play_edit_insert", {"package_name": PKG})
    upstream.reset()
    upstream.overrides[("PUT", "/listings")] = (
        500, {"error": {"status": "INTERNAL", "message": "boom"}})

    text = await refusal(sut, "play_listing_update", {
        "package_name": PKG, "edit_id": "edit-1", "language": "en-US",
        "title": "Example",
    })

    assert "500" in text or "INTERNAL" in text
    assert len(upstream.writes()) == 1


async def test_upstream_error_text_cannot_leak_a_token(sut, upstream):
    upstream.overrides[("GET", "/orders/")] = (400, {
        "error": {
            "status": "INVALID_ARGUMENT",
            "message": "bad token ya29.SECRET-ACCESS-TOKEN and client_secret=hunter2",
        }
    })

    text = await refusal(sut, "get_order",
                         {"package_name": PKG, "order_id": "GPA.1"})

    assert "ya29.SECRET-ACCESS-TOKEN" not in text
    assert "hunter2" not in text


async def test_a_failed_read_back_marks_the_write_applied_unverified(sut, upstream):
    await sut.call("play_edit_insert", {"package_name": PKG})
    upstream.reset()
    upstream.overrides[("GET", "/listings")] = (500, {"error": {"status": "INTERNAL"}})

    payload = await sut.call("play_listing_update", {
        "package_name": PKG, "edit_id": "edit-1", "language": "en-US",
        "title": "Example",
    })

    data = payload["data"]
    assert data["outcome"] == "applied_unverified"
    assert data["verification"]["verified"] is False
    assert data["verification"]["reason"] == "read_back_failed"
    assert "Do NOT blindly re-issue" in data["verification"]["guidance"]


async def test_a_read_back_that_disagrees_is_reported_as_a_mismatch(sut, upstream):
    await sut.call("play_edit_insert", {"package_name": PKG})
    upstream.reset()
    upstream.overrides[("GET", "/listings")] = (200, {"title": "Something else"})

    payload = await sut.call("play_listing_update", {
        "package_name": PKG, "edit_id": "edit-1", "language": "en-US",
        "title": "Example",
    })

    data = payload["data"]
    assert data["outcome"] == "applied_unverified"
    assert data["verification"]["matches_intent"] is False
    assert data["verification"]["mismatches"]["title"]["intended"] == "Example"


async def test_missing_credentials_fail_closed_without_a_request(upstream):
    # No static token and no credential loader that can succeed: ADC is absent
    # in this environment, so the first call must fail before any HTTP request.
    sut = ServerUnderTest(upstream, test_static_token=None)
    text = await refusal(sut, "list_reviews", {"package_name": PKG})
    assert "credential" in text.lower()
    assert upstream.requests == []


async def test_unknown_tool_is_refused(sut):
    from mcp.server.mcpserver.exceptions import ToolError

    with pytest.raises(ToolError):
        await sut.call_raw("play_edit_commit", {"package_name": PKG})


async def test_an_unexpected_upstream_shape_is_returned_as_data_not_invented(sut, upstream):
    # Whatever the upstream returns is what the caller sees: no field is
    # fabricated, and no error is manufactured for a 200.
    upstream.overrides[("GET", "/appRecoveries")] = (200, {"not": "used"})
    payload = await sut.call("list_app_recoveries", {"package_name": PKG})
    assert payload["data"] == {"not": "used"}
