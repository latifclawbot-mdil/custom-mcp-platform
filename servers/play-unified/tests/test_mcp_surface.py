"""The MCP surface as a client sees it: tools/list and tools/call.

Every test drives the real ``MCPServer`` object: real registry, real handlers,
real client, real httpx, real loopback fake upstream. Arguments go through the
server's own ``schema_guard`` middleware first, exactly as the protocol path does.
"""
from __future__ import annotations

import json

import pytest

from mcp_harness import OTHER_PKG, PKG
from seam import call, refusal

pytestmark = pytest.mark.anyio

READ_TOOLS = {
    "list_reviews", "get_review", "list_device_tier_configs",
    "get_device_tier_config", "list_in_app_products", "get_in_app_product",
    "list_subscriptions", "get_subscription", "list_one_time_products",
    "get_one_time_product", "list_subscription_offers",
    "get_subscription_purchase_v2", "get_product_purchase",
    "list_voided_purchases", "get_order", "list_app_recoveries",
    "play_edit_get",
}


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

async def test_one_server_exposes_reads_and_writes(sut):
    names = {tool.name for tool in await sut.list_tools()}

    # Both halves are present in the same server, with no name collisions.
    assert READ_TOOLS <= names
    assert {"play_edit_insert", "play_listing_update", "play_track_update",
            "play_bundle_upload"} <= names
    assert "play_describe_capability" in names
    assert len(names) == 40


async def test_commit_is_not_a_tool(sut):
    names = {tool.name for tool in await sut.list_tools()}
    assert "play_edit_commit" not in names
    assert not any("commit" in name for name in names)
    assert not any("publish" in name for name in names)


async def test_no_generic_request_tool(sut):
    names = {tool.name for tool in await sut.list_tools()}
    for forbidden in ("request", "call_api", "raw_request", "proxy", "graphql"):
        assert forbidden not in names
    assert not any(name.endswith("_call") for name in names)


async def test_every_schema_forbids_extra_properties(sut):
    for tool in await sut.list_tools():
        assert tool.input_schema.get("additionalProperties") is False, tool.name
        assert tool.description and len(tool.description) > 30, tool.name


async def test_read_tools_are_annotated_read_only(sut):
    by_name = {tool.name: tool for tool in await sut.list_tools()}
    for name in READ_TOOLS:
        assert by_name[name].annotations.read_only_hint is True, name
        assert by_name[name].annotations.destructive_hint is False, name
    assert by_name["play_describe_capability"].annotations.read_only_hint is True


async def test_write_tools_are_not_annotated_read_only(sut):
    by_name = {tool.name: tool for tool in await sut.list_tools()}
    for name in ("play_edit_insert", "play_listing_update", "play_track_update",
                 "play_review_reply"):
        assert by_name[name].annotations.read_only_hint is False, name


async def test_destructive_hint_matches_the_destructive_tools(sut):
    by_name = {tool.name: tool for tool in await sut.list_tools()}
    for name in ("play_listing_delete", "play_listings_delete_all",
                 "play_image_delete", "play_images_delete_all", "play_edit_delete"):
        assert by_name[name].annotations.destructive_hint is True, name
    for name in ("play_listing_update", "play_edit_insert", "play_review_reply"):
        assert by_name[name].annotations.destructive_hint is False, name


async def test_capability_report_names_both_halves(sut):
    payload = await sut.call("play_describe_capability", {})
    data = payload["data"]
    assert data["server"] == "play-unified"
    assert data["commit_available"] is False
    assert data["gates"]["release_gate_enabled"] is False
    assert data["gates"]["artifact_upload_enabled"] is False
    assert data["implemented_read_methods_count"] >= 20
    assert "play_listing_update" not in {
        tool["tool"] for tool in data["read_tools"]}
    assert {entry["tool"] for entry in data["read_tools"]} == READ_TOOLS


# ---------------------------------------------------------------------------
# Reads through the seam
# ---------------------------------------------------------------------------

async def test_read_tool_issues_one_get_to_the_literal_path(sut, upstream):
    payload = await sut.call("list_reviews", {"package_name": PKG, "max_results": 5})

    assert payload["operation"] == "list_reviews"
    assert payload["method_id"] == "reviews.list"
    assert [r.method for r in upstream.requests] == ["GET"]
    assert upstream.last().path == (
        "/androidpublisher/v3/applications/com.example.app/reviews")
    assert upstream.last().query == {"maxResults": "5"}
    assert payload["request"]["verb"] == "GET"


async def test_read_tool_returns_upstream_data(sut):
    payload = await sut.call("get_order", {"package_name": PKG, "order_id": "GPA.1234"})
    assert payload["data"]["orderId"] == "GPA.1234"
    assert payload["method_id"] == "orders.get"


async def test_read_tool_masks_bearer_like_identifiers_in_the_echo(sut):
    payload = await sut.call(
        "get_product_purchase",
        {"package_name": PKG, "product_id": "sku1", "token": "SECRET-PURCHASE-TOKEN"},
    )
    echoed = json.dumps(payload["request"])
    assert "SECRET-PURCHASE-TOKEN" not in echoed
    assert payload["request"]["token_masked"] is True
    # The upstream call itself still carried the token: masking is echo-only.
    assert "SECRET-PURCHASE-TOKEN" not in json.dumps(payload["data"])


async def test_read_tool_rejects_a_package_outside_the_allowlist(sut, upstream):
    text = await refusal(sut, "list_reviews", {"package_name": "com.evil.app"})
    assert "PLAY_UNIFIED_READ_PACKAGES" in text
    assert upstream.requests == []


async def test_read_tool_rejects_an_unknown_argument(sut, upstream):
    text = await refusal(sut, "list_reviews", {"package_name": PKG, "price": "9.99"})
    assert "price" in text
    assert upstream.requests == []


async def test_play_edit_get_reads_an_edit_this_server_did_not_open(sut, upstream):
    payload = await sut.call("play_edit_get",
                             {"package_name": PKG, "edit_id": "someone-elses-edit"})
    assert payload["method_id"] == "edits.get"
    assert upstream.last().method == "GET"
    # The GET's payload is returned as the operation's data.
    assert upstream.last().path.endswith("/edits/someone-elses-edit")
    assert payload["request"]["verb"] == "GET"


async def test_read_tool_cannot_smuggle_a_body(sut, upstream):
    # There is no body parameter on any read tool; the schema refuses extras.
    await refusal(sut, "get_order",
                  {"package_name": PKG, "order_id": "GPA.1", "body": {"x": 1}})
    assert upstream.requests == []


# ---------------------------------------------------------------------------
# Writes through the seam, next to reads
# ---------------------------------------------------------------------------

async def test_write_round_trip_in_one_server(sut, upstream):
    opened = await sut.call("play_edit_insert", {"package_name": PKG})
    edit_id = opened["data"]["edit_id"]
    assert edit_id == "edit-1"
    assert upstream.last().method == "POST"
    assert upstream.last().path.endswith("/edits")

    written = await sut.call("play_listing_update", {
        "package_name": PKG, "edit_id": edit_id, "language": "en-US",
        "title": "Example",
    })
    assert written["data"]["outcome"] == "applied"
    verbs = [r.method for r in upstream.requests]
    assert verbs == ["POST", "PUT", "GET"]  # insert, update, read-back
    assert upstream.by_verb("PUT")[0].path.endswith("/edits/edit-1/listings/en-US")


async def test_write_tool_rejects_a_package_outside_the_allowlist(sut, upstream):
    text = await refusal(sut, "play_edit_insert", {"package_name": "com.evil.app"})
    assert "PLAY_UNIFIED_WRITE_PACKAGES" in text
    assert upstream.requests == []


async def test_write_tool_rejects_an_edit_id_it_never_opened(sut, upstream):
    text = await refusal(sut, "play_listing_update", {
        "package_name": PKG, "edit_id": "not-ours", "language": "en-US",
        "title": "Example",
    })
    assert "was not opened by this server" in text
    assert upstream.requests == []


async def test_write_tool_rejects_financial_arguments(sut, upstream):
    await sut.call("play_edit_insert", {"package_name": PKG})
    upstream.reset()
    text = await refusal(sut, "play_listing_update", {
        "package_name": PKG, "edit_id": "edit-1", "language": "en-US",
        "title": "Example", "price": "0.99", "tax": "0.1",
    })
    assert "price" in text
    assert upstream.requests == []


async def test_reads_and_writes_share_one_allowlist(sut, upstream):
    # OTHER_PKG is allowlisted, so both directions work on it.
    read = await sut.call("list_reviews", {"package_name": OTHER_PKG})
    assert read["data"]
    write = await sut.call("play_edit_insert", {"package_name": OTHER_PKG})
    assert write["data"]["edit_id"] == "edit-1"
    assert all(PKG not in r.path for r in upstream.requests)


async def test_gated_write_is_refused_by_default_and_sends_nothing(sut, upstream):
    await sut.call("play_edit_insert", {"package_name": PKG})
    upstream.reset()
    text = await refusal(sut, "play_track_update", {
        "package_name": PKG, "edit_id": "edit-1", "track": "production",
        "version_codes": [42],
    })
    assert "disabled by configuration" in text
    assert "PLAY_UNIFIED_ENABLE_RELEASE_GATE" in text
    assert upstream.requests == []


async def test_artifact_upload_is_refused_by_default_and_sends_nothing(sut, upstream):
    await sut.call("play_edit_insert", {"package_name": PKG})
    upstream.reset()
    text = await refusal(sut, "play_bundle_upload", {
        "package_name": PKG, "edit_id": "edit-1", "bundle_bytes_b64": "UEsDBAoAAAAA",
    })
    assert "PLAY_UNIFIED_ENABLE_ARTIFACT_UPLOAD" in text
    assert upstream.requests == []


async def test_gated_write_works_when_the_gate_is_on(unlocked_sut, upstream):
    await unlocked_sut.call("play_edit_insert", {"package_name": PKG})
    payload = await unlocked_sut.call("play_track_update", {
        "package_name": PKG, "edit_id": "edit-1", "track": "production",
        "version_codes": [42],
    })
    assert payload["method_id"] == "edits.tracks.update"
    put = upstream.by_verb("PUT")[0]
    assert put.body["track"] == "production"
    assert put.body["releases"][0]["versionCodes"] == ["42"]


async def test_no_request_ever_targets_commit(sut, upstream):
    await sut.call("play_edit_insert", {"package_name": PKG})
    await sut.call("play_listing_update", {
        "package_name": PKG, "edit_id": "edit-1", "language": "en-US",
        "title": "Example"})
    await sut.call("play_edit_delete", {"package_name": PKG, "edit_id": "edit-1"})
    assert not any(":commit" in r.path for r in upstream.requests)


async def test_read_tools_never_issue_a_write_verb(sut, upstream):
    await sut.call("list_reviews", {"package_name": PKG})
    await sut.call("get_order", {"package_name": PKG, "order_id": "GPA.1234"})
    await sut.call("list_app_recoveries", {"package_name": PKG})
    assert [r.method for r in upstream.requests] == ["GET", "GET", "GET"]
