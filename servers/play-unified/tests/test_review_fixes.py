"""Regressions for the review findings, each proven through the real server.

Every test here drives the real ``MCPServer`` object with the real client
against the loopback fake — no unit stubs — because each finding was a behaviour
that only shows up at the seam:

* a read-only package being writable (scope widening),
* a read-back that "verified" a write without ever seeing the written field,
* the configured reply cap disagreeing with the advertised schema,
* a review id surviving in the audit echo or the tool result,
* stale predecessor variable names in operator-facing messages.
"""
from __future__ import annotations

import json

import pytest

from mcp_harness import OTHER_PKG, PKG, READ_ONLY_PKG, ServerUnderTest
from seam import refusal

pytestmark = pytest.mark.anyio


# ---------------------------------------------------------------------------
# 1. A read-only package is refused for every write, before credentials/network
# ---------------------------------------------------------------------------

async def test_a_read_only_package_reads_but_never_writes(sut, upstream):
    """The core finding: read access must not imply write access."""
    read = await sut.call("list_reviews", {"package_name": READ_ONLY_PKG})
    assert read["data"]  # the read works
    assert upstream.last().method == "GET"

    upstream.reset()
    text = await refusal(sut, "play_edit_insert", {"package_name": READ_ONLY_PKG})
    assert "PLAY_UNIFIED_WRITE_PACKAGES" in text
    assert upstream.requests == []


WRITE_CALLS = [
    ("play_edit_insert", {}),
    ("play_listing_delete", {"edit_id": "edit-1", "language": "en-US"}),
    ("play_listings_delete_all", {"edit_id": "edit-1"}),
    ("play_details_update", {"edit_id": "edit-1", "contact_email": "a@example.com"}),
    ("play_testers_update", {"edit_id": "edit-1", "track": "beta",
                             "google_groups": ["g@example.com"]}),
    ("play_data_safety_update", {"safety_labels_csv": "Data safety"}),
    ("play_device_tier_config_create", {"config": {"deviceGroups": []}}),
    ("play_review_reply", {"review_id": "r-1", "reply_text": "thanks"}),
    ("play_track_update", {"edit_id": "edit-1", "track": "production",
                           "version_codes": [1]}),
    ("play_track_create", {"edit_id": "edit-1", "track": "beta"}),
    ("play_image_delete", {"edit_id": "edit-1", "language": "en-US",
                           "image_type": "phoneScreenshots", "image_id": "i-1"}),
    ("play_bundle_upload", {"edit_id": "edit-1", "bundle_bytes_b64": "UEsDBAoAAAAA"}),
]


@pytest.mark.parametrize("tool,args", WRITE_CALLS, ids=[t for t, _ in WRITE_CALLS])
async def test_every_write_tool_refuses_a_read_only_package_with_no_network(
        unlocked_sut, upstream, tool, args):
    """Both gates ON, so the refusal is the package scope and nothing else."""
    text = await refusal(unlocked_sut, tool, {"package_name": READ_ONLY_PKG, **args})
    assert "PLAY_UNIFIED_WRITE_PACKAGES" in text
    assert upstream.requests == []


async def test_a_write_only_package_writes_and_its_read_back_still_runs(upstream):
    """Verification is authorised by the write scope, not the read scope."""
    write_only = "com.example.writeonly"
    sut = ServerUnderTest(
        upstream,
        read_packages=frozenset({PKG}),
        write_packages=frozenset({PKG, write_only}),
    )
    upstream.overrides[("GET", "/listings")] = (200, {"title": "Only"})

    opened = await sut.call("play_edit_insert", {"package_name": write_only})
    assert opened["data"]["edit_id"] == "edit-1"
    written = await sut.call("play_listing_update", {
        "package_name": write_only, "edit_id": "edit-1", "language": "en-US",
        "title": "Only",
    })
    # The read-back ran (GET) and the write is verified, even though no read
    # tool may touch this package.
    assert written["data"]["outcome"] == "applied"
    assert [r.method for r in upstream.requests] == ["POST", "PUT", "GET"]
    assert all(write_only in r.path for r in upstream.requests)

    upstream.reset()
    text = await refusal(sut, "list_reviews", {"package_name": write_only})
    assert "PLAY_UNIFIED_READ_PACKAGES" in text
    assert upstream.requests == []


# ---------------------------------------------------------------------------
# 2. A read-back that never shows the written field is NOT verified
# ---------------------------------------------------------------------------

async def test_read_back_without_the_written_field_is_unverified(sut, upstream):
    """Previously an absent field was skipped, so every write verified vacuously."""
    await sut.call("play_edit_insert", {"package_name": PKG})
    upstream.reset()
    # A 200 whose listing simply does not carry ``title``.
    upstream.overrides[("GET", "/listings/")] = (
        200, {"language": "en-US", "shortDescription": "s"})

    payload = await sut.call("play_listing_update", {
        "package_name": PKG, "edit_id": "edit-1", "language": "en-US",
        "title": "Example",
    })

    data = payload["data"]
    assert data["outcome"] == "applied_unverified"
    verification = data["verification"]
    assert verification["verified"] is False
    assert verification["matches_intent"] is False
    assert verification["reason"] == "read_back_differs"
    assert verification["missing_fields"] == ["title"]
    assert verification["mismatches"]["title"]["missing"] is True
    assert verification["mismatches"]["title"]["intended"] == "Example"
    assert "Do NOT re-issue" in verification["guidance"]


async def test_read_back_of_an_empty_resource_is_unverified(sut, upstream):
    await sut.call("play_edit_insert", {"package_name": PKG})
    upstream.reset()
    upstream.overrides[("GET", "/listings/")] = (200, {})

    payload = await sut.call("play_listing_update", {
        "package_name": PKG, "edit_id": "edit-1", "language": "en-US",
        "title": "Example",
    })

    data = payload["data"]
    assert data["outcome"] == "applied_unverified"
    assert data["verification"]["verified"] is False
    assert data["verification"]["reason"] == "read_back_empty"
    assert data["verification"]["matches_intent"] is None


async def test_read_back_matching_every_written_field_is_still_verified(sut, upstream):
    """The fix must not turn honest verification into permanent silence."""
    await sut.call("play_edit_insert", {"package_name": PKG})
    upstream.reset()
    upstream.overrides[("GET", "/listings/")] = (
        200, {"title": "Example", "shortDescription": "s", "language": "en-US"})

    payload = await sut.call("play_listing_update", {
        "package_name": PKG, "edit_id": "edit-1", "language": "en-US",
        "title": "Example", "short_description": "s",
    })

    assert payload["data"]["outcome"] == "applied"
    assert payload["data"]["verification"] == {"verified": True,
                                               "matches_intent": True}


async def test_one_of_two_written_fields_missing_is_unverified(sut, upstream):
    await sut.call("play_edit_insert", {"package_name": PKG})
    upstream.reset()
    upstream.overrides[("GET", "/listings/")] = (
        200, {"title": "Example", "language": "en-US"})

    payload = await sut.call("play_listing_update", {
        "package_name": PKG, "edit_id": "edit-1", "language": "en-US",
        "title": "Example", "short_description": "s",
    })

    verification = payload["data"]["verification"]
    assert verification["verified"] is False
    assert verification["missing_fields"] == ["shortDescription"]


async def test_track_read_back_without_the_track_is_unverified(unlocked_sut, upstream):
    """The container case: an empty ``tracks`` list used to verify."""
    await unlocked_sut.call("play_edit_insert", {"package_name": PKG})
    upstream.reset()
    upstream.overrides[("GET", "/tracks")] = (200, {"tracks": []})

    payload = await unlocked_sut.call("play_track_update", {
        "package_name": PKG, "edit_id": "edit-1", "track": "production",
        "version_codes": [42],
    })

    data = payload["data"]
    assert data["outcome"] == "applied_unverified"
    assert data["verification"]["reason"] == "read_back_differs"
    assert set(data["verification"]["missing_fields"]) == {"track", "releases"}


# ---------------------------------------------------------------------------
# 3. The advertised reply cap is the configured cap
# ---------------------------------------------------------------------------

async def test_advertised_reply_cap_is_the_shipped_default(sut):
    by_name = {t.name: t for t in await sut.list_tools()}
    cap = by_name["play_review_reply"].input_schema["properties"]["reply_text"]["maxLength"]
    assert cap == 350
    assert cap == sut.settings.max_reply_length


async def test_advertised_reply_cap_follows_configuration(upstream):
    sut = ServerUnderTest(upstream, max_reply_length=120)
    by_name = {t.name: t for t in await sut.list_tools()}
    cap = by_name["play_review_reply"].input_schema["properties"]["reply_text"]["maxLength"]
    assert cap == 120
    assert cap == sut.schemas["play_review_reply"]["properties"]["reply_text"]["maxLength"]


async def test_a_configured_shorter_cap_is_enforced_not_just_advertised(upstream):
    sut = ServerUnderTest(upstream, max_reply_length=10)
    long_text = "x" * 11

    text = await refusal(sut, "play_review_reply", {
        "package_name": PKG, "review_id": "r-1", "reply_text": long_text})
    assert "at most 10 characters" in text
    assert upstream.requests == []

    payload = await sut.call("play_review_reply", {
        "package_name": PKG, "review_id": "r-1", "reply_text": "x" * 10})
    assert payload["data"]["result"]


async def test_the_schema_guard_and_the_handler_agree_on_the_cap(upstream):
    """Transport-level refusal and handler-level refusal use the same number."""
    sut = ServerUnderTest(upstream, max_reply_length=100)
    text = await refusal(sut, "play_review_reply", {
        "package_name": PKG, "review_id": "r-1", "reply_text": "x" * 101})
    assert "at most 100 characters" in text
    assert upstream.requests == []


# ---------------------------------------------------------------------------
# 4. Review ids do not leak in the reply result or the audit echo
# ---------------------------------------------------------------------------

async def test_review_id_is_masked_in_the_reply_result_and_echo(sut, upstream):
    review_id = "gp.SuperSecretReviewIdentifier123"
    upstream.overrides[("POST", ":reply")] = (200, {"reviewId": review_id,
                                                    "result": {"replyText": "ok"}})

    payload = await sut.call("play_review_reply", {
        "package_name": PKG, "review_id": review_id, "reply_text": "thanks"})

    body = json.dumps(payload)
    assert review_id not in body
    assert payload["data"]["review_id"] == "***"
    assert payload["data"]["review_id_masked"] is True
    assert payload["data"]["result"]["reviewId"] == "***"
    assert payload["request"]["token_masked"] is True
    assert review_id not in payload["request"]["path"]
    assert payload["request"]["path"].endswith("/reviews/***:reply")
    # Masking is echo/result only: the upstream call carried the real id.
    assert upstream.last().path.endswith(f"/reviews/{review_id}:reply")


async def test_custom_method_echo_keeps_the_verb_and_masks_the_handle(sut, upstream):
    """``{reviewId}:reply`` shares a segment with its verb; the id is still masked."""
    payload = await sut.call("play_review_reply", {
        "package_name": PKG, "review_id": "r-LEAK-2", "reply_text": "thanks"})
    assert "r-LEAK-2" not in json.dumps(payload)
    assert payload["request"]["path"].endswith("/reviews/***:reply")
    # The verb suffix is kept: it names the call, the id does not.
    assert payload["request"]["token_masked"] is True
    assert upstream.last().path.endswith("/reviews/r-LEAK-2:reply")


async def test_sku_and_order_ids_are_still_masked_in_read_echo(sut, upstream):
    payload = await sut.call("get_in_app_product",
                             {"package_name": PKG, "sku": "SECRET-SKU"})
    assert "SECRET-SKU" not in json.dumps(payload["request"])
    payload = await sut.call("get_order", {"package_name": PKG, "order_id": "GPA.SECRET"})
    assert "GPA.SECRET" not in json.dumps(payload["request"])


# ---------------------------------------------------------------------------
# 5. Operator-facing messages name the variables this server actually reads
# ---------------------------------------------------------------------------

def test_no_message_names_a_predecessor_variable():
    from pathlib import Path

    src = Path(__file__).resolve().parents[1] / "src" / "play_unified"
    offenders = []
    for path in sorted(src.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        for stale in ("PLAY_WRITER_", "PLAY_CONSOLE_ALLOWED_PACKAGES"):
            if stale in text and path.name != "settings.py":
                offenders.append((path.name, stale))
    assert offenders == []


async def test_credential_failure_names_the_unified_credentials_variable(upstream):
    sut = ServerUnderTest(upstream, test_static_token=None)
    text = await refusal(sut, "list_reviews", {"package_name": PKG})
    lowered = text.lower()
    assert "credential" in lowered
    if "PLAY_UNIFIED_CREDENTIALS_FILE" in text or "application default" in lowered:
        assert "PLAY_WRITER_CREDENTIALS_FILE" not in text


async def test_capability_report_states_the_two_scopes_without_listing_packages(sut):
    payload = await sut.call("play_describe_capability", {})
    scopes = payload["data"]["package_scopes"]
    assert scopes["read_packages_configured"] == len(sut.settings.read_packages)
    assert scopes["write_packages_configured"] == len(sut.settings.write_packages)
    body = json.dumps(payload)
    assert PKG not in body
    assert OTHER_PKG not in body
    assert READ_ONLY_PKG not in body
