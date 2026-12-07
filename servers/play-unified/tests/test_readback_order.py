"""Read-back comparison of the API's set-like and keyed list fields.

The Android Publisher API documents ``Testers.googleGroups``, ``Release.versionCodes``,
``CountryTargeting.countries`` and ``Release.releaseNotes`` as collections, not as
ordered sequences: the read-back may return them in the order it stores them,
which need not be the order that was written. Comparing them positionally made an
honest write ``applied_unverified``.

These tests pin both halves of the contract:

* a reordered read-back of a set-like field still verifies;
* every real difference — a missing element, an extra element, a duplicate, a
  changed value, a changed key — is still a mismatch that carries the observed
  value, so nothing is silently "verified" by the relaxation.

Each test drives the real server against the loopback fake, so the assertion is
on the tool result a client actually receives, not on the helper alone.
"""
from __future__ import annotations

import pytest

from mcp_harness import PKG, ServerUnderTest
from play_unified.operations import (
    KEYED_LIST_FIELDS,
    ORDER_INSENSITIVE_FIELDS,
    _mismatches,
)

pytestmark = pytest.mark.anyio

LISTED = ["b@example.com", "a@example.com", "c@example.com"]


async def _open_edit(sut) -> str:
    opened = await sut.call("play_edit_insert", {"package_name": PKG})
    return opened["data"]["edit_id"]


# ---------------------------------------------------------------------------
# Testers.googleGroups
# ---------------------------------------------------------------------------

async def test_reordered_google_groups_verify(sut, upstream):
    edit = await _open_edit(sut)
    upstream.reset()
    # The read-back lists the same groups in a different order.
    upstream.overrides[("GET", "/testers/")] = (200, {"googleGroups": sorted(LISTED)})

    payload = await sut.call("play_testers_update", {
        "package_name": PKG, "edit_id": edit, "track": "beta",
        "google_groups": LISTED,
    })

    data = payload["data"]
    assert data["outcome"] == "applied", data["verification"]
    assert data["verification"] == {"verified": True, "matches_intent": True}


async def test_a_missing_google_group_is_a_mismatch_with_the_observed_value(sut, upstream):
    edit = await _open_edit(sut)
    upstream.reset()
    upstream.overrides[("GET", "/testers/")] = (
        200, {"googleGroups": ["b@example.com", "a@example.com"]})

    payload = await sut.call("play_testers_update", {
        "package_name": PKG, "edit_id": edit, "track": "beta",
        "google_groups": LISTED,
    })

    verification = payload["data"]["verification"]
    assert verification["verified"] is False
    assert verification["reason"] == "read_back_differs"
    assert verification["mismatches"]["googleGroups"] == {
        "intended": LISTED,
        "observed": ["b@example.com", "a@example.com"],
    }


async def test_an_extra_google_group_is_a_mismatch(sut, upstream):
    edit = await _open_edit(sut)
    upstream.reset()
    upstream.overrides[("GET", "/testers/")] = (
        200, {"googleGroups": LISTED + ["d@example.com"]})

    payload = await sut.call("play_testers_update", {
        "package_name": PKG, "edit_id": edit, "track": "beta",
        "google_groups": LISTED,
    })

    verification = payload["data"]["verification"]
    assert verification["verified"] is False
    assert verification["mismatches"]["googleGroups"]["observed"] == \
        LISTED + ["d@example.com"]


async def test_a_different_google_group_is_a_mismatch(sut, upstream):
    edit = await _open_edit(sut)
    upstream.reset()
    upstream.overrides[("GET", "/testers/")] = (
        200, {"googleGroups": ["b@example.com", "a@example.com", "x@example.com"]})

    payload = await sut.call("play_testers_update", {
        "package_name": PKG, "edit_id": edit, "track": "beta",
        "google_groups": LISTED,
    })

    assert payload["data"]["verification"]["verified"] is False
    assert "googleGroups" in payload["data"]["verification"]["mismatches"]


async def test_a_duplicated_google_group_is_a_mismatch(sut, upstream):
    edit = await _open_edit(sut)
    upstream.reset()
    upstream.overrides[("GET", "/testers/")] = (
        200, {"googleGroups": ["a@example.com", "a@example.com", "b@example.com"]})

    payload = await sut.call("play_testers_update", {
        "package_name": PKG, "edit_id": edit, "track": "beta",
        "google_groups": LISTED,
    })

    assert payload["data"]["verification"]["verified"] is False
    assert "googleGroups" in payload["data"]["verification"]["mismatches"]


async def test_a_read_back_without_google_groups_is_missing_not_matching(sut, upstream):
    edit = await _open_edit(sut)
    upstream.reset()
    upstream.overrides[("GET", "/testers/")] = (200, {"googleGroups": []})

    payload = await sut.call("play_testers_update", {
        "package_name": PKG, "edit_id": edit, "track": "beta",
        "google_groups": LISTED,
    })

    verification = payload["data"]["verification"]
    assert verification["verified"] is False
    assert verification["mismatches"]["googleGroups"] == {"intended": LISTED, "observed": []}
    assert "missing_fields" not in verification


# ---------------------------------------------------------------------------
# Release.versionCodes / releaseNotes / countryTargeting.countries
# ---------------------------------------------------------------------------

TRACK_RELEASE = {
    "version_codes": [42, 41, 40],
    "status": "draft",
    "release_notes": {"en-US": "Fixes", "de-DE": "Behebungen", "fr-FR": "Corrections"},
    "countries": ["US", "DE", "FR"],
}


def _read_back(**overrides) -> dict:
    release = {
        "versionCodes": ["40", "41", "42"],
        "status": "draft",
        "releaseNotes": [
            {"language": "fr-FR", "text": "Corrections"},
            {"language": "en-US", "text": "Fixes"},
            {"language": "de-DE", "text": "Behebungen"},
        ],
        "countryTargeting": {"countries": ["FR", "US", "DE"]},
    }
    release.update(overrides)
    return {"tracks": [{"track": "production", "releases": [release]}]}


async def test_a_reordered_release_read_back_verifies(unlocked_sut, upstream):
    edit = await _open_edit(unlocked_sut)
    upstream.reset()
    upstream.overrides[("GET", "/tracks")] = (200, _read_back())

    payload = await unlocked_sut.call("play_track_update", {
        "package_name": PKG, "edit_id": edit, "track": "production", **TRACK_RELEASE,
    })

    data = payload["data"]
    assert data["outcome"] == "applied", data["verification"]
    assert data["verification"] == {"verified": True, "matches_intent": True}


async def test_a_missing_version_code_is_still_a_mismatch(unlocked_sut, upstream):
    edit = await _open_edit(unlocked_sut)
    upstream.reset()
    upstream.overrides[("GET", "/tracks")] = (200, _read_back(versionCodes=["40", "41"]))

    payload = await unlocked_sut.call("play_track_update", {
        "package_name": PKG, "edit_id": edit, "track": "production", **TRACK_RELEASE,
    })

    verification = payload["data"]["verification"]
    assert verification["verified"] is False
    assert verification["mismatches"]["releases"] == {
        "intended": [{
            "versionCodes": ["42", "41", "40"],
            "status": "draft",
            "releaseNotes": [
                {"language": "en-US", "text": "Fixes"},
                {"language": "de-DE", "text": "Behebungen"},
                {"language": "fr-FR", "text": "Corrections"},
            ],
            "countryTargeting": {"countries": ["US", "DE", "FR"]},
        }],
        "observed": [{
            "versionCodes": ["40", "41"],
            "status": "draft",
            "releaseNotes": [
                {"language": "fr-FR", "text": "Corrections"},
                {"language": "en-US", "text": "Fixes"},
                {"language": "de-DE", "text": "Behebungen"},
            ],
            "countryTargeting": {"countries": ["FR", "US", "DE"]},
        }],
    }


async def test_a_changed_release_note_text_is_a_mismatch(unlocked_sut, upstream):
    edit = await _open_edit(unlocked_sut)
    upstream.reset()
    upstream.overrides[("GET", "/tracks")] = (200, _read_back(releaseNotes=[
        {"language": "de-DE", "text": "Behebungen"},
        {"language": "en-US", "text": "Something else"},
        {"language": "fr-FR", "text": "Corrections"},
    ]))

    payload = await unlocked_sut.call("play_track_update", {
        "package_name": PKG, "edit_id": edit, "track": "production", **TRACK_RELEASE,
    })

    verification = payload["data"]["verification"]
    assert verification["verified"] is False
    assert "releases" in verification["mismatches"]


async def test_a_missing_release_note_language_is_a_mismatch(unlocked_sut, upstream):
    edit = await _open_edit(unlocked_sut)
    upstream.reset()
    upstream.overrides[("GET", "/tracks")] = (200, _read_back(releaseNotes=[
        {"language": "en-US", "text": "Fixes"},
        {"language": "de-DE", "text": "Behebungen"},
    ]))

    payload = await unlocked_sut.call("play_track_update", {
        "package_name": PKG, "edit_id": edit, "track": "production", **TRACK_RELEASE,
    })

    assert payload["data"]["verification"]["verified"] is False


async def test_a_different_country_set_is_a_mismatch(unlocked_sut, upstream):
    edit = await _open_edit(unlocked_sut)
    upstream.reset()
    upstream.overrides[("GET", "/tracks")] = (200, _read_back(
        countryTargeting={"countries": ["US", "DE", "GB"], "includeRestOfWorld": False}))

    payload = await unlocked_sut.call("play_track_update", {
        "package_name": PKG, "edit_id": edit, "track": "production", **TRACK_RELEASE,
    })

    assert payload["data"]["verification"]["verified"] is False


# ---------------------------------------------------------------------------
# The helper itself: exactly which fields are relaxed, and nothing more
# ---------------------------------------------------------------------------

ASYMMETRIC_PAIRS = [
    (["a", "b"], ["b", "a"]),
    (["a", "a", "b"], ["a", "b"]),
    (["a", "b"], ["a"]),
    (["a", "b"], ["a", "c"]),
    (["a", "b"], ["a", "b", "c"]),
    (["a"], "a"),
    ("ab", ["a", "b"]),
    (["a", 1], ["1", "a"]),
    (None, ["a"]),
]


@pytest.mark.parametrize("observed,intended", ASYMMETRIC_PAIRS)
def test_set_like_fields_are_compared_as_multisets(observed, intended):
    """Reordered equal multisets match; any difference keeps the observed value."""
    diffs = _mismatches({"googleGroups": observed}, {"googleGroups": intended})
    same_multiset = (
        isinstance(observed, list) and isinstance(intended, list)
        and sorted(observed, key=repr) == sorted(intended, key=repr)
    )
    if same_multiset:
        assert diffs == {}
    else:
        assert diffs == {"googleGroups": {"intended": intended, "observed": observed}}


@pytest.mark.parametrize("field", ["googleGroups", "versionCodes", "countries"])
def test_the_relaxed_fields_are_the_documented_sets(field):
    assert field in ORDER_INSENSITIVE_FIELDS


def test_an_unknown_field_stays_order_sensitive():
    """The relaxation is keyed by field name; nothing else inherits it."""
    diffs = _mismatches({"other": ["b", "a"]}, {"other": ["a", "b"]})
    assert diffs == {"other": {"intended": ["a", "b"], "observed": ["b", "a"]}}


def test_releases_stay_order_sensitive():
    """A release is an object with its own semantics, not a set member."""
    intended = [{"name": "one"}, {"name": "two"}]
    diffs = _mismatches({"releases": list(reversed(intended))}, {"releases": intended})
    assert "releases" in diffs


def test_keyed_lists_compare_by_identity_key():
    key = KEYED_LIST_FIELDS["releaseNotes"]
    authored = [{"language": "en-US", "text": "a"}, {"language": "de-DE", "text": "b"}]
    returned = [{"language": "de-DE", "text": "b"}, {"language": "en-US", "text": "a"}]
    assert _mismatches({"releaseNotes": returned}, {"releaseNotes": authored}) == {}

    # A duplicate identity is not a faithful mapping, so it is a difference.
    duplicated = returned + [{"language": "en-US", "text": "a"}]
    assert "releaseNotes" in _mismatches({"releaseNotes": duplicated},
                                         {"releaseNotes": authored})

    # A changed text under the same key is a difference.
    changed = [{"language": "de-DE", "text": "b"}, {"language": "en-US", "text": "z"}]
    assert "releaseNotes" in _mismatches({"releaseNotes": changed},
                                         {"releaseNotes": authored})

    # An element without the identity key cannot be compared by key.
    assert "releaseNotes" in _mismatches({"releaseNotes": [{"language": "en-US"}]},
                                         {"releaseNotes": authored})

    # Read the constant so the test fails loudly if the identity key changes.
    assert key == "language"


# ---------------------------------------------------------------------------
# The existing guarantees survive the change
# ---------------------------------------------------------------------------

async def test_original_listing_verification_is_unchanged(sut, upstream):
    """Order-sensitivity for ordinary fields: a reordered text field differs."""
    edit = await _open_edit(sut)
    upstream.reset()
    upstream.overrides[("GET", "/listings/")] = (
        200, {"title": "Example", "shortDescription": "other"})

    payload = await sut.call("play_listing_update", {
        "package_name": PKG, "edit_id": edit, "language": "en-US",
        "title": "Example", "short_description": "s",
    })

    verification = payload["data"]["verification"]
    assert verification["verified"] is False
    assert verification["mismatches"]["shortDescription"] == {
        "intended": "s", "observed": "other"}


async def test_an_unreordered_testers_read_back_still_verifies(sut, upstream):
    edit = await _open_edit(sut)
    upstream.reset()
    upstream.overrides[("GET", "/testers/")] = (200, {"googleGroups": LISTED})

    payload = await sut.call("play_testers_update", {
        "package_name": PKG, "edit_id": edit, "track": "beta",
        "google_groups": LISTED,
    })

    assert payload["data"]["outcome"] == "applied"
    assert payload["data"]["verification"] == {"verified": True, "matches_intent": True}


async def test_a_write_only_package_still_verifies_a_reordered_read_back(upstream):
    """The relaxation is in the comparison, not in the scope check."""
    write_only = "com.example.writeonly"
    sut = ServerUnderTest(upstream, read_packages=frozenset({PKG}),
                          write_packages=frozenset({PKG, write_only}))
    opened = await sut.call("play_edit_insert", {"package_name": write_only})
    edit = opened["data"]["edit_id"]
    upstream.reset()
    upstream.overrides[("GET", "/testers/")] = (200, {"googleGroups": list(reversed(LISTED))})

    payload = await sut.call("play_testers_update", {
        "package_name": write_only, "edit_id": edit, "track": "beta",
        "google_groups": LISTED,
    })

    assert payload["data"]["outcome"] == "applied"
