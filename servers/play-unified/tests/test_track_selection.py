"""Read-back selection picks the track by identity, and Host ports are canonical.

Two review findings, one seam each.

**Track read-back.** ``edits.tracks.list`` returns *every* track in the edit, and
``play_track_update``/``play_track_create`` verified by scoring each element on
how many expected keys it carried, taking the first on a tie. ``production`` and
``beta`` both carry ``track`` and ``releases``, so a write to ``beta`` with
``production`` listed first compared ``beta``'s release against ``production``'s
and reported ``applied_unverified`` for an honest write.

The fix selects the element by the expected track identity and nothing else.
These tests pin both halves:

* a correct write verifies whichever order the tracks come back in, and whether
  or not other tracks share the expected identity's shape;
* a read-back that does not contain exactly one element with the expected
  identity — absent, empty, ambiguous, or missing the identity field — is a
  ``read_back_differs`` mismatch with the missing fields named, never a
  positional guess and never a vacuous pass;
* the same guard is not weakened: wrong values under the *selected* element are
  still mismatches, and a missing ``releases`` key is still ``missing_fields``.

**Host allowlist.** A port with a leading zero (``host:08080``) was accepted but
can never equal the canonical ``host:8080`` a client sends in its Host header, so
the allowlist would reject every request with 421. It is refused at startup now.
"""
from __future__ import annotations

import pytest

from mcp_harness import PKG, ServerUnderTest
from play_unified.http_main import (
    ALLOWED_HOSTS_ENV,
    AppConfigError,
    _allowed_hosts,
    _host_entry,
)
from play_unified.operations import (
    IDENTITY_KEY_FIELDS,
    PlayOperations,
    _identity_value,
)

pytestmark = pytest.mark.anyio


async def _open_edit(sut) -> str:
    opened = await sut.call("play_edit_insert", {"package_name": PKG})
    return opened["data"]["edit_id"]


PRODUCTION_TRACK = {
    "track": "production",
    "releases": [{"versionCodes": ["10"], "status": "completed"}],
}
BETA_RELEASE = {
    "versionCodes": ["42"],
    "status": "draft",
    "releaseNotes": [{"language": "en-US", "text": "Fixes"}],
}
BETA_TRACK = {"track": "beta", "releases": [BETA_RELEASE]}


def _tracks(*tracks: dict) -> dict:
    return {"tracks": [dict(t) for t in tracks]}


# ---------------------------------------------------------------------------
# The reproduction: production first, beta identical in shape
# ---------------------------------------------------------------------------

async def test_beta_update_verifies_when_production_is_listed_first(unlocked_sut, upstream):
    """The reported bug: a tie on expected keys picked ``production``."""
    edit = await _open_edit(unlocked_sut)
    upstream.reset()
    # Both elements carry ``track`` + ``releases``: the old score ties at 2 and
    # takes the first element, which is production.
    upstream.overrides[("GET", "/tracks")] = (
        200, _tracks(PRODUCTION_TRACK, BETA_TRACK))

    payload = await unlocked_sut.call("play_track_update", {
        "package_name": PKG, "edit_id": edit, "track": "beta",
        "version_codes": [42], "status": "draft",
        "release_notes": {"en-US": "Fixes"},
    })

    data = payload["data"]
    assert data["track"] == "beta"
    assert data["outcome"] == "applied", data["verification"]
    assert data["verification"] == {"verified": True, "matches_intent": True}


async def test_beta_update_verifies_when_beta_is_listed_first(unlocked_sut, upstream):
    """The other order is the same decision, not a lucky one."""
    edit = await _open_edit(unlocked_sut)
    upstream.reset()
    upstream.overrides[("GET", "/tracks")] = (
        200, _tracks(BETA_TRACK, PRODUCTION_TRACK))

    payload = await unlocked_sut.call("play_track_update", {
        "package_name": PKG, "edit_id": edit, "track": "beta",
        "version_codes": [42], "status": "draft",
        "release_notes": {"en-US": "Fixes"},
    })

    assert payload["data"]["outcome"] == "applied", payload["data"]["verification"]


async def test_production_update_ignores_a_richer_beta_element(unlocked_sut, upstream):
    """Field count must not pull the comparison to the element with more keys."""
    edit = await _open_edit(unlocked_sut)
    upstream.reset()
    richer_beta = {
        "track": "beta",
        "releases": [BETA_RELEASE],
        "formFactor": "WEAR",
    }
    upstream.overrides[("GET", "/tracks")] = (
        200, _tracks(richer_beta, PRODUCTION_TRACK))

    payload = await unlocked_sut.call("play_track_update", {
        "package_name": PKG, "edit_id": edit, "track": "production",
        "version_codes": [10], "status": "completed",
    })

    assert payload["data"]["outcome"] == "applied", payload["data"]["verification"]


async def test_a_wrong_release_on_the_selected_track_is_still_a_mismatch(unlocked_sut, upstream):
    """Selecting by identity must not blind the comparison to real differences."""
    edit = await _open_edit(unlocked_sut)
    upstream.reset()
    upstream.overrides[("GET", "/tracks")] = (200, _tracks(
        PRODUCTION_TRACK,
        {"track": "beta", "releases": [{"versionCodes": ["41"], "status": "draft",
                                        "releaseNotes": [{"language": "en-US",
                                                          "text": "Fixes"}]}]},
    ))

    payload = await unlocked_sut.call("play_track_update", {
        "package_name": PKG, "edit_id": edit, "track": "beta",
        "version_codes": [42], "status": "draft",
        "release_notes": {"en-US": "Fixes"},
    })

    verification = payload["data"]["verification"]
    assert payload["data"]["outcome"] == "applied_unverified"
    assert verification["reason"] == "read_back_differs"
    assert verification["mismatches"]["releases"]["intended"] == [{
        "versionCodes": ["42"], "status": "draft",
        "releaseNotes": [{"language": "en-US", "text": "Fixes"}],
    }]
    assert verification["mismatches"]["releases"]["observed"] == [{
        "versionCodes": ["41"], "status": "draft",
        "releaseNotes": [{"language": "en-US", "text": "Fixes"}],
    }]


async def test_the_beta_element_missing_releases_is_unverified_and_names_the_field(
        unlocked_sut, upstream):
    """A selected element that lacks ``releases`` is missing, never a pass."""
    edit = await _open_edit(unlocked_sut)
    upstream.reset()
    upstream.overrides[("GET", "/tracks")] = (200, _tracks(
        PRODUCTION_TRACK, {"track": "beta"}))

    payload = await unlocked_sut.call("play_track_update", {
        "package_name": PKG, "edit_id": edit, "track": "beta",
        "version_codes": [42], "status": "draft",
    })

    verification = payload["data"]["verification"]
    assert payload["data"]["outcome"] == "applied_unverified"
    assert verification["verified"] is False
    assert verification["missing_fields"] == ["releases"]
    assert verification["mismatches"] == {
        "releases": {
            "intended": [{"versionCodes": ["42"], "status": "draft"}],
            "observed": None,
            "missing": True,
        },
    }


# ---------------------------------------------------------------------------
# Absent, ambiguous and malformed read-backs never false-positive
# ---------------------------------------------------------------------------

async def test_a_read_back_without_the_written_track_is_unverified(unlocked_sut, upstream):
    """Other tracks present but not beta: the old code could still mis-pick."""
    edit = await _open_edit(unlocked_sut)
    upstream.reset()
    upstream.overrides[("GET", "/tracks")] = (200, _tracks(
        PRODUCTION_TRACK,
        {"track": "alpha", "releases": [{"versionCodes": ["7"], "status": "draft"}]},
    ))

    payload = await unlocked_sut.call("play_track_update", {
        "package_name": PKG, "edit_id": edit, "track": "beta",
        "version_codes": [42], "status": "draft",
    })

    verification = payload["data"]["verification"]
    assert payload["data"]["outcome"] == "applied_unverified"
    assert verification["reason"] == "read_back_differs"
    assert set(verification["missing_fields"]) == {"track", "releases"}


async def test_an_empty_tracks_list_is_unverified_for_update(unlocked_sut, upstream):
    edit = await _open_edit(unlocked_sut)
    upstream.reset()
    upstream.overrides[("GET", "/tracks")] = (200, {"tracks": []})

    payload = await unlocked_sut.call("play_track_update", {
        "package_name": PKG, "edit_id": edit, "track": "beta",
        "version_codes": [42],
    })

    verification = payload["data"]["verification"]
    assert payload["data"]["outcome"] == "applied_unverified"
    assert set(verification["missing_fields"]) == {"track", "releases"}


async def test_two_elements_with_the_same_identity_are_unverified(unlocked_sut, upstream):
    """Ambiguous identity: two ``beta`` entries, one matching — refuse to guess."""
    edit = await _open_edit(unlocked_sut)
    upstream.reset()
    upstream.overrides[("GET", "/tracks")] = (200, _tracks(
        PRODUCTION_TRACK,
        BETA_TRACK,
        {"track": "beta", "releases": [{"versionCodes": ["41"], "status": "draft"}]},
    ))

    payload = await unlocked_sut.call("play_track_update", {
        "package_name": PKG, "edit_id": edit, "track": "beta",
        "version_codes": [42], "status": "draft",
    })

    verification = payload["data"]["verification"]
    assert payload["data"]["outcome"] == "applied_unverified"
    assert verification["reason"] == "read_back_differs"
    # No element carries the identity, so nothing is compared: every written
    # field is absent rather than silently matching an unrelated element.
    assert set(verification["missing_fields"]) == {"track", "releases"}


async def test_an_element_without_the_identity_field_is_never_selected(unlocked_sut, upstream):
    """A track-shaped element with no ``track`` key is not the written track."""
    edit = await _open_edit(unlocked_sut)
    upstream.reset()
    upstream.overrides[("GET", "/tracks")] = (200, _tracks(
        {"releases": [BETA_RELEASE]},
    ))

    payload = await unlocked_sut.call("play_track_update", {
        "package_name": PKG, "edit_id": edit, "track": "beta",
        "version_codes": [42], "status": "draft",
        "release_notes": {"en-US": "Fixes"},
    })

    verification = payload["data"]["verification"]
    assert payload["data"]["outcome"] == "applied_unverified"
    assert set(verification["missing_fields"]) == {"track", "releases"}


async def test_a_tracks_wrapper_that_is_not_a_list_is_unverified(unlocked_sut, upstream):
    edit = await _open_edit(unlocked_sut)
    upstream.reset()
    upstream.overrides[("GET", "/tracks")] = (200, {"tracks": {"track": "beta"}})

    payload = await unlocked_sut.call("play_track_update", {
        "package_name": PKG, "edit_id": edit, "track": "beta",
        "version_codes": [42],
    })

    verification = payload["data"]["verification"]
    assert payload["data"]["outcome"] == "applied_unverified"
    assert verification["reason"] == "read_back_differs"
    assert set(verification["missing_fields"]) == {"track", "releases"}


async def test_a_read_back_without_the_tracks_key_is_unverified(unlocked_sut, upstream):
    edit = await _open_edit(unlocked_sut)
    upstream.reset()
    upstream.overrides[("GET", "/tracks")] = (200, {"kind": "androidpublisher#tracksListResponse"})

    payload = await unlocked_sut.call("play_track_update", {
        "package_name": PKG, "edit_id": edit, "track": "beta",
        "version_codes": [42],
    })

    verification = payload["data"]["verification"]
    assert payload["data"]["outcome"] == "applied_unverified"
    assert set(verification["missing_fields"]) == {"track", "releases"}


# ---------------------------------------------------------------------------
# track_create goes through the same selection
# ---------------------------------------------------------------------------

async def test_track_create_verifies_among_a_populated_track_list(unlocked_sut, upstream):
    edit = await _open_edit(unlocked_sut)
    upstream.reset()
    upstream.overrides[("GET", "/tracks")] = (200, _tracks(
        PRODUCTION_TRACK,
        {"track": "beta", "type": "CLOSED_TESTING", "formFactor": "DEFAULT"},
        {"track": "alpha", "type": "CLOSED_TESTING", "formFactor": "DEFAULT"},
    ))

    payload = await unlocked_sut.call("play_track_create", {
        "package_name": PKG, "edit_id": edit, "track": "beta",
    })

    assert payload["method_id"] == "edits.tracks.create"
    assert payload["data"]["outcome"] == "applied", payload["data"]["verification"]


async def test_track_create_without_its_track_in_the_read_back_is_unverified(
        unlocked_sut, upstream):
    edit = await _open_edit(unlocked_sut)
    upstream.reset()
    upstream.overrides[("GET", "/tracks")] = (200, _tracks(
        PRODUCTION_TRACK, {"track": "alpha"}))

    payload = await unlocked_sut.call("play_track_create", {
        "package_name": PKG, "edit_id": edit, "track": "beta",
    })

    verification = payload["data"]["verification"]
    assert payload["data"]["outcome"] == "applied_unverified"
    assert verification["reason"] == "read_back_differs"
    assert verification["missing_fields"] == ["track"]


# ---------------------------------------------------------------------------
# The selection helper itself: exactly the documented identity, nothing else
# ---------------------------------------------------------------------------

def test_the_track_identity_is_the_documented_field():
    assert IDENTITY_KEY_FIELDS == ("track",)


@pytest.mark.parametrize("observed,expected,container", [
    # No candidate carries the identity → nothing selected.
    ({"tracks": [{"track": "production", "releases": []}]},
     {"track": "beta", "releases": []}, "tracks"),
    # Two candidates carry it → ambiguous, nothing selected.
    ({"tracks": [{"track": "beta"}, {"track": "BETA"}]}, {"track": "beta"}, "tracks"),
    # A provided container is honoured; it is never ignored in favour of the
    # outer mapping. ``None`` means "this read-back is not a container", so the
    # outer list itself is the element list and is selected the same way.
    ({"tracks": {"track": "beta"}}, {"track": "beta"}, "tracks"),
    ([], {"track": "beta"}, "tracks"),
    ("beta", {"track": "beta"}, "tracks"),
])
def test_selection_refuses_everything_but_one_identity_match(observed, expected, container):
    # ``selected == {}`` would be a *type* comparison (``typing.Mapping``), so
    # assert on the content the caller's ``_mismatches`` would actually see.
    assert dict(PlayOperations._select(observed, expected, container)) == {}


def test_selection_returns_the_single_identity_match_whatever_its_position():
    production = {"track": "production", "releases": [{"versionCodes": ["10"]}]}
    beta = {"track": "beta", "releases": [{"versionCodes": ["42"]}]}
    for tracks in ([production, beta], [beta, production]):
        selected = PlayOperations._select({"tracks": tracks},
                                          {"track": "beta", "releases": []}, "tracks")
        assert selected is beta


def test_selection_compares_identity_case_insensitively():
    """``track`` is an enum in the API; ``BETA`` names the same track as ``beta``."""
    beta = {"track": "BETA", "releases": []}
    assert PlayOperations._select({"tracks": [beta]}, {"track": "beta"}, "tracks") is beta
    assert _identity_value("  Beta ") == "beta"
    assert _identity_value(None) is None
    assert _identity_value(7) == 7


def test_a_plain_resource_is_compared_directly():
    resource = {"title": "Example"}
    assert PlayOperations._select(resource, {"title": "Example"}, None) is resource


def test_a_bare_list_is_selected_by_identity_as_well():
    """No container named: the outer list is the element list, same rule."""
    beta = {"track": "beta"}
    production = {"track": "production"}
    assert PlayOperations._select([production, beta], {"track": "beta"}, None) is beta
    assert dict(PlayOperations._select([production], {"track": "beta"}, None)) == {}


def test_a_single_wrapped_element_is_used_for_containers_without_an_identity():
    only = {"googleGroups": ["a@example.com"]}
    assert PlayOperations._select({"tracks": [only]}, {"googleGroups": []}, "tracks") is only
    assert dict(PlayOperations._select({"tracks": [only, only]},
                                       {"googleGroups": []}, "tracks")) == {}


# ---------------------------------------------------------------------------
# Host allowlist: a zero-padded port can never match a canonical Host header
# ---------------------------------------------------------------------------

@pytest.fixture
def clean_env(monkeypatch):
    monkeypatch.delenv(ALLOWED_HOSTS_ENV, raising=False)
@pytest.mark.parametrize("entry", [
    "host:08080", "host:080", "host:0080", "host:00000",
    "[::1]:08080", "[2001:db8::1]:0443", "localhost:08080",
])
def test_a_port_with_a_leading_zero_is_refused(entry):
    """Accepted before, yet ``Host: host:8080`` is what a client actually sends."""
    with pytest.raises(AppConfigError) as excinfo:
        _host_entry(entry)
    assert "leading zero" in str(excinfo.value)


@pytest.mark.parametrize("entry", ["host:0", "host:00000", "[::1]:0"])
def test_port_zero_is_refused_as_out_of_range(entry):
    with pytest.raises(AppConfigError):
        _host_entry(entry)


@pytest.mark.parametrize("entry,expected", [
    ("host:1", "host:1"),
    ("host:8", "host:8"),
    ("host:80", "host:80"),
    ("host:8080", "host:8080"),
    ("host:65535", "host:65535"),
    ("[::1]:65535", "[::1]:65535"),
])
def test_canonical_ports_are_still_accepted_unchanged(entry, expected):
    assert _host_entry(entry) == expected


def test_a_leading_zero_port_in_the_allowlist_stops_startup(monkeypatch):
    """The resolver fails closed, exactly like a wildcard entry does."""
    monkeypatch.setenv(ALLOWED_HOSTS_ENV, "play-unified.internal:08080")
    with pytest.raises(AppConfigError):
        _allowed_hosts("0.0.0.0")

    # One bad entry poisons the list: there is no silent drop.
    monkeypatch.setenv(ALLOWED_HOSTS_ENV, "play-unified.internal,localhost:08080")
    with pytest.raises(AppConfigError):
        _allowed_hosts("0.0.0.0")


def test_a_canonical_port_entry_resolves_and_is_preserved(monkeypatch):
    monkeypatch.setenv(ALLOWED_HOSTS_ENV, "play-unified.internal:8080, [::1]:8443")
    assert _allowed_hosts("0.0.0.0") == ("play-unified.internal:8080", "[::1]:8443")


def test_the_http_sut_is_unaffected_by_the_host_tests(upstream):
    """Sanity: the in-process harness still builds with the shipped defaults."""
    sut = ServerUnderTest(upstream)
    assert sut.settings.enable_release_gate is False
