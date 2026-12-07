"""Settings: two independent, fail-closed package scopes; gates default off.

Fails closed means: no read scope or no write scope, no server. A package in the
read scope is not writable unless it is also in the write scope — the single-list
form this server used to have silently widened every read-only target to a
writable one, and each test below pins one part of the guarantee that replaced
it.
"""
from __future__ import annotations

import pytest

from play_unified.settings import (
    ENABLE_ARTIFACT_UPLOAD_ENV,
    ENABLE_RELEASE_GATE_ENV,
    LEGACY_READ_ALLOWLIST_ENV,
    LEGACY_WRITE_ALLOWLIST_ENV,
    MAX_REPLY_LENGTH_CEILING,
    MAX_REPLY_LENGTH_ENV,
    READ_ALLOWLIST_ENV,
    SUPERSEDED_ALLOWLIST_ENV,
    TEST_LOOPBACK_BASE_ENV,
    TEST_STATIC_TOKEN_ENV,
    WRITE_ALLOWLIST_ENV,
    Settings,
    SettingsError,
    load_settings,
)

PKG = "com.example.app"
OTHER = "com.example.other"
READ_ONLY = "com.example.readonly"
WRITE_ONLY = "com.example.writeonly"


def base_env(**extra) -> dict:
    env = {READ_ALLOWLIST_ENV: f"{PKG},{READ_ONLY}", WRITE_ALLOWLIST_ENV: PKG}
    env.update(extra)
    return env


# ---------------------------------------------------------------------------
# Two scopes, both required
# ---------------------------------------------------------------------------

def test_missing_read_scope_refuses_to_start():
    with pytest.raises(SettingsError) as exc:
        load_settings({WRITE_ALLOWLIST_ENV: PKG})
    assert READ_ALLOWLIST_ENV in str(exc.value)


def test_missing_write_scope_refuses_to_start():
    """A write scope absent is NOT "same as read": that would be the widening."""
    with pytest.raises(SettingsError) as exc:
        load_settings({READ_ALLOWLIST_ENV: f"{PKG},{READ_ONLY}"})
    assert WRITE_ALLOWLIST_ENV in str(exc.value)


def test_empty_read_scope_refuses_to_start():
    for raw in ("", "   ", ",", " , "):
        with pytest.raises(SettingsError):
            load_settings({READ_ALLOWLIST_ENV: raw, WRITE_ALLOWLIST_ENV: PKG})


def test_explicitly_empty_write_scope_is_a_write_nothing_server():
    settings = load_settings({READ_ALLOWLIST_ENV: PKG, WRITE_ALLOWLIST_ENV: ""})
    assert settings.read_packages == frozenset({PKG})
    assert settings.write_packages == frozenset()
    assert settings.require_readable_package(PKG) == PKG
    with pytest.raises(SettingsError) as exc:
        settings.require_writable_package(PKG)
    assert WRITE_ALLOWLIST_ENV in str(exc.value)


def test_malformed_package_refuses_to_start_in_either_scope():
    with pytest.raises(SettingsError):
        load_settings({READ_ALLOWLIST_ENV: f"{PKG},Bad-Package",
                       WRITE_ALLOWLIST_ENV: PKG})
    with pytest.raises(SettingsError):
        load_settings({READ_ALLOWLIST_ENV: PKG,
                       WRITE_ALLOWLIST_ENV: f"{PKG},Bad-Package"})


def test_scopes_are_trimmed_and_deduplicated_independently():
    settings = load_settings({
        READ_ALLOWLIST_ENV: f" {PKG} , obsidian.md ,{PKG}",
        WRITE_ALLOWLIST_ENV: f" {PKG} ,{PKG}",
    })
    assert settings.read_packages == frozenset({PKG, "obsidian.md"})
    assert settings.write_packages == frozenset({PKG})


def test_a_read_package_is_refused_for_write_and_a_write_package_for_read():
    settings = load_settings({
        READ_ALLOWLIST_ENV: f"{PKG},{READ_ONLY}",
        WRITE_ALLOWLIST_ENV: f"{PKG},{WRITE_ONLY}",
    })
    # Read-only: readable, not writable.
    assert settings.require_readable_package(READ_ONLY) == READ_ONLY
    with pytest.raises(SettingsError) as exc:
        settings.require_writable_package(READ_ONLY)
    assert WRITE_ALLOWLIST_ENV in str(exc.value)
    # Write-only: writable, not readable through a read tool.
    assert settings.require_writable_package(WRITE_ONLY) == WRITE_ONLY
    with pytest.raises(SettingsError) as exc:
        settings.require_readable_package(WRITE_ONLY)
    assert READ_ALLOWLIST_ENV in str(exc.value)


def test_outside_both_scopes_and_malformed_names_are_refused():
    settings = load_settings(base_env())
    for name in ("com.evil.app", "../etc/passwd", "", "COM.Example.App"):
        with pytest.raises(SettingsError):
            settings.require_readable_package(name)
        with pytest.raises(SettingsError):
            settings.require_writable_package(name)


def test_refusal_messages_never_list_other_packages():
    settings = load_settings(base_env(WRITE_ALLOWLIST_ENV=f"{PKG},{OTHER}"))
    with pytest.raises(SettingsError) as exc:
        settings.require_writable_package(READ_ONLY)
    text = str(exc.value)
    assert OTHER not in text
    assert READ_ONLY in text


def test_write_scope_is_exactly_what_was_configured():
    """Property: write authority is exactly the write list, nothing wider."""
    settings = load_settings(base_env(WRITE_ALLOWLIST_ENV=PKG))
    assert settings.write_packages == frozenset({PKG})
    assert settings.write_packages <= settings.read_packages


def test_repr_never_contains_credentials_or_package_names():
    settings = load_settings(base_env(**{
        "PLAY_UNIFIED_CREDENTIALS_FILE": "/secrets/sa.json",
        "PLAY_UNIFIED_SUBJECT": "admin@example.com",
    }))
    text = repr(settings) + str(settings)
    assert "/secrets/sa.json" not in text
    assert "admin@example.com" not in text
    assert PKG not in text
    assert READ_ONLY not in text


# ---------------------------------------------------------------------------
# Gates
# ---------------------------------------------------------------------------

def test_gates_default_off():
    settings = load_settings(base_env())
    assert settings.enable_release_gate is False
    assert settings.enable_artifact_upload is False


@pytest.mark.parametrize("raw", ["1", "true", "TRUE", "yes", "on"])
def test_gates_parse_truthy(raw):
    settings = load_settings(base_env(**{ENABLE_RELEASE_GATE_ENV: raw,
                                         ENABLE_ARTIFACT_UPLOAD_ENV: raw}))
    assert settings.enable_release_gate is True
    assert settings.enable_artifact_upload is True


@pytest.mark.parametrize("raw", ["0", "false", "no", "off", ""])
def test_gates_parse_falsy(raw):
    settings = load_settings(base_env(**{ENABLE_RELEASE_GATE_ENV: raw}))
    assert settings.enable_release_gate is False


def test_a_typo_in_a_gate_is_a_startup_error_not_a_silent_off():
    with pytest.raises(SettingsError):
        load_settings(base_env(**{ENABLE_RELEASE_GATE_ENV: "ture"}))


def test_gate_refusals_name_their_environment_variable():
    settings = load_settings(base_env())
    with pytest.raises(SettingsError) as exc:
        settings.require_release_gate_enabled("track_update")
    assert ENABLE_RELEASE_GATE_ENV in str(exc.value)
    with pytest.raises(SettingsError) as exc:
        settings.require_artifact_upload_enabled("bundle_upload")
    assert ENABLE_ARTIFACT_UPLOAD_ENV in str(exc.value)


# ---------------------------------------------------------------------------
# Reply length: configuration and schema share one ceiling
# ---------------------------------------------------------------------------

def test_reply_length_default_and_configured_value():
    assert load_settings(base_env()).max_reply_length == 350
    assert load_settings(base_env(**{MAX_REPLY_LENGTH_ENV: "120"})).max_reply_length == 120


@pytest.mark.parametrize("raw", ["0", "351", "2000", "-5", "many"])
def test_reply_length_outside_its_bounds_is_a_startup_error(raw):
    """350 is the API's own reply cap: configuration may lower it, never raise it."""
    with pytest.raises(SettingsError) as exc:
        load_settings(base_env(**{MAX_REPLY_LENGTH_ENV: raw}))
    assert MAX_REPLY_LENGTH_ENV in str(exc.value)
    assert MAX_REPLY_LENGTH_CEILING == 350


# ---------------------------------------------------------------------------
# Test seams
# ---------------------------------------------------------------------------

def test_loopback_base_must_be_loopback():
    with pytest.raises(SettingsError):
        load_settings(base_env(**{TEST_LOOPBACK_BASE_ENV: "https://androidpublisher.googleapis.com"}))
    with pytest.raises(SettingsError):
        load_settings(base_env(**{TEST_LOOPBACK_BASE_ENV: "http://10.0.0.5:8080"}))
    assert load_settings(base_env(**{TEST_LOOPBACK_BASE_ENV: "http://127.0.0.1:9/"}))\
        .test_loopback_base == "http://127.0.0.1:9"


def test_static_token_is_illegal_without_a_loopback_base():
    with pytest.raises(SettingsError):
        load_settings(base_env(**{TEST_STATIC_TOKEN_ENV: "abc"}))
    assert load_settings(base_env(**{
        TEST_LOOPBACK_BASE_ENV: "http://127.0.0.1:9",
        TEST_STATIC_TOKEN_ENV: "abc",
    })).test_static_token == "abc"


def test_subject_requires_a_credentials_file():
    with pytest.raises(SettingsError):
        load_settings(base_env(**{"PLAY_UNIFIED_SUBJECT": "a@example.com"}))


def test_page_size_is_clamped():
    settings = Settings(read_packages=frozenset({PKG}), write_packages=frozenset(),
                        max_page_size=50)
    assert settings.clamp_page_size(None) == 50
    assert settings.clamp_page_size(10) == 10
    assert settings.clamp_page_size(10_000) == 50
    with pytest.raises(SettingsError):
        settings.clamp_page_size(0)


# ---------------------------------------------------------------------------
# Migration: the two predecessor servers, and the superseded single list
# ---------------------------------------------------------------------------

def test_the_superseded_single_allowlist_is_refused_not_merged():
    env = {SUPERSEDED_ALLOWLIST_ENV: f"{PKG},{READ_ONLY}",
           READ_ALLOWLIST_ENV: PKG, WRITE_ALLOWLIST_ENV: ""}
    with pytest.raises(SettingsError) as exc:
        load_settings(env)
    assert SUPERSEDED_ALLOWLIST_ENV in str(exc.value)
    assert READ_ALLOWLIST_ENV in str(exc.value)
    assert WRITE_ALLOWLIST_ENV in str(exc.value)


def test_the_superseded_single_allowlist_is_refused_even_without_the_new_scopes():
    with pytest.raises(SettingsError) as exc:
        load_settings({SUPERSEDED_ALLOWLIST_ENV: PKG})
    assert SUPERSEDED_ALLOWLIST_ENV in str(exc.value)


def test_a_leftover_legacy_read_list_must_be_covered_by_the_read_scope():
    with pytest.raises(SettingsError) as exc:
        load_settings(base_env(**{LEGACY_READ_ALLOWLIST_ENV: f"{PKG},{READ_ONLY},{OTHER}"}))
    text = str(exc.value)
    assert LEGACY_READ_ALLOWLIST_ENV in text
    assert OTHER in text
    assert READ_ALLOWLIST_ENV in text


def test_a_leftover_legacy_write_list_must_be_covered_by_the_write_scope():
    """The old writer list is checked against the write scope, not the read one.

    ``READ_ONLY`` is readable but not writable; a legacy writer list naming it
    must fail, or an operator would believe a formerly writable package is still
    writable when this deployment has made it read-only.
    """
    with pytest.raises(SettingsError) as exc:
        load_settings(base_env(**{LEGACY_WRITE_ALLOWLIST_ENV: f"{PKG},{READ_ONLY}"}))
    text = str(exc.value)
    assert LEGACY_WRITE_ALLOWLIST_ENV in text
    assert READ_ONLY in text
    assert WRITE_ALLOWLIST_ENV in text


def test_a_covered_legacy_pair_is_accepted():
    settings = load_settings(base_env(**{
        LEGACY_READ_ALLOWLIST_ENV: f"{PKG},{READ_ONLY}",
        LEGACY_WRITE_ALLOWLIST_ENV: PKG,
    }))
    assert settings.read_packages == frozenset({PKG, READ_ONLY})
    assert settings.write_packages == frozenset({PKG})


def test_a_legacy_list_never_widens_a_scope():
    """A covered legacy list is accepted; it is still not merged into the scope."""
    settings = load_settings({WRITE_ALLOWLIST_ENV: PKG, READ_ALLOWLIST_ENV: PKG,
                              LEGACY_READ_ALLOWLIST_ENV: PKG})
    assert settings.read_packages == frozenset({PKG})
    with pytest.raises(SettingsError):
        settings.require_readable_package(OTHER)


def test_a_legacy_list_without_the_new_scopes_still_fails_closed():
    with pytest.raises(SettingsError) as exc:
        load_settings({LEGACY_READ_ALLOWLIST_ENV: PKG, LEGACY_WRITE_ALLOWLIST_ENV: PKG})
    assert READ_ALLOWLIST_ENV in str(exc.value)
