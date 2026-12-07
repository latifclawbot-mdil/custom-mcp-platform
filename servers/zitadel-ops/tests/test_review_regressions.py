"""Regression tests for the final ZITADEL review findings.

Each test names the defect it pins:

1. Bidi/zero-width format characters must not reach a plan (they reorder or
   hide text a human reads, so the plan would not be the argument).
2. A lone surrogate must be refused before any handler runs, rather than
   escaping as an encoding error that kills the MCP session with no audit line.
3. Pruning must not delete a record whose approval has not yet expired, even
   when the clock moves forward, because that would make it replayable.
"""

from __future__ import annotations

import time

import pytest

from zitadel_ops.approval_store import ApprovalReplayStore
from zitadel_ops.arguments import ArgumentError, normalize


@pytest.mark.parametrize(
    "text",
    [
        "Ada\u202eLive",  # RIGHT-TO-LEFT OVERRIDE
        "Ada\u200bLovelace",  # ZERO WIDTH SPACE
        "Ada\u00adLovelace",  # SOFT HYPHEN
        "Ada\u200eLovelace",  # LEFT-TO-RIGHT MARK
        "Ada\u2066Lovelace",  # LEFT-TO-RIGHT ISOLATE
        "Ada\u061cLovelace",  # ARABIC LETTER MARK
        "Ada\ud800B",  # lone surrogate
        "Ada\udfffB",
    ],
)
def test_format_characters_and_surrogates_are_refused(text):
    for operation, arguments in (
        ("zitadel_create_machine_user", {"name": text}),
        ("zitadel_update_human_profile", {"user_id": "1", "given_name": text}),
        ("zitadel_create_authorization", {"role_keys": [text]}),
    ):
        with pytest.raises(ArgumentError):
            normalize(operation, arguments)


@pytest.mark.parametrize(
    "text",
    [
        "José Álvarez",
        "Ελένη Παπαδοπούλου",
        "देवनागरी नाम",
        "名前",
        "ᐊᓂ ᓄᒃ",
        "e\u0301clair",  # combining acute accent
        "👩‍💻 svc",  # ZWJ emoji sequence stays legitimate content
    ],
)
def test_legitimate_unicode_names_are_preserved(text):
    canonical = normalize("zitadel_create_machine_user", {"name": text})
    assert canonical["name"] == text


def test_pruning_keeps_a_record_whose_approval_has_not_expired(tmp_path):
    """A forward clock jump must not delete a still-valid approval record."""
    now = int(time.time())
    clock = [now]
    store = ApprovalReplayStore(tmp_path / "replay", clock=lambda: clock[0])
    live_nonce = "d" * 32
    assert store.consume(
        nonce=live_nonce, digest="b" * 64, origin="https://idp.example.org", expires_at=now + 60
    ).ok

    # Clock jumps far forward, but not past this record's own expiry.
    clock[0] = now + 30
    assert store.consume(
        nonce="e7" * 16, digest="b" * 64, origin="https://idp.example.org", expires_at=clock[0] + 60
    ).ok
    assert (tmp_path / "replay" / f"{live_nonce}.json").exists(), (
        "a record pruned before its approval expired becomes replayable"
    )
    assert store.consume(
        nonce=live_nonce, digest="b" * 64, origin="https://idp.example.org", expires_at=now + 60
    ).status == "replayed"


def test_pruning_still_removes_records_past_retention(tmp_path):
    now = int(time.time())
    store = ApprovalReplayStore(tmp_path / "replay", clock=lambda: now)
    old_nonce = "f" * 32
    assert store.consume(
        nonce="f0" * 16, digest="b" * 64, origin="https://idp.example.org", expires_at=now - 7200
    ).ok
    assert store.consume(
        nonce="a1" * 16, digest="b" * 64, origin="https://idp.example.org", expires_at=now + 60
    ).ok
    assert not (tmp_path / "replay" / f"{old_nonce}.json").exists()
