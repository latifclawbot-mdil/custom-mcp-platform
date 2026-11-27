"""Static guarantees read off the shipped source tree.

Independent of execution: no generic escape hatch, no financial method id in any
spec or verb table, the write allowlist has exactly one source, the policy is
checked at import, and the fake upstream lives only in the tests.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from play_unified import policy

SRC = Path(__file__).resolve().parents[1] / "src" / "play_unified"
TESTS = Path(__file__).resolve().parent


def _sources() -> list[Path]:
    return sorted(SRC.glob("*.py"))


def test_source_tree_is_present():
    names = {p.name for p in _sources()}
    assert {"client.py", "server.py", "operations.py", "policy.py",
            "settings.py", "capability.py", "errors.py", "auth.py",
            "schema.py", "validation.py", "edit_registry.py"} <= names


@pytest.mark.parametrize("method_id", sorted(policy.FINANCIAL_METHODS))
def test_no_financial_method_id_appears_in_the_verb_table_or_registry(method_id):
    from play_unified.client import METHOD_SPECS

    assert method_id not in METHOD_SPECS
    assert method_id not in policy.DISCOVERY_METHOD_IDS


def test_the_registry_imports_the_allowlists_from_policy():
    text = (SRC / "client.py").read_text(encoding="utf-8")
    assert "from .policy import" in text
    assert "ALLOWED_WRITE_METHODS" in text
    assert "READ_METHODS" in text
    assert "DISCOVERY_METHOD_IDS" in text


def test_client_has_no_caller_supplied_path_or_verb_parameter():
    import inspect

    from play_unified.client import GooglePlayClient

    params = set(inspect.signature(GooglePlayClient.request).parameters)
    assert not params & {"path", "verb", "url", "method", "endpoint"}


def test_no_raw_request_helper_exists():
    pattern = re.compile(r"def\s+(call_api|request_raw|raw_request|call_any|proxy|graphql)\b")
    offenders = [p.name for p in _sources()
                 if pattern.search(p.read_text(encoding="utf-8"))]
    assert offenders == []


def test_host_is_pinned_to_google_outside_the_loopback_seam():
    text = (SRC / "client.py").read_text(encoding="utf-8")
    assert "androidpublisher.googleapis.com" in text
    assert "ALLOWED_HOSTS" in text


def test_commit_has_no_spec_anywhere_in_the_tree():
    for path in _sources():
        text = path.read_text(encoding="utf-8")
        # The id may be *mentioned* (policy, docs), but never as a spec entry.
        assert '"edits.commit": _spec' not in text, path.name
        assert "'edits.commit': _spec" not in text, path.name


def test_annotations_are_not_consulted_for_authorization():
    """The server must not branch on read_only_hint / destructive_hint."""
    text = (SRC / "server.py").read_text(encoding="utf-8")
    # Annotations are constructed in exactly one function; nothing reads them.
    assert text.count("read_only_hint=") <= 4
    assert "annotations.read_only_hint" not in text
    assert "annotations.destructive_hint" not in text


def test_fake_upstream_is_test_only():
    assert not (SRC / "mcp_harness.py").exists()
    assert not (SRC / "fake_transport.py").exists()
    assert (TESTS / "mcp_harness.py").is_file()


def test_no_predecessor_package_is_imported():
    """The unified server must not import either old package at runtime.

    The names may appear in prose (this package documents what it merges); an
    ``import`` of them, or a call into them, would be a real dependency.
    """
    pattern = re.compile(r"^\s*(?:from|import)\s+(play_console_writer|play_console_mcp)\b",
                         re.MULTILINE)
    offenders = [p.name for p in _sources()
                 if pattern.search(p.read_text(encoding="utf-8"))]
    assert offenders == []
