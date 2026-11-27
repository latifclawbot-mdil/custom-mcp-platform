"""The Host allowlist resolver, called directly.

The subprocess suite (``test_http_e2e.py``) proves the startup contract end to
end; this one pins the resolver's decisions — including the ones a subprocess
cannot easily distinguish, such as the exact tuple an allowlist resolves to.
"""
from __future__ import annotations

import pytest

from play_unified.http_main import (
    ALLOWED_HOSTS_ENV,
    AppConfigError,
    _allowed_hosts,
    _host_entry,
)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.delenv(ALLOWED_HOSTS_ENV, raising=False)


def test_a_wildcard_bind_is_refused_without_an_allowlist():
    with pytest.raises(AppConfigError) as excinfo:
        _allowed_hosts("0.0.0.0")
    message = str(excinfo.value)
    assert ALLOWED_HOSTS_ENV in message
    assert "421" in message


@pytest.mark.parametrize("bind_host", ["", "0.0.0.0", "::", "[::]", "*", "0.0.0.0/0",
                                       " 0.0.0.0 "])
def test_every_wildcard_form_is_treated_as_a_wildcard(bind_host):
    with pytest.raises(AppConfigError):
        _allowed_hosts(bind_host)


def test_a_concrete_bind_is_its_own_default_allowlist():
    assert _allowed_hosts("127.0.0.1") == ("127.0.0.1",)
    assert _allowed_hosts("play-unified.internal") == ("play-unified.internal",)


def test_an_explicit_allowlist_wins_over_the_bind(monkeypatch):
    monkeypatch.setenv(ALLOWED_HOSTS_ENV, " play-unified.internal , localhost ")
    assert _allowed_hosts("0.0.0.0") == ("play-unified.internal", "localhost")


def test_an_allowlist_of_only_separators_is_refused(monkeypatch):
    monkeypatch.setenv(ALLOWED_HOSTS_ENV, " , , ")
    with pytest.raises(AppConfigError):
        _allowed_hosts("127.0.0.1")


@pytest.mark.parametrize("entry", ["0.0.0.0", "*", "::", "[::]", "0.0.0.0:*", "::*",
                                   "[::]:*", "0.0.0.0/0"])
def test_a_wildcard_host_entry_is_refused(entry):
    with pytest.raises(AppConfigError):
        _host_entry(entry)


@pytest.mark.parametrize("entry,expected", [
    ("host", "host"),
    ("host.name", "host.name"),
    ("host-name", "host-name"),
    ("host:8443", "host:8443"),
    ("host:*", "host:*"),
    ("[::1]", "[::1]"),
    ("[::1]:8080", "[::1]:8080"),
    ("[2001:db8::1]", "[2001:db8::1]"),
    ("localhost", "localhost"),
])
def test_concrete_entries_are_accepted_unchanged(entry, expected):
    assert _host_entry(entry) == expected


@pytest.mark.parametrize("entry", [
    "https://host", "host/path", "host name", "host:", "host:0", "host:99999",
    "host:80a", "*:8080", "-host", "host-", "", " ",
    "host\x00", "[::1", "[zz]",
    # A zero-padded port is accepted by ``int()`` but can never equal the
    # canonical ``host:8080`` a client sends in its Host header.
    "host:08080", "host:080", "[::1]:08080", "host:00000",
])
def test_malformed_entries_are_refused(entry):
    with pytest.raises(AppConfigError):
        _host_entry(entry)


@pytest.mark.parametrize("entry,expected", [
    ("host:1", "host:1"),
    ("host:8", "host:8"),
    ("host:80", "host:80"),
    ("host:65535", "host:65535"),
])
def test_canonical_ports_are_accepted(entry, expected):
    assert _host_entry(entry) == expected


def test_a_zero_padded_port_in_the_allowlist_fails_startup(monkeypatch):
    monkeypatch.setenv(ALLOWED_HOSTS_ENV, "play-unified.internal:08080")
    with pytest.raises(AppConfigError):
        _allowed_hosts("0.0.0.0")
