"""Permission invariants of the unified server, tested in-process.

The transport tests prove what the wire does. These prove the properties behind
it, quickly enough to run on every edit:

* the tool set is exactly the union of the two original servers' sets, with no
  name collisions and no shared "generic request" tool;
* routing is by name and cannot be steered by arguments;
* the read and write allowlists are separate objects with separate variables,
  and membership in one confers nothing in the other;
* a write call validates before it builds a credential, so a refused call
  performs no credential lookup;
* the two credential scopes remain what they were, and the read/write tokens
  are never interchangeable;
* annotations are advisory metadata that no code path consults.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from gsc_unified import auth
from gsc_unified.allowlist import READ_SITES_ENV, WRITE_SITES_ENV, PropertyAllowlist
from gsc_unified.errors import WRITE_ONLY_CODES, InvalidArgumentError, SiteNotAllowedError
from gsc_unified.read_client import ALLOWED_READ_METHODS, GscReadClient
from gsc_unified.registry import READ, WRITE, build_unified_registry
from gsc_unified.server import build_read_registry, build_write_registry
from gsc_unified.write_client import ALLOWED_WRITE_METHODS, GscWriteClient

READ_TOOLS = {"gsc_list_sites", "gsc_search_analytics", "gsc_list_sitemaps", "gsc_inspect_url"}
WRITE_TOOLS = {"gsc_add_site", "gsc_delete_site", "gsc_submit_sitemap", "gsc_delete_sitemap"}


class CountingClient:
    """A client that records every call; any method not overridden raises."""

    def __init__(self, log):
        self._log = log

    def _record(self, name, kwargs):
        self._log.append((name, kwargs))
        return {"ok": True, "operation": name, "applied": True}

    def list_sites(self):
        return self._record("list_sites", {})

    def search_analytics(self, **kwargs):
        return self._record("search_analytics", kwargs)

    def list_sitemaps(self, **kwargs):
        return self._record("list_sitemaps", kwargs)

    def inspect_url(self, **kwargs):
        return self._record("inspect_url", kwargs)

    def add_site(self, **kwargs):
        return self._record("add_site", kwargs)

    def delete_site(self, **kwargs):
        return self._record("delete_site", kwargs)

    def submit_sitemap(self, **kwargs):
        return self._record("submit_sitemap", kwargs)

    def delete_sitemap(self, **kwargs):
        return self._record("delete_sitemap", kwargs)


def _registries(read_sites=("sc-domain:example.com",), write_sites=("sc-domain:example.com",)):
    log: list = []
    reads = PropertyAllowlist(list(read_sites), purpose="read")
    writes = PropertyAllowlist(list(write_sites), purpose="write")
    read_reg = build_read_registry(reads, client_factory=lambda: CountingClient(log))
    write_reg = build_write_registry(writes, client_factory=lambda: CountingClient(log))
    return build_unified_registry(read_registry=read_reg, write_registry=write_reg), log


# --------------------------------------------------------------------------
# Tool set
# --------------------------------------------------------------------------


def test_tool_set_is_exactly_the_union_of_the_original_servers():
    registry, _ = _registries()
    assert set(registry.names()) == READ_TOOLS | WRITE_TOOLS
    assert len(registry.names()) == 8
    for name in READ_TOOLS:
        assert registry.half_of(name) == READ
    for name in WRITE_TOOLS:
        assert registry.half_of(name) == WRITE


def test_no_tool_accepts_arbitrary_arguments():
    registry, _ = _registries()
    for spec in registry.specs():
        assert spec.allows_extra is False
        schema = spec.input_schema()
        assert schema["additionalProperties"] is False
        assert set(schema["properties"]) == set(spec.accepted)


def test_a_name_collision_between_halves_is_refused_at_construction():
    reads = PropertyAllowlist(["sc-domain:example.com"], purpose="read")
    writes = PropertyAllowlist(["sc-domain:example.com"], purpose="write")
    read_reg = build_read_registry(reads, client_factory=lambda: None)
    write_reg = build_write_registry(writes, client_factory=lambda: None)

    # Simulate a future edit that reuses a read tool name in the write half.
    from gsc_unified.write_registry import WriteToolSpec

    write_reg._add(  # type: ignore[attr-defined]
        WriteToolSpec(
            name="gsc_list_sites",
            description="collision",
            required=("site_url",),
            handler=lambda client, args, normalized: {},
        )
    )
    with pytest.raises(ValueError, match="unique"):
        build_unified_registry(read_registry=read_reg, write_registry=write_reg)


def test_read_tool_names_are_the_baseline_read_server_set():
    registry, _ = _registries()
    assert {n for n in registry.names() if registry.half_of(n) == READ} == READ_TOOLS
    assert {n for n in registry.names() if registry.half_of(n) == WRITE} == WRITE_TOOLS


def test_a_read_allowlist_cannot_be_wired_into_the_write_registry():
    allowlist = PropertyAllowlist(["sc-domain:example.com"], purpose="read")
    with pytest.raises(ValueError, match="write allowlist"):
        build_write_registry(allowlist, client_factory=lambda: None)


def test_a_write_allowlist_cannot_be_wired_into_the_read_registry():
    allowlist = PropertyAllowlist(["sc-domain:example.com"], purpose="write")
    with pytest.raises(ValueError, match="read allowlist"):
        build_read_registry(allowlist, client_factory=lambda: None)


# --------------------------------------------------------------------------
# Allowlist separation
# --------------------------------------------------------------------------


def test_allowlists_are_read_from_separate_variables():
    env = {
        READ_SITES_ENV: "sc-domain:read.example",
        WRITE_SITES_ENV: "sc-domain:write.example",
    }
    reads = PropertyAllowlist.for_reads(env)
    writes = PropertyAllowlist.for_writes(env)
    assert reads.entries == ("sc-domain:read.example",)
    assert writes.entries == ("sc-domain:write.example",)


def test_membership_in_one_allowlist_confers_nothing_in_the_other():
    registry, log = _registries(
        read_sites=("sc-domain:example.com",),
        write_sites=("sc-domain:other.example",),
    )
    # Readable, not writable.
    read_ok = registry.call("gsc_list_sitemaps", {"site_url": "sc-domain:example.com"})
    assert json.loads(read_ok.text)["ok"] is True
    write_refused = registry.call("gsc_add_site", {"site_url": "sc-domain:example.com"})
    payload = json.loads(write_refused.text)
    assert payload["error"]["code"] == "site_not_allowed"
    assert "write allowlist" in payload["error"]["message"]

    # Writable, not readable.
    write_ok = registry.call("gsc_add_site", {"site_url": "sc-domain:other.example"})
    assert json.loads(write_ok.text)["ok"] is True
    read_refused = registry.call("gsc_list_sitemaps", {"site_url": "sc-domain:other.example"})
    assert json.loads(read_refused.text)["error"]["code"] == "site_not_allowed"


def test_containment_wording_differs_by_half():
    reads = PropertyAllowlist(["sc-domain:example.com"], purpose="read")
    writes = PropertyAllowlist(["sc-domain:example.com"], purpose="write")
    with pytest.raises(SiteNotAllowedError) as read_err:
        reads.require("sc-domain:nope.example")
    with pytest.raises(SiteNotAllowedError) as write_err:
        writes.require("sc-domain:nope.example")
    assert "write allowlist" not in read_err.value.message
    assert "write allowlist" in write_err.value.message


# --------------------------------------------------------------------------
# Routing cannot be steered
# --------------------------------------------------------------------------


def test_a_write_call_cannot_inject_a_read_verb_or_a_foreign_path():
    """There is no argument through which a method, host, or path can be set."""
    registry, log = _registries()
    for name in WRITE_TOOLS:
        args = {"site_url": "sc-domain:example.com"}
        if "sitemap" in name:
            args["sitemap_url"] = "https://example.com/sitemap.xml"
        for smuggled in (
            {"method": "GET"},
            {"http_method": "POST"},
            {"host": "https://evil.example"},
            {"url": "https://evil.example/"},
            {"path": "/../../etc"},
            {"allow_redirects": True},
        ):
            result = registry.call(name, {**args, **smuggled})
            payload = json.loads(result.text)
            assert payload["error"]["code"] == "invalid_argument", (name, smuggled)
            assert result.is_error is True
    assert log == []


def test_read_client_can_never_emit_a_write_verb():
    class ExplodingSession:
        def request(self, *args, **kwargs):  # pragma: no cover - must not run for PUT/DELETE
            raise AssertionError("no request should be attempted")

    client = GscReadClient(
        allowlist=PropertyAllowlist(["sc-domain:example.com"], purpose="read"),
        session=ExplodingSession(),
    )
    for method in ("PUT", "DELETE", "PATCH", "HEAD"):
        with pytest.raises(InvalidArgumentError):
            client._request(method, "http://127.0.0.1/x")  # type: ignore[arg-type]
    assert ALLOWED_READ_METHODS == {"GET", "POST"}


def test_write_client_can_never_emit_a_read_verb():
    client = GscWriteClient(
        allowlist=PropertyAllowlist(["sc-domain:example.com"], purpose="write"),
        session=object(),
    )
    for method in ("GET", "POST", "PATCH"):
        with pytest.raises(InvalidArgumentError):
            client._request(method, "http://127.0.0.1/x")  # type: ignore[arg-type]
    assert ALLOWED_WRITE_METHODS == {"PUT", "DELETE"}


# --------------------------------------------------------------------------
# Laziness: refusals never build a credential
# --------------------------------------------------------------------------


def test_refused_calls_never_build_a_client(monkeypatch):
    """Neither half's client factory runs for a call its validation refuses."""
    calls = {"read": 0, "write": 0}

    def read_factory():
        calls["read"] += 1
        return CountingClient([])

    def write_factory():
        calls["write"] += 1
        return CountingClient([])

    reads = PropertyAllowlist(["sc-domain:example.com"], purpose="read")
    writes = PropertyAllowlist(["sc-domain:example.com"], purpose="write")
    registry = build_unified_registry(
        read_registry=build_read_registry(reads, client_factory=read_factory),
        write_registry=build_write_registry(writes, client_factory=write_factory),
    )

    refused = [
        ("gsc_list_sitemaps", {"site_url": "sc-domain:nope.example"}),
        ("gsc_delete_site", {"site_url": "sc-domain:nope.example"}),
        ("gsc_add_site", {}),
        ("gsc_submit_sitemap", {"site_url": "sc-domain:example.com", "sitemap_url": "https://evil.example/x.xml"}),
        ("gsc_search_analytics", {"site_url": "sc-domain:example.com", "start_date": "2026-10-07", "end_date": "2026-10-01"}),
        ("gsc_inspect_url", {"site_url": "sc-domain:example.com", "url": "https://evil.example/x"}),
        ("gsc_generic_request", {}),
    ]
    for name, args in refused:
        result = registry.call(name, args)
        assert result.is_error is True, (name, args)
    assert calls == {"read": 0, "write": 0}


def test_refused_call_does_not_touch_google_auth(monkeypatch):
    """A refused call never reaches ``google.auth.default`` for either half."""
    from gsc_unified import auth as auth_module

    def boom(*args, **kwargs):  # pragma: no cover - must not be called
        raise AssertionError("google.auth.default must not be called for a refused call")

    import google.auth

    monkeypatch.setattr(google.auth, "default", boom)
    monkeypatch.delenv(auth_module.READ_STATIC_TOKEN_ENV, raising=False)
    monkeypatch.delenv(auth_module.WRITE_STATIC_TOKEN_ENV, raising=False)

    registry, _ = _registries(
        read_sites=("sc-domain:example.com",),
        write_sites=("sc-domain:example.com",),
    )
    # These registries use recording clients; exercise the production builders
    # instead, which resolve credentials lazily.
    reads = PropertyAllowlist(["sc-domain:example.com"], purpose="read")
    writes = PropertyAllowlist(["sc-domain:example.com"], purpose="write")
    prod = build_unified_registry(
        read_registry=build_read_registry(reads),
        write_registry=build_write_registry(writes),
    )
    for name, args in [
        ("gsc_list_sitemaps", {"site_url": "sc-domain:nope.example"}),
        ("gsc_add_site", {"site_url": "sc-domain:nope.example"}),
    ]:
        assert prod.call(name, args).is_error is True


# --------------------------------------------------------------------------
# Credential scopes stay what they were
# --------------------------------------------------------------------------


def test_scopes_are_unchanged_and_disjoint_by_half():
    assert auth.READ_SCOPES == ("https://www.googleapis.com/auth/webmasters.readonly",)
    assert auth.WRITE_SCOPES == ("https://www.googleapis.com/auth/webmasters",)
    assert set(auth.READ_SCOPES).isdisjoint(set(auth.WRITE_SCOPES))


def test_read_session_refuses_a_credential_with_the_write_scope(monkeypatch):
    from gsc_unified.errors import CredentialError

    class WiderCredential:
        scopes = ["https://www.googleapis.com/auth/webmasters"]

    monkeypatch.setattr(auth, "_wrap_authorized", lambda creds, *, half: creds)
    with pytest.raises(CredentialError, match="broader"):
        auth._check_scopes(WiderCredential(), auth.READ_SCOPES, half="read")


def test_write_session_refuses_a_credential_with_the_read_scope(monkeypatch):
    from gsc_unified.errors import CredentialError

    class NarrowerCredential:
        scopes = ["https://www.googleapis.com/auth/webmasters.readonly"]

    with pytest.raises(CredentialError, match="broader"):
        auth._check_scopes(NarrowerCredential(), auth.WRITE_SCOPES, half="write")


def test_write_loopback_seam_never_falls_back_to_a_real_credential(monkeypatch, tmp_path):
    """A loopback write base with no test token fails closed, whatever is set."""
    from gsc_unified.errors import CredentialError

    monkeypatch.setenv("GSC_WRITE_API_BASE_OVERRIDE", "http://127.0.0.1:9/webmasters/v3")
    monkeypatch.delenv(auth.WRITE_STATIC_TOKEN_ENV, raising=False)
    fake_key = tmp_path / "service_account.json"
    fake_key.write_text("{}", encoding="utf-8")
    monkeypatch.setenv(auth.SERVICE_ACCOUNT_ENV, str(fake_key))

    with pytest.raises(CredentialError, match="never falls back"):
        auth.build_write_session()


def test_write_static_token_is_only_honoured_on_loopback(monkeypatch):
    """With the real write base, the static token is not used at all.

    ADC resolution is stubbed rather than attempted: the assertion is about
    *which* credential source the seam selects, and letting ``google.auth``
    probe the metadata server would make the test depend on the network guard.
    """
    class FakeCredential:
        scopes = ["https://www.googleapis.com/auth/webmasters"]

    used: list[str] = []

    def fake_adc():
        used.append("adc")
        return FakeCredential()

    monkeypatch.delenv("GSC_WRITE_API_BASE_OVERRIDE", raising=False)
    monkeypatch.delenv(auth.SERVICE_ACCOUNT_ENV, raising=False)
    monkeypatch.setenv(auth.WRITE_STATIC_TOKEN_ENV, "looks-like-a-token-but-is-not-used")
    monkeypatch.setattr(auth, "_load_write_adc", fake_adc)
    monkeypatch.setattr(auth, "_wrap_authorized", lambda creds, *, half: ("wrapped", creds))

    session = auth.build_write_session()
    assert used == ["adc"]
    assert session[0] == "wrapped"


# --------------------------------------------------------------------------
# Error vocabulary
# --------------------------------------------------------------------------


def test_write_only_codes_are_real_codes_and_never_emitted_by_read_tools():
    registry, _ = _registries()
    for name in READ_TOOLS:
        args = {"site_url": "sc-domain:nope.example"}
        if name == "gsc_search_analytics":
            args.update(start_date="2026-10-01", end_date="2026-10-07")
        if name == "gsc_inspect_url":
            args["url"] = "https://nope.example/x"
        payload = json.loads(registry.call(name, args).text)
        assert payload["error"]["code"] not in WRITE_ONLY_CODES


def test_unknown_tool_is_an_envelope_not_an_exception():
    registry, _ = _registries()
    result = registry.call("nope", {"x": 1})
    assert result.is_error is True
    assert json.loads(result.text)["error"]["code"] == "invalid_argument"


def test_unexpected_exception_never_leaks_a_traceback():
    def explode():
        raise RuntimeError("secret internal detail")

    reads = PropertyAllowlist(["sc-domain:example.com"], purpose="read")
    registry = build_unified_registry(
        read_registry=build_read_registry(reads, client_factory=explode),
        write_registry=build_write_registry(
            PropertyAllowlist(["sc-domain:example.com"], purpose="write"), client_factory=explode
        ),
    )
    for name in ("gsc_list_sitemaps", "gsc_add_site"):
        result = registry.call(name, {"site_url": "sc-domain:example.com"})
        payload = json.loads(result.text)
        assert payload["error"]["code"] == "upstream_error"
        assert "secret internal detail" not in result.text
        assert "Traceback" not in result.text


def test_annotations_are_not_consulted_for_authorisation():
    """A write tool refuses an unallowlisted property regardless of its hints.

    The point is structural: the refusal comes from the allowlist, not from the
    ``read_only_hint``/``destructive_hint`` values, which this server never reads
    on any decision path.
    """
    from gsc_unified import server as server_module

    registry, _ = _registries()
    spec = registry.get("gsc_delete_site")
    assert spec is not None
    annotations = server_module._annotations(spec)
    assert annotations.read_only_hint is False
    assert annotations.destructive_hint is True
    result = registry.call("gsc_delete_site", {"site_url": "sc-domain:nope.example"})
    assert json.loads(result.text)["error"]["code"] == "site_not_allowed"
