"""The transport guard: verb, path, query and body are not caller-controlled.

The client's contract is "name a method id; everything else is the registry's".
These tests are the adversarial half of that contract: a read cannot become a
write, a write cannot become a read, a path cannot escape, a payload cannot ride
a GET, and a failure after send is never reported as a clean failure.
"""
from __future__ import annotations

import inspect

import httpx
import pytest

from play_unified.client import GooglePlayClient, MethodSpec
from play_unified.errors import LocalError, PolicyError, WriteOutcomeUnknown
from play_unified.policy import DISCOVERY_METHOD_IDS, READ_METHODS
from play_unified.settings import Settings

PKG = "com.example.app"


def client_for(upstream, **overrides) -> GooglePlayClient:
    settings = Settings(read_packages=frozenset({PKG}), write_packages=frozenset({PKG}), test_static_token="tok",
                        **overrides)
    return GooglePlayClient(settings=settings,
                            credentials=type("C", (), {"token": "tok", "valid": True})(),
                            api_root=upstream.base_url())


def test_request_takes_no_path_verb_or_url():
    params = set(inspect.signature(GooglePlayClient.request).parameters)
    assert "path" not in params
    assert "verb" not in params
    assert "url" not in params
    assert "method" not in params


def test_unknown_method_ids_are_refused_before_any_network_call(upstream):
    client = client_for(upstream)
    for method_id in ("edits.commit", "orders.refund", "users.patch",
                      "apps.list", "../../etc/passwd"):
        with pytest.raises(PolicyError):
            client.request(method_id, params={"packageName": PKG})
    assert upstream.requests == []


def test_commit_refusal_names_the_financial_exclusion(upstream):
    client = client_for(upstream)
    with pytest.raises(PolicyError) as exc:
        client.request("edits.commit", params={"packageName": PKG})
    assert "financial" in str(exc.value).lower()
    assert upstream.requests == []


@pytest.mark.parametrize("method_id", sorted(READ_METHODS))
def test_a_declared_read_can_never_be_sent_with_a_body(upstream, method_id):
    client = client_for(upstream)
    with pytest.raises(PolicyError):
        client.request(method_id, params={"packageName": PKG}, body={"x": 1})
    assert upstream.requests == []


@pytest.mark.parametrize("method_id", sorted(READ_METHODS))
def test_a_declared_read_has_no_media_slot(upstream, method_id):
    client = client_for(upstream)
    with pytest.raises(PolicyError):
        client.request(method_id, params={"packageName": PKG}, media=b"x")
    assert upstream.requests == []


def test_read_path_refuses_a_spec_that_is_not_get(monkeypatch, upstream):
    # Even if a spec were corrupted at runtime, the read path checks the verb.
    import play_unified.client as client_module

    bad = MethodSpec("edits.get", "DELETE", "applications/{packageName}/edits/{editId}",
                     "read", True)
    monkeypatch.setitem(client_module.METHOD_SPECS, "edits.get", bad)
    client = client_for(upstream)
    with pytest.raises(PolicyError):
        client.request("edits.get", params={"packageName": PKG, "editId": "e1"})
    assert upstream.requests == []


@pytest.mark.parametrize("bad_value", [
    "a/b", "a?b", "a#b", "a%b", "a\\b", "..", "a..b", "a b", "a:b",
])
def test_path_parameters_cannot_escape_their_segment(upstream, bad_value):
    client = client_for(upstream)
    with pytest.raises(LocalError):
        client.request("orders.get",
                       params={"packageName": PKG, "orderId": bad_value})
    assert upstream.requests == []


def test_form_factor_track_ids_are_the_only_colon_allowed(upstream):
    client = client_for(upstream)
    client.request("edits.tracks.update",
                   params={"packageName": PKG, "editId": "e1",
                           "track": "wear:production"}, body={"track": "wear:production"})
    assert upstream.last().path.endswith("/tracks/wear:production")
    with pytest.raises(LocalError):
        client.request("edits.tracks.update",
                       params={"packageName": PKG, "editId": "e1",
                               "track": "production:beta"}, body={})


def test_undeclared_query_parameters_are_refused(upstream):
    client = client_for(upstream)
    with pytest.raises(PolicyError):
        client.request("edits.insert",
                       params={"packageName": PKG, "changesNotSentForReview": "true"},
                       body={})
    assert upstream.requests == []


def test_read_query_parameters_must_be_plain_names(upstream):
    client = client_for(upstream)
    with pytest.raises(PolicyError):
        client.request("reviews.list",
                       params={"packageName": PKG, "x?y": "1", "a/b": "2"})
    assert upstream.requests == []


def test_writes_are_sent_once_even_on_a_5xx(upstream):
    client = client_for(upstream)
    upstream.overrides[("POST", "/edits")] = (503, {"error": {"status": "UNAVAILABLE"}})
    with pytest.raises(Exception):
        client.request("edits.insert", params={"packageName": PKG}, body={})
    assert len(upstream.writes()) == 1


def test_a_transport_failure_after_send_is_reported_as_unknown_outcome(upstream):
    class Exploding(httpx.BaseTransport):
        def handle_request(self, request):
            raise httpx.ConnectError("connection reset", request=request)

    settings = Settings(read_packages=frozenset({PKG}), write_packages=frozenset({PKG}), test_static_token="tok")
    client = GooglePlayClient(
        settings=settings,
        credentials=type("C", (), {"token": "tok", "valid": True})(),
        transport=Exploding(), api_root=upstream.base_url(),
    )
    with pytest.raises(WriteOutcomeUnknown) as exc:
        client.request("edits.insert", params={"packageName": PKG}, body={})
    assert "OUTCOME UNKNOWN" in str(exc.value)


def test_reads_retry_a_5xx_within_the_budget(upstream):
    client = client_for(upstream)
    upstream.overrides[("GET", "/reviews")] = (503, {"error": {"status": "UNAVAILABLE"}})
    with pytest.raises(Exception):
        client.request("reviews.list", params={"packageName": PKG})
    # 3 attempts, all GET: the read path is allowed to retry, a write is not.
    assert len(upstream.requests) == 3
    assert all(r.method == "GET" for r in upstream.requests)


def test_non_google_hosts_are_refused():
    settings = Settings(read_packages=frozenset({PKG}), write_packages=frozenset({PKG}))
    with pytest.raises(LocalError):
        GooglePlayClient(settings=settings, api_root="https://evil.example.com")
    with pytest.raises(LocalError):
        GooglePlayClient(settings=settings, api_root="http://androidpublisher.googleapis.com")


def test_every_discovery_verb_is_a_known_http_verb():
    assert set(DISCOVERY_METHOD_IDS.values()) <= {"GET", "POST", "PUT", "PATCH", "DELETE"}
