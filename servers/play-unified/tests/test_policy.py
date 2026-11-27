"""The policy boundary as data: allowlists, verb table, buckets, discovery.

These tests read the shipped tables rather than exercising them, so a future
edit that adds a method, changes a verb, or lists a financial id fails here
before it can reach a tool.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from play_unified import policy
from play_unified.client import METHOD_SPECS
from play_unified.operations import READ_TOOL_SPECS, TOOL_BINDINGS, TOOL_SPECS

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "androidpublisher_v3_methods.json"


def _discovery() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))["methods"]


# ---------------------------------------------------------------------------
# Financial exclusion
# ---------------------------------------------------------------------------

def test_financial_methods_are_never_writable_readable_or_specified():
    overlap_write = policy.FINANCIAL_METHODS & policy.ALLOWED_WRITE_METHODS
    overlap_read = policy.FINANCIAL_METHODS & policy.READ_METHODS
    overlap_specs = policy.FINANCIAL_METHODS & set(METHOD_SPECS)
    overlap_tools = policy.FINANCIAL_METHODS & set(TOOL_BINDINGS.values())
    assert overlap_write == frozenset()
    assert overlap_read == frozenset()
    assert overlap_specs == frozenset()
    assert overlap_tools == frozenset()


@pytest.mark.parametrize("method_id", sorted(policy.FINANCIAL_METHODS))
def test_every_financial_method_is_refused_by_the_client(method_id):
    from play_unified.client import GooglePlayClient
    from play_unified.errors import PolicyError
    from play_unified.settings import Settings

    client = GooglePlayClient(
        settings=Settings(read_packages=frozenset({"com.example.app"}),
                          write_packages=frozenset({"com.example.app"})),
        credentials=object())
    with pytest.raises(PolicyError):
        client.request(method_id, params={"packageName": "com.example.app"})


def test_no_tool_name_suggests_a_financial_action():
    for tool_name in TOOL_BINDINGS:
        for word in ("refund", "price", "purchase_ack", "monetiz", "billing",
                     "grant", "order_refund", "tax", "consume", "cancel"):
            assert word not in tool_name, (tool_name, word)


def test_read_tools_may_read_financial_state_but_never_change_it():
    # Reading prices/orders/refunds is allowed; the GET verb table enforces that.
    for tool, method_id in policy.READ_TOOL_METHODS.items():
        assert policy.DISCOVERY_METHOD_IDS[method_id] == "GET", tool


# ---------------------------------------------------------------------------
# Verb table and registry agreement
# ---------------------------------------------------------------------------

def test_registry_matches_the_declared_verb_table_exactly():
    assert set(METHOD_SPECS) == set(policy.DISCOVERY_METHOD_IDS)
    for method_id, spec in METHOD_SPECS.items():
        assert spec.verb == policy.DISCOVERY_METHOD_IDS[method_id], method_id


def test_every_declared_read_is_a_get_and_every_get_is_a_declared_read():
    gets = {mid for mid, verb in policy.DISCOVERY_METHOD_IDS.items() if verb == "GET"}
    assert gets == policy.READ_METHODS


def test_commit_has_no_spec_and_is_disabled():
    assert "edits.commit" in policy.DISABLED_METHODS
    assert "edits.commit" not in METHOD_SPECS
    assert "edits.commit" in policy.EXCLUDED_METHODS
    assert policy.DISABLED_REASONS["edits.commit"]


def test_buckets_are_disjoint_and_cover_everything():
    allowed = policy.ALLOWED_WRITE_METHODS
    reads = policy.READ_METHODS
    excluded = policy.EXCLUDED_METHODS
    assert allowed & reads == frozenset()
    assert allowed & excluded == frozenset()
    assert reads & excluded == frozenset()
    # Every method this server can issue is in exactly one bucket. EXCLUDED also
    # names methods with no spec at all (out of scope, not merely unimplemented).
    assert set(policy.DISCOVERY_METHOD_IDS) <= allowed | reads | excluded


def test_gated_methods_are_allowlisted():
    assert (policy.RELEASE_GATE_METHODS | policy.ARTIFACT_UPLOAD_METHODS) <= policy.ALLOWED_WRITE_METHODS


def test_formerly_read_only_surface_is_preserved():
    # Every read tool the old read-only server exposed still exists, with the
    # same name and the same discovery method.
    expected = {
        "list_reviews": "reviews.list",
        "get_review": "reviews.get",
        "list_device_tier_configs": "applications.deviceTierConfigs.list",
        "get_device_tier_config": "applications.deviceTierConfigs.get",
        "list_in_app_products": "inappproducts.list",
        "get_in_app_product": "inappproducts.get",
        # The old server called these list endpoints through the *get* specs
        # (same path + list query params). The unified registry names them what
        # they are: the discovery document's .list entry. Same verb, same path.
        "list_subscriptions": "monetization.subscriptions.list",
        "get_subscription": "monetization.subscriptions.get",
        "list_one_time_products": "monetization.onetimeproducts.list",
        "get_one_time_product": "monetization.onetimeproducts.get",
        "list_subscription_offers": "monetization.subscriptions.basePlans.offers.list",
        "get_subscription_purchase_v2": "purchases.subscriptionsv2.get",
        "get_product_purchase": "purchases.products.get",
        "list_voided_purchases": "purchases.voidedpurchases.list",
        "get_order": "orders.get",
        "list_app_recoveries": "apprecovery.list",
    }
    for tool, method_id in expected.items():
        assert policy.READ_TOOL_METHODS[tool] == method_id
        assert tool in READ_TOOL_SPECS


def test_every_write_allowlisted_method_has_exactly_one_tool():
    tooled = [spec["method_id"] for spec in TOOL_SPECS.values()]
    assert sorted(tooled) == sorted(policy.ALLOWED_WRITE_METHODS)
    assert len(tooled) == len(set(tooled))


def test_every_read_tool_is_bound_to_a_read_method():
    assert set(READ_TOOL_SPECS) == set(policy.READ_TOOL_METHODS)
    for tool, method_id in TOOL_BINDINGS.items():
        if tool in READ_TOOL_SPECS:
            assert method_id in policy.READ_METHODS, tool
        else:
            assert method_id in policy.ALLOWED_WRITE_METHODS, tool


# ---------------------------------------------------------------------------
# Discovery document agreement
# ---------------------------------------------------------------------------

def test_every_registered_method_matches_the_discovery_document():
    methods = _discovery()
    missing = [mid for mid in METHOD_SPECS if mid not in methods]
    assert missing == [], f"not in the pinned discovery document: {missing}"
    for method_id, spec in METHOD_SPECS.items():
        entry = methods[method_id]
        assert spec.verb == entry["verb"], method_id
        assert "/androidpublisher/v3/" + spec.path_template == entry["path"], method_id


def test_no_excluded_or_disabled_method_is_reachable_via_a_read_tool():
    for method_id in policy.DISABLED_METHODS | policy.EXCLUDED_METHODS:
        assert method_id not in METHOD_SPECS
        assert method_id not in TOOL_BINDINGS.values()
