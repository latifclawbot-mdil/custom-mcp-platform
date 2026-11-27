"""Read parity with the former read-only server, and behaviour carry-over.

The merge must not lose a read. For every read tool the old server exposed, this
test drives the *same* arguments through the unified server and asserts the same
literal upstream verb, path and query. Any drift in path building, parameter
names or page-size clamping shows up here as a diff, not as a silent change.
"""
from __future__ import annotations

import pytest

from mcp_harness import PKG

pytestmark = pytest.mark.anyio

BASE = "/androidpublisher/v3/applications/com.example.app"

#: (tool, arguments, verb, path, expected query subset)
PARITY_CASES = [
    ("list_reviews", {"package_name": PKG},
     "GET", f"{BASE}/reviews", {"maxResults": "50"}),
    ("list_reviews", {"package_name": PKG, "max_results": 10, "page_token": "TOK",
                      "translation_language": "de-DE"},
     "GET", f"{BASE}/reviews",
     {"maxResults": "10", "token": "TOK", "translationLanguage": "de-DE"}),
    ("get_review", {"package_name": PKG, "review_id": "r-1"},
     "GET", f"{BASE}/reviews/r-1", {}),
    ("list_device_tier_configs", {"package_name": PKG},
     "GET", f"{BASE}/deviceTierConfigs", {"pageSize": "50"}),
    ("get_device_tier_config", {"package_name": PKG, "device_tier_config_id": 7},
     "GET", f"{BASE}/deviceTierConfigs/7", {}),
    ("list_in_app_products", {"package_name": PKG},
     "GET", f"{BASE}/inappproducts", {"maxResults": "50"}),
    ("list_in_app_products", {"package_name": PKG, "start_index": 3},
     "GET", f"{BASE}/inappproducts", {"startIndex": "3"}),
    ("get_in_app_product", {"package_name": PKG, "sku": "sku1"},
     "GET", f"{BASE}/inappproducts/sku1", {}),
    ("list_subscriptions", {"package_name": PKG},
     "GET", f"{BASE}/subscriptions", {"pageSize": "50", "showArchived": "false"}),
    ("list_subscriptions", {"package_name": PKG, "show_archived": True},
     "GET", f"{BASE}/subscriptions", {"showArchived": "true"}),
    ("get_subscription", {"package_name": PKG, "product_id": "sub1"},
     "GET", f"{BASE}/subscriptions/sub1", {}),
    ("list_one_time_products", {"package_name": PKG},
     "GET", f"{BASE}/oneTimeProducts", {"pageSize": "50"}),
    ("get_one_time_product", {"package_name": PKG, "product_id": "otp1"},
     "GET", f"{BASE}/oneTimeProducts/otp1", {}),
    ("list_subscription_offers",
     {"package_name": PKG, "product_id": "sub1", "base_plan_id": "bp1"},
     "GET", f"{BASE}/subscriptions/sub1/basePlans/bp1/offers", {"pageSize": "50"}),
    ("get_subscription_purchase_v2", {"package_name": PKG, "token": "tok-1"},
     "GET", f"{BASE}/purchases/subscriptionsv2/tokens/tok-1", {}),
    ("get_product_purchase",
     {"package_name": PKG, "product_id": "sku1", "token": "tok-1"},
     "GET", f"{BASE}/purchases/products/sku1/tokens/tok-1", {}),
    ("list_voided_purchases", {"package_name": PKG, "purchase_type": 0},
     "GET", f"{BASE}/purchases/voidedpurchases",
     {"maxResults": "50", "type": "0"}),
    ("list_voided_purchases",
     {"package_name": PKG, "start_time": "1000", "end_time": "2000"},
     "GET", f"{BASE}/purchases/voidedpurchases",
     {"startTime": "1000", "endTime": "2000"}),
    ("get_order", {"package_name": PKG, "order_id": "GPA.1"},
     "GET", f"{BASE}/orders/GPA.1", {}),
    ("list_app_recoveries", {"package_name": PKG, "version_code": 42},
     "GET", f"{BASE}/appRecoveries", {"versionCode": "42"}),
]


@pytest.mark.parametrize("tool,args,verb,path,query", PARITY_CASES,
                         ids=[f"{c[0]}-{i}" for i, c in enumerate(PARITY_CASES)])
async def test_read_matches_the_former_read_only_server(sut, upstream,
                                                       tool, args, verb, path, query):
    await sut.call(tool, args)
    request = upstream.requests[-1]
    assert request.method == verb
    assert request.path == path
    for key, value in query.items():
        assert request.query.get(key) == value, (key, request.query)


async def test_page_size_is_clamped_like_the_old_server(sut, upstream):
    await sut.call("list_reviews", {"package_name": PKG, "max_results": 10_000})
    assert upstream.last().query["maxResults"] == "50"  # server cap


async def test_read_parameters_are_validated_like_the_old_server(sut, upstream):
    from seam import refusal

    for tool, args in [
        ("get_review", {"package_name": PKG, "review_id": "../etc"}),
        ("get_in_app_product", {"package_name": PKG, "sku": "a/b"}),
        ("list_reviews", {"package_name": PKG, "page_token": "bad token"}),
        ("list_reviews", {"package_name": PKG, "max_results": 0}),
        ("get_device_tier_config", {"package_name": PKG,
                                    "device_tier_config_id": -1}),
    ]:
        await refusal(sut, tool, args)
    assert upstream.requests == []


async def test_every_parity_case_was_a_single_request(sut, upstream):
    for tool, args, *_rest in PARITY_CASES:
        upstream.reset()
        await sut.call(tool, args)
        assert len(upstream.requests) == 1, tool
