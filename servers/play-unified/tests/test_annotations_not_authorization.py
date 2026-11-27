"""Tool annotations are advisory metadata, and the source says so.

This test pins three things that would otherwise be easy to erode:

* annotations are built in exactly one place and never consulted for a decision;
* the server refuses to treat a read binding as a write or vice versa, whatever
  the annotation says;
* a read-only client filtering on ``readOnlyHint`` gets exactly the GET tools.
"""
from __future__ import annotations

import pytest

from mcp_harness import PKG
from seam import refusal

pytestmark = pytest.mark.anyio


async def test_annotation_of_a_read_does_not_let_it_write(sut, upstream):
    """A read tool's binding is a GET; its hint cannot be used to add behaviour."""
    from play_unified.client import METHOD_SPECS, GooglePlayClient
    from play_unified.errors import PolicyError
    from play_unified.settings import Settings

    client = GooglePlayClient(
        settings=Settings(read_packages=frozenset({PKG}),
                          write_packages=frozenset({PKG})),
        credentials=object())
    # The method a read tool is bound to is a GET, so it cannot carry a payload.
    assert METHOD_SPECS["orders.get"].verb == "GET"
    with pytest.raises(PolicyError):
        client.request("orders.get", params={"packageName": PKG, "orderId": "GPA.1"},
                       body={"state": "x"})


async def test_annotation_of_a_write_does_not_make_it_read_only(sut, upstream):
    """The write tools are not annotated read-only, and are writes regardless."""
    by_name = {t.name: t for t in await sut.list_tools()}
    assert by_name["play_listing_update"].annotations.read_only_hint is False
    await sut.call("play_edit_insert", {"package_name": PKG})
    await sut.call("play_listing_update", {
        "package_name": PKG, "edit_id": "edit-1", "language": "en-US",
        "title": "Example"})
    assert upstream.by_verb("PUT")


async def test_read_only_hint_selects_exactly_the_get_tools(sut):
    from play_unified.policy import READ_TOOL_METHODS
    from play_unified.client import METHOD_SPECS

    read_only = {t.name for t in await sut.list_tools()
                 if t.annotations.read_only_hint}
    assert read_only == set(READ_TOOL_METHODS) | {"play_describe_capability"}
    for tool in read_only - {"play_describe_capability"}:
        assert METHOD_SPECS[READ_TOOL_METHODS[tool]].verb == "GET"


async def test_no_tool_is_annotated_open_world_false_for_real_api_calls(sut):
    by_name = {t.name: t for t in await sut.list_tools()}
    for name, tool in by_name.items():
        if name == "play_describe_capability":
            assert tool.annotations.open_world_hint is False
        else:
            assert tool.annotations.open_world_hint is True, name


async def test_a_forbidden_argument_is_refused_whatever_the_annotation_says(upstream):
    """Refusal comes from the schema, not from a hint a client might ignore."""
    from mcp_harness import ServerUnderTest

    sut = ServerUnderTest(upstream)
    text = await refusal(sut, "list_reviews", {"package_name": PKG, "refund": True})
    assert "refund" in text
    assert upstream.requests == []
