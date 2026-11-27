"""Fixtures: one loopback fake upstream and one real MCP server object per test."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mcp_harness import FakeUpstream, ServerUnderTest  # noqa: E402

pytestmark = pytest.mark.anyio


@pytest.fixture
def upstream():
    with FakeUpstream() as server:
        yield server


@pytest.fixture
def sut(upstream) -> ServerUnderTest:
    """Server with both gates OFF: the shipped default configuration."""
    return ServerUnderTest(upstream)


@pytest.fixture
def unlocked_sut(upstream) -> ServerUnderTest:
    """Server with both gates ON, for the gated operations themselves."""
    return ServerUnderTest(upstream, enable_release_gate=True,
                           enable_artifact_upload=True)


def pytest_configure(config):
    config.addinivalue_line("markers", "anyio: run under anyio")


@pytest.fixture
def anyio_backend():
    return "asyncio"
