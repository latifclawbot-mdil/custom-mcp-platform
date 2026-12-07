"""Shared fixtures. Self-contained: this file inserts the server's own ``src``
on ``sys.path`` so the suite passes under ``make test``, a bare pytest call and
the monorepo's own collection alike (the repo's root ``pythonpath`` predates
this package)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve()
SRC = HERE.parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


def pytest_configure(config: pytest.Config) -> None:
    """This server's tests are async by default, like its own package config.

    The monorepo's root ``pytest.ini`` does not set ``asyncio_mode`` (only the
    server's ``pyproject.toml`` does), and running the suite from the repo root
    would otherwise collect these async tests as un-run coroutines.
    """
    if not config.getoption("asyncio_mode", default=""):
        config.option.asyncio_mode = "auto"


@pytest.fixture(scope="session")
def fake_zitadel():
    from fake_zitadel import FakeZitadel

    fake = FakeZitadel(service_user_id="200000000000000001", key_id="123456789012345678")
    fake.start()
    try:
        yield fake
    finally:
        fake.stop()

