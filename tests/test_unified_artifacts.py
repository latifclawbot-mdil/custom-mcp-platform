"""Deployment artifact checks for candidate unified MCP servers.

These verify build inputs and entrypoints only. They do not claim that the
images build, the service is registered, or the gateway enforces permissions.
"""
from pathlib import Path
import re
import tomllib

import pytest

ROOT = Path(__file__).resolve().parents[1]

SPECS = (
    ("gsc-unified", "gsc_unified"),
    ("play-unified", "play_unified"),
    ("zitadel-ops", "zitadel_ops"),
)


@pytest.mark.parametrize("package,module", SPECS)
def test_dockerfile_uses_only_its_server_and_pinned_runtime(package, module):
    text = (ROOT / "deploy" / f"Dockerfile.{package}").read_text()
    assert re.search(r"^FROM python:3\.11\.15-slim-bookworm AS builder$", text, re.M)
    assert re.search(r"^FROM python:3\.11\.15-slim-bookworm AS runtime$", text, re.M)
    assert "-r /build/constraints.txt" in text
    assert f"COPY servers/{package} /build/servers/{package}" in text
    assert len(re.findall(r"^COPY servers/", text, re.M)) == 1
    assert f'ENTRYPOINT ["python", "-m", "{module}.http_main"]' in text
    assert "USER 10001:10001" in text
    assert not re.search(r"^COPY .*secret", text, re.M | re.I)


@pytest.mark.parametrize("package,module", SPECS)
def test_http_entrypoint_and_package_metadata_exist(package, module):
    package_dir = ROOT / "servers" / package
    metadata = tomllib.loads((package_dir / "pyproject.toml").read_text())
    assert metadata["project"]["requires-python"] == ">=3.11"
    assert "mcp==2.3.0" in metadata["project"]["dependencies"]
    assert (package_dir / "src" / module / "http_main.py").is_file()


def test_zitadel_constraints_include_approval_crypto():
    constraints = (ROOT / "deploy" / "constraints.txt").read_text()
    assert re.search(r"^cryptography==50\.0\.2$", constraints, re.M)
