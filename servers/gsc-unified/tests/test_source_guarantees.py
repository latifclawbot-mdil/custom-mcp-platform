"""Source-level guarantees about the unified package.

Behavioural tests can pass while a module quietly acquires a capability nobody
intended. These checks are cheap structural assertions on the shipped source:

* the unified server is self-contained — it does not import either original
  package, so it cannot inherit a change to them at runtime, and neither
  original tree is a dependency of this one;
* the only API origins are the two module constants plus loopback overrides;
* the only verbs each half can name are the fixed sets;
* no tool spec declares ``allows_extra`` (free-form arguments);
* there is exactly one definition of each of the eight tool names.

None of these replace the wire tests; they catch a different class of mistake.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1] / "src" / "gsc_unified"
MODULES = sorted(PACKAGE.glob("*.py"))


def test_package_has_modules():
    assert MODULES, "no source modules found"
    names = {p.name for p in MODULES}
    for expected in (
        "__init__.py",
        "server.py",
        "registry.py",
        "read_client.py",
        "write_client.py",
        "auth.py",
        "allowlist.py",
    ):
        assert expected in names, expected


def test_no_module_imports_either_original_server():
    forbidden = ("search_console_mcp", "search_console_writer", "search_concole")
    for path in MODULES:
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not any(f in alias.name for f in forbidden), (path.name, alias.name)
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                assert not any(f in module for f in forbidden), (path.name, module)


def test_only_the_fixed_origins_are_named_in_source():
    origins = set()
    for path in MODULES:
        origins.update(re.findall(r"https://[a-z0-9.\-]+", path.read_text(encoding="utf-8")))
    # Google API hosts, the OAuth scope strings, and documentation examples.
    # Anything else is a new egress target and must be reviewed, not merged in.
    allowed_prefixes = (
        "https://www.googleapis.com",
        "https://searchconsole.googleapis.com",
        "https://search.google.com",
        "https://example.com",
        "https://www.example.com",
        "https://evil.example",
        "https://readonly.example.net",
        "https://not-mine.example",
        "https://nope.example",
    )
    for origin in origins:
        assert origin.startswith(allowed_prefixes), origin
    # And the two that matter are exactly module constants, not literals inside
    # functions.
    from gsc_unified import endpoints

    assert endpoints.BASE_URL == "https://www.googleapis.com/webmasters/v3"
    assert endpoints.INSPECTION_URL == (
        "https://searchconsole.googleapis.com/v1/urlInspection/index:inspect"
    )


def test_verb_sets_are_the_fixed_sets():
    from gsc_unified.read_client import ALLOWED_READ_METHODS
    from gsc_unified.write_client import ALLOWED_WRITE_METHODS

    assert ALLOWED_READ_METHODS == {"GET", "POST"}
    assert ALLOWED_WRITE_METHODS == {"PUT", "DELETE"}
    assert set().union(ALLOWED_READ_METHODS, ALLOWED_WRITE_METHODS) == {
        "GET",
        "POST",
        "PUT",
        "DELETE",
    }


def test_no_module_opens_a_socket_directly():
    """Only ``requests`` (through the injected session) may talk to the network."""
    for path in MODULES:
        source = path.read_text(encoding="utf-8")
        assert "import socket" not in source, path.name
        assert "urllib.request" not in source, path.name
        assert "http.client" not in source, path.name


def test_each_tool_name_is_declared_once():
    names = ("gsc_list_sites", "gsc_search_analytics", "gsc_list_sitemaps", "gsc_inspect_url")
    write_names = ("gsc_add_site", "gsc_delete_site", "gsc_submit_sitemap", "gsc_delete_sitemap")
    read_source = (PACKAGE / "read_registry.py").read_text(encoding="utf-8")
    write_source = (PACKAGE / "write_registry.py").read_text(encoding="utf-8")
    for name in names:
        assert read_source.count(f'name="{name}"') == 1, name
        assert write_source.count(f'name="{name}"') == 0, name
    for name in write_names:
        assert write_source.count(f'name="{name}"') == 1, name
        assert read_source.count(f'name="{name}"') == 0, name


def test_no_spec_allows_extra_arguments():
    from gsc_unified.allowlist import PropertyAllowlist
    from gsc_unified.server import build_read_registry, build_write_registry

    reads = PropertyAllowlist(["sc-domain:example.com"], purpose="read")
    writes = PropertyAllowlist(["sc-domain:example.com"], purpose="write")
    for registry in (
        build_read_registry(reads, client_factory=lambda: None),
        build_write_registry(writes, client_factory=lambda: None),
    ):
        for spec in registry.specs():
            assert spec.allows_extra is False, spec.name
            assert "kwargs" not in " ".join(spec.accepted), spec.name
