"""Loopback-only base resolution for the read and write API endpoints.

The fixed origins are module constants and are *never* assembled from input.
The only thing that can change them is an explicit test override, and only when
the override resolves to a loopback host — so a stray or inherited value cannot
redirect an authenticated request (read or write) at a remote host.

Both halves rely on a single predicate, :func:`all_bases_loopback`, to gate every
test seam (static token, capture). It is deliberately strict: the static token
and the request capture are only safe when *nothing* can leave the machine.
"""

from __future__ import annotations

import logging
import os
from urllib.parse import urlsplit

logger = logging.getLogger("gsc_unified.endpoints")

#: Fixed API origins. No caller-influenced component can reach a host.
BASE_URL = "https://www.googleapis.com/webmasters/v3"
INSPECTION_URL = "https://searchconsole.googleapis.com/v1/urlInspection/index:inspect"

#: Test-only overrides. Read half.
READ_BASE_OVERRIDE_ENV = "GSC_API_BASE_OVERRIDE"
INSPECTION_OVERRIDE_ENV = "GSC_INSPECTION_BASE_OVERRIDE"
#: Test-only override. Write half.
WRITE_BASE_OVERRIDE_ENV = "GSC_WRITE_API_BASE_OVERRIDE"

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

_ABSOLUTE_SCHEMES = ("http", "https")


def _resolve(default: str, env_name: str) -> str:
    """Resolve an API base, honouring a loopback-only test override."""
    raw = os.environ.get(env_name)
    if not raw:
        return default
    parts = urlsplit(raw)
    if parts.scheme not in _ABSOLUTE_SCHEMES or (parts.hostname or "") not in LOOPBACK_HOSTS:
        logger.warning("ignoring %s: override must point at a loopback host", env_name)
        return default
    return raw.rstrip("/")


def is_loopback_base(raw: str) -> bool:
    parts = urlsplit(raw)
    if parts.scheme not in _ABSOLUTE_SCHEMES:
        return False
    return (parts.hostname or "") in LOOPBACK_HOSTS


def read_base() -> str:
    """The webmasters v3 base the read client uses (loopback override aware)."""
    return _resolve(BASE_URL, READ_BASE_OVERRIDE_ENV)


def inspection_base() -> str:
    """The URL-inspection endpoint the read client uses (override aware)."""
    return _resolve(INSPECTION_URL, INSPECTION_OVERRIDE_ENV)


def write_base() -> str:
    """The webmasters v3 base the write client uses (loopback override aware)."""
    return _resolve(BASE_URL, WRITE_BASE_OVERRIDE_ENV)


def all_bases_loopback() -> bool:
    """Whether *every* API base resolves to a loopback host.

    A single un-overridden base (the write base, or the inspection endpoint)
    still points at Google, so the test seams gate on all three.
    """
    return (
        read_base() != BASE_URL
        and inspection_base() != INSPECTION_URL
        and write_base() != BASE_URL
    )


def read_bases_loopback() -> bool:
    """Whether both bases the read client uses are overridden to loopback."""
    return read_base() != BASE_URL and inspection_base() != INSPECTION_URL


def write_base_loopback() -> bool:
    """Whether the write base is overridden to loopback."""
    return write_base() != BASE_URL


__all__ = [
    "BASE_URL",
    "INSPECTION_URL",
    "INSPECTION_OVERRIDE_ENV",
    "LOOPBACK_HOSTS",
    "READ_BASE_OVERRIDE_ENV",
    "WRITE_BASE_OVERRIDE_ENV",
    "all_bases_loopback",
    "inspection_base",
    "is_loopback_base",
    "read_base",
    "read_bases_loopback",
    "write_base",
]
