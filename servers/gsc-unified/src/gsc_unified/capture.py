"""Opt-in request capture, for asserting request construction from inside the
server process.

The property-encoding and URL-scope requirements are properties of the request
the server builds, so the strongest possible test asserts on that request from
the process that built it — not on a request the test reconstructed separately.

Two variables, each gated on *its own half's* bases being loopback:

* ``GSC_TEST_CAPTURE_DIR`` — read requests (method, URL, body);
* ``GSC_WRITE_TEST_CAPTURE_DIR`` — write requests (method, URL only).

That split preserves each original server's gate exactly. The write gate in
particular does not accept "the read base happens to be loopback too": a write
request is only ever captured when the write base itself is a loopback
override. Neither records headers (which carry the bearer token) or responses.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any, Mapping

from . import endpoints

logger = logging.getLogger("gsc_unified.capture")

READ_CAPTURE_ENV = "GSC_TEST_CAPTURE_DIR"
WRITE_CAPTURE_ENV = "GSC_WRITE_TEST_CAPTURE_DIR"


def _capture_path(env_name: str, gate_ok: bool, gate_hint: str) -> Path | None:
    raw = os.environ.get(env_name)
    if not raw:
        return None
    if not gate_ok:
        logger.warning("ignoring %s: capture requires %s", env_name, gate_hint)
        return None
    directory = Path(raw)
    try:
        directory.mkdir(parents=True, exist_ok=True)
    except OSError:  # pragma: no cover - diagnostics must not affect results
        return None
    return directory / "requests.jsonl"


def _append(path: Path, record: Mapping[str, Any]) -> None:
    try:
        line = json.dumps(record, sort_keys=True)
        # O_APPEND keeps concurrent workers from interleaving partial lines.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, (line + "\n").encode("utf-8"))
        finally:
            os.close(fd)
    except Exception:  # pragma: no cover - diagnostics must not affect results
        logger.debug("capture write failed", exc_info=True)


def record_read(method: str, url: str, body: Mapping[str, Any] | None = None) -> None:
    """Append one read request record, synchronously.

    Synchronous on purpose: capture is a test seam, and a background writer
    would make "the server recorded what it built" racy against the assertion.
    """
    path = _capture_path(
        READ_CAPTURE_ENV,
        endpoints.read_bases_loopback(),
        "every read API base to point at loopback",
    )
    if path is None:
        return
    _append(path, {"method": method, "url": url, "body": body})


def record_write(method: str, url: str) -> None:
    """Append one write request record (method and URL only), synchronously."""
    path = _capture_path(
        WRITE_CAPTURE_ENV,
        endpoints.write_base_loopback(),
        "the write API base to point at loopback",
    )
    if path is None:
        return
    _append(path, {"method": method, "url": url})


__all__ = ["READ_CAPTURE_ENV", "WRITE_CAPTURE_ENV", "record_read", "record_write"]
