"""Console entry point: ``gsc-unified`` / ``python -m gsc_unified``.

Startup is where the fail-closed default is enforced. If *either* allowlist is
missing the process exits non-zero with a one-line explanation rather than
starting a server that can read every property the read credential can see, or
mutate every property the write credential can reach.

Logging goes to stderr *only*. stdout is the MCP stdio channel: a single stray
print on stdout corrupts the protocol stream, so nothing here writes to it.
"""

from __future__ import annotations

import logging
import os
import sys

from .allowlist import PropertyAllowlist
from .errors import EmptyAllowlistError, NotConfiguredError

LOG_LEVEL_ENV = "GSC_LOG_LEVEL"
WRITE_LOG_LEVEL_ENV = "GSC_WRITE_LOG_LEVEL"

SERVER_NAME = "gsc-unified"


def _log_level(default: int = logging.WARNING) -> int:
    # The unified server accepts either original log variable; GSC_LOG_LEVEL wins.
    for name in (LOG_LEVEL_ENV, WRITE_LOG_LEVEL_ENV):
        raw = os.environ.get(name)
        if raw:
            return getattr(logging, raw.upper(), default)
    return default


def _configure_logging() -> None:
    logging.basicConfig(
        level=_log_level(),
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def read_both_allowlists() -> tuple[PropertyAllowlist, PropertyAllowlist]:
    """Resolve both allowlists, failing closed on whichever is missing.

    The error names the missing variable, and only that: a startup message that
    echoed the configured values could disclose the property inventory to a
    log reader.
    """
    reads = PropertyAllowlist.for_reads()
    writes = PropertyAllowlist.for_writes()
    return reads, writes


def main() -> None:
    _configure_logging()
    logger = logging.getLogger("gsc_unified")

    try:
        reads, writes = read_both_allowlists()
    except (EmptyAllowlistError, NotConfiguredError) as exc:
        # Deliberately terse and stderr-only: this message is for an operator
        # reading a service log, and it must not be mistaken for protocol output.
        print(f"{SERVER_NAME}: refusing to start: {exc.message}", file=sys.stderr)
        raise SystemExit(2) from None

    logger.info(
        "starting with %d readable and %d writable propert(y/ies)",
        len(reads),
        len(writes),
    )

    # Imported after configuration so an import-time error is reported the same
    # way as a configuration error.
    from .server import create_server

    server = create_server(read_allowlist=reads, write_allowlist=writes)
    server.run(transport="stdio")


if __name__ == "__main__":  # pragma: no cover
    main()
