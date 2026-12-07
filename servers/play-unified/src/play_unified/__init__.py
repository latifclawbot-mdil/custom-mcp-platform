"""Google Play Console MCP server: reads and non-financial writes, one server.

This package merges the former read-only server (``play_console_mcp``) and the
non-financial writer (``play_console_writer``) into a single MCP server with
separate read and write package scopes, one credential and one tool namespace.

Design invariants, enforced in code and asserted in tests:

* **One explicit method registry.** ``client.METHOD_SPECS`` is the complete set
  of upstream methods this process can issue; every spec's verb is checked at
  import against ``policy.DISCOVERY_METHOD_IDS``. There is no generic "call any
  endpoint" tool, for reads or writes.
* **Reads are GET-only.** A read spec is only ever sent with GET; the read path
  refuses a body or media, and it retries only GETs.
* **Writes are single-shot.** No POST/PUT/PATCH/DELETE is retried; a transport
  failure after send raises ``WriteOutcomeUnknown`` rather than guessing.
* **No financial method.** :data:`policy.FINANCIAL_METHODS` is never allowlisted,
  never specified and never tooled: no price/tax setter, no refund, no purchase
  acknowledgement/consumption/cancellation, no activate/deactivate/archive of a
  purchase option, no ``users.*``/``grants.*``, no external-transaction
  bookkeeping.
* **Publishing is disabled, not gated.** ``edits.commit`` has no tool and no
  spec: the API cannot list what an edit has staged and an edit id is a shared
  handle, so a commit cannot be proven free of financial changes.
* **Fixed host and two package scopes.** Every call goes to
  ``https://androidpublisher.googleapis.com``. Package names are checked against
  two mandatory, fail-closed, independently configured allowlists: reads against
  ``PLAY_UNIFIED_READ_PACKAGES``, writes against ``PLAY_UNIFIED_WRITE_PACKAGES``.
  A read-only package is refused for a write before any credential or request.
"""
from __future__ import annotations

__version__ = "0.1.0"
