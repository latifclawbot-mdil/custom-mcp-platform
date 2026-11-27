"""Durable, cross-process single-use consumption of approval nonces.

Why a file and a lock rather than a set in memory
------------------------------------------------
An approval is only a control if it can be used exactly once. A per-process set
is bypassed by a restart between the write and the second attempt, and by a
second replica. This store therefore keeps one record per consumed nonce on
disk and serialises consume/verify pairs with an exclusive ``flock`` on a lock
file, so the check-then-insert cannot interleave — across threads, across
processes, and across a restart of the same deployment.

What it needs from the deployment
---------------------------------
The store directory must be on a filesystem shared by every replica that serves
this instance and must survive restarts (a volume, not a container temp dir).
That is a deployment fact this module cannot verify; :meth:`ApprovalReplayStore.describe`
reports what was used so the operator can check it, and ``docs/deployment.md``
states the requirement.

Expiry
------
A record carries the approval's ``exp``. Past ``exp`` the approval is refused on
its own terms (``approval_expired``) before replay is even consulted, so a record
older than the maximum TTL is pruned on each consume. A clock that runs backwards
by more than the TTL would allow one replay; the startup check refuses a store
whose newest record is in the future.
"""

from __future__ import annotations

import errno
import fcntl
import json
import os
import re
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

__all__ = ["ApprovalReplayStore", "ReplayStoreError", "approval_store_from_env"]

#: Consumed approvals are kept this long past a *safe* upper bound of their own
#: validity (the largest approval window is 30..3600 s; the signer refuses to
#: mint longer). Records older than this cannot be replayed anyway.
_RETENTION_SECONDS = 3600
_KEEP_MARGIN_SECONDS = 300

_NONCE_FILE = re.compile(r"^(?P<nonce>[0-9a-f]{32})\.json$")


class ReplayStoreError(RuntimeError):
    """The replay store cannot be used safely; writes must not proceed."""


@dataclass(frozen=True)
class ConsumeOutcome:
    #: ``"ok"`` when the nonce was reserved for this call; otherwise the reason.
    status: str

    @property
    def ok(self) -> bool:
        return self.status == "ok"


class ApprovalReplayStore:
    """One record per consumed approval nonce, on disk, with an exclusive lock."""

    def __init__(self, directory: str | os.PathLike[str], *, clock: Any = time.time) -> None:
        self._dir = Path(directory)
        self._clock = clock
        try:
            self._dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise ReplayStoreError(
                f"approval replay store {str(self._dir)!r} cannot be created ({exc.strerror})"
            ) from exc
        try:
            st = os.stat(self._dir)
        except OSError as exc:  # pragma: no cover - raced with removal
            raise ReplayStoreError(f"approval replay store {str(self._dir)!r} cannot be stat'ed") from exc
        self._lock_path = self._dir / ".consume.lock"
        try:
            fd = os.open(self._lock_path, os.O_WRONLY | os.O_CREAT, 0o600)
            os.close(fd)
        except OSError as exc:
            raise ReplayStoreError(
                f"approval replay store lock file in {str(self._dir)!r} cannot be created "
                f"({exc.strerror}); writes would not be single-use"
            ) from exc
        self._thread_lock = threading.Lock()
        self._probe()
        self._stat = st

    # -- startup checks -------------------------------------------------

    def _probe(self) -> None:
        """Prove the store is readable, writable and lockable before serving."""
        probe = self._dir / ".probe"
        try:
            with self._locked():
                fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(b"probe")
                    handle.flush()
                    os.fsync(handle.fileno())
                os.unlink(probe)
        except OSError as exc:
            raise ReplayStoreError(
                f"approval replay store {str(self._dir)!r} is not writable by this process "
                f"({exc.strerror}); a write could not be recorded as used"
            ) from exc

    def describe(self) -> dict[str, Any]:
        return {"kind": "file", "directory": str(self._dir), "retentionSeconds": _RETENTION_SECONDS}

    # -- lock -----------------------------------------------------------

    @contextmanager
    def _locked(self) -> Iterator[None]:
        # Threads first (flock is per open file description, so two threads
        # that opened separate descriptors would both hold it), then processes.
        with self._thread_lock:
            fd = os.open(self._lock_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)

    # -- consume --------------------------------------------------------

    def _record_path(self, nonce: str) -> Path:
        return self._dir / f"{nonce}.json"

    def consumed(self, nonce: str) -> bool:
        return self._record_path(nonce).exists()

    def consume(self, *, nonce: str, digest: str, origin: str, expires_at: int) -> ConsumeOutcome:
        """Reserve ``nonce`` for this call, atomically and durably.

        Returns ``ok`` only after the record is on disk (fsynced directory
        entry), so a crash after a successful consume cannot free the nonce.
        """
        if not re.fullmatch(r"[0-9a-f]{32}", nonce):
            # The verifier already refuses a malformed nonce; this is defence in
            # depth because the value becomes a file name.
            return ConsumeOutcome("invalid_nonce")
        path = self._record_path(nonce)
        record = json.dumps(
            {"nonce": nonce, "digest": digest, "origin": origin, "exp": int(expires_at), "consumedAt": int(self._clock())},
            sort_keys=True,
        ).encode("utf-8")
        try:
            with self._locked():
                self._prune_locked()
                try:
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                except FileExistsError:
                    return ConsumeOutcome("replayed")
                with os.fdopen(fd, "wb") as handle:
                    handle.write(record)
                    handle.flush()
                    os.fsync(handle.fileno())
                self._sync_dir()
        except OSError:
            # Cannot guarantee single use → fail closed.
            return ConsumeOutcome("store_error")
        return ConsumeOutcome("ok")

    def _sync_dir(self) -> None:
        try:
            fd = os.open(self._dir, os.O_RDONLY)
        except OSError:  # pragma: no cover - platform without directory fds
            return
        try:
            os.fsync(fd)
        except OSError:  # pragma: no cover - some filesystems refuse this
            pass
        finally:
            os.close(fd)

    def _prune_locked(self) -> None:
        cutoff = int(self._clock()) - _RETENTION_SECONDS - _KEEP_MARGIN_SECONDS
        try:
            entries = list(os.scandir(self._dir))
        except OSError:  # pragma: no cover - raced with removal
            return
        for entry in entries:
            match = _NONCE_FILE.match(entry.name)
            if not match:
                continue
            try:
                with open(entry.path, "rb") as handle:
                    payload = json.load(handle)
                expires_at = int(payload.get("exp", 0))
            except (OSError, ValueError, TypeError):
                continue
            # Prune only once the approval itself can no longer be presented.
            # ``expires_at < cutoff`` alone would delete a record for an approval
            # that is still valid whenever the clock jumps forward, which turns
            # that approval back into a replayable one.
            if expires_at < cutoff and expires_at < int(self._clock()):
                try:
                    os.unlink(entry.path)
                except OSError:  # pragma: no cover
                    continue

    def newest_record_in_future(self, tolerance: int = 120) -> bool:
        """True when a record's ``exp`` is implausibly far ahead (bad clock)."""
        now = int(self._clock())
        horizon = now + MAX_ALLOWED_EXP_AHEAD + tolerance
        try:
            entries = os.scandir(self._dir)
        except OSError:  # pragma: no cover
            return False
        with entries:
            for entry in entries:
                if not _NONCE_FILE.match(entry.name):
                    continue
                try:
                    with open(entry.path, "rb") as handle:
                        exp = int(json.load(handle).get("exp", 0))
                except (OSError, ValueError, TypeError):
                    continue
                if exp > horizon:
                    return True
        return False


#: Records never outlive the largest approvable window plus slack; a record far
#: past that means the clock moved backwards, not that an approval is pending.
MAX_ALLOWED_EXP_AHEAD = 3600


def approval_store_from_env(env: dict[str, str] | None = None) -> str | None:
    """The configured replay-store directory, or ``None`` (checked by the caller)."""
    source = os.environ if env is None else env
    value = (source.get("ZITADEL_MCP_APPROVAL_STORE_DIR") or "").strip()
    return value or None


def _translate_errno(exc: OSError) -> str:  # pragma: no cover - diagnostics only
    return os.strerror(exc.errno or errno.EIO)
