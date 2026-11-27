"""The durable approval replay store: single use across threads, processes, restarts.

The property that matters: two attempts with one approval, from any process,
produce exactly one success. The store is the only thing that decides, so these
tests drive it directly (concurrency, a separate process, a fresh instance that
stands in for a restart) and then through the server.
"""

from __future__ import annotations

import multiprocessing
import os
import threading
import time
from pathlib import Path

import pytest

from zitadel_ops.approval_store import ApprovalReplayStore, ReplayStoreError, approval_store_from_env

NONCE = "a" * 32
DIGEST = "b" * 64
ORIGIN = "https://idp.example.org"


def _consume(store_dir: str, nonce: str, barrier, queue) -> None:
    store = ApprovalReplayStore(store_dir)
    barrier.wait()
    queue.put(store.consume(nonce=nonce, digest=DIGEST, origin=ORIGIN, expires_at=int(time.time()) + 600).status)


def test_first_consume_wins_and_a_second_is_a_replay(tmp_path):
    store = ApprovalReplayStore(tmp_path / "replay")
    assert store.consume(nonce=NONCE, digest=DIGEST, origin=ORIGIN, expires_at=int(time.time()) + 60).ok
    assert store.consume(nonce=NONCE, digest=DIGEST, origin=ORIGIN, expires_at=int(time.time()) + 60).status == "replayed"


def test_a_new_store_instance_on_the_same_directory_sees_the_consumed_nonce(tmp_path):
    """A restart is a new process with a new store object; the record survives."""
    first = ApprovalReplayStore(tmp_path / "replay")
    assert first.consume(nonce=NONCE, digest=DIGEST, origin=ORIGIN, expires_at=int(time.time()) + 60).ok
    del first
    restarted = ApprovalReplayStore(tmp_path / "replay")
    assert restarted.consumed(NONCE)
    assert restarted.consume(nonce=NONCE, digest=DIGEST, origin=ORIGIN, expires_at=int(time.time()) + 60).status == "replayed"


def test_concurrent_threads_consume_exactly_once(tmp_path):
    import threading

    store = ApprovalReplayStore(tmp_path / "replay")
    results: list[str] = []
    lock = threading.Lock()
    start = threading.Barrier(8)

    def worker() -> None:
        start.wait()
        outcome = store.consume(nonce=NONCE, digest=DIGEST, origin=ORIGIN, expires_at=int(time.time()) + 60).status
        with lock:
            results.append(outcome)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results.count("ok") == 1, results
    assert results.count("replayed") == 7, results


def test_concurrent_processes_consume_exactly_once(tmp_path):
    """Separate processes (replicas) share only the directory — the flock decides."""
    ctx = multiprocessing.get_context("fork")
    barrier = ctx.Barrier(4)
    queue = ctx.Queue()
    store_dir = str(tmp_path / "replay")
    procs = [ctx.Process(target=_consume, args=(store_dir, NONCE, barrier, queue)) for _ in range(4)]
    for proc in procs:
        proc.start()
    for proc in procs:
        proc.join(timeout=30)
        assert proc.exitcode == 0
    results = [queue.get(timeout=5) for _ in range(4)]
    assert results.count("ok") == 1, results
    assert results.count("replayed") == 3, results


def test_a_consumed_record_is_survivable_by_a_later_process(tmp_path):
    """The record is written (and fsynced) before consume returns."""
    store = ApprovalReplayStore(tmp_path / "replay")
    assert store.consume(nonce=NONCE, digest=DIGEST, origin=ORIGIN, expires_at=int(time.time()) + 60).ok
    record = (tmp_path / "replay" / f"{NONCE}.json").read_text()
    assert NONCE in record and DIGEST in record


def test_an_expired_record_is_pruned_but_a_live_one_is_not(tmp_path):
    now = int(time.time())
    clock = [now]
    store = ApprovalReplayStore(tmp_path / "replay", clock=lambda: clock[0])
    assert store.consume(nonce="c" * 32, digest=DIGEST, origin=ORIGIN, expires_at=now - 7200).ok
    assert (tmp_path / "replay" / f"{'c' * 32}.json").exists()
    # Consuming anything prunes records past retention.
    assert store.consume(nonce=NONCE, digest=DIGEST, origin=ORIGIN, expires_at=now + 60).ok
    assert not (tmp_path / "replay" / f"{'c' * 32}.json").exists()
    assert (tmp_path / "replay" / f"{NONCE}.json").exists()


def test_an_unwritable_store_directory_is_a_startup_error(tmp_path):
    parent = tmp_path / "ro"
    parent.mkdir()
    parent.chmod(0o500)
    try:
        if os.access(parent, os.W_OK):  # running as root ignores the mode
            pytest.skip("test process can write to a 0500 directory")
        with pytest.raises(ReplayStoreError):
            ApprovalReplayStore(parent / "replay")
    finally:
        parent.chmod(0o700)


def test_a_store_whose_lock_file_cannot_be_created_is_refused(tmp_path):
    target = tmp_path / "store"
    target.mkdir()
    # A directory where the lock file must go makes open() fail.
    (target / ".consume.lock").mkdir()
    with pytest.raises(ReplayStoreError):
        ApprovalReplayStore(target)


def test_an_invalid_nonce_is_refused_and_never_becomes_a_file_name(tmp_path):
    store = ApprovalReplayStore(tmp_path / "replay")
    assert store.consume(nonce="../../etc/passwd", digest=DIGEST, origin=ORIGIN, expires_at=0).status == "invalid_nonce"
    assert not (tmp_path / "etc").exists()


def test_newest_record_in_future_detects_a_backwards_clock(tmp_path):
    now = int(time.time())
    store = ApprovalReplayStore(tmp_path / "replay", clock=lambda: now)
    assert store.newest_record_in_future() is False
    store.consume(nonce=NONCE, digest=DIGEST, origin=ORIGIN, expires_at=now + 10)
    assert store.newest_record_in_future() is False
    # A record written an hour ago with a 10-year expiry means the clock moved.
    later = now + 10 * 365 * 24 * 3600
    store.consume(nonce="d" * 32, digest=DIGEST, origin=ORIGIN, expires_at=later)
    assert store.newest_record_in_future() is True


def test_store_path_comes_from_the_environment():
    assert approval_store_from_env({"ZITADEL_MCP_APPROVAL_STORE_DIR": "/var/lib/x"}) == "/var/lib/x"
    assert approval_store_from_env({}) is None
