"""Delivery blockers found in independent review, pinned at unit level.

Each defect is stated as the property that must hold, not as the implementation
that provides it.

**M1 — a crash between the put and the temp unlink.** A ``SIGKILL`` there leaves
a stale ``.<basename>-<32 hex>.secret.tmp`` hard-linked to the target. The
target already holds the secret (nothing is lost), and the stale name must be
reaped on the next delivery **without following it**: a symlink, a directory, a
device, a foreign-owner file or a hard-linked name is never unlinked — only a
regular file of ours with one link, or with its second link being the target.
That leftover link is *evidence*, never permission: a call without ``replace``
is refused exactly like any other occupied destination.

**H1 — a directory-fsync failure after the put.** The destination provably holds
the new secret; the error must say so (``committed=True``), must not advise a
blind retry and must not advise rotating a credential it did not lose. The
tool-level (``secret_delivery_failed``) half of the same property is pinned in
``test_secret_delivery_http.py`` and ``test_secret_returning_operations.py``.

**B1 — a stray temp must never authorise a provider call.** A temp name left by
a crash *before* the put (a single link, not the target's inode), or by a failed
cleanup, proves nothing about the destination. It must be reaped as a stale
file, and the occupied destination must be refused as ``destination_exists``
before the provider is asked — otherwise the provider rotates a working
credential and the new one is then dropped by the content check.

**B1b — even a *genuine* witness must not authorise a provider call.** The
genuine M1 state (a temp name that really is the target's inode) used to let the
call through on the assumption that the provider would repeat the value. It may
not: the provider can rotate, and this server cannot tell which it will do. An
occupied destination is therefore refused with ``destination_exists`` whatever
the bytes are, the refusal reports the witness as evidence, and only an explicit
``replace: true`` issues. Pinned over the real MCP HTTP transport, with the fake
provider's own request count as the counter, for both ``AddSecret`` and
``GenerateClientSecret`` (``test_secret_delivery_witness_http.py``).

**B2 — the reap must never remove another destination's live file.** A temp name
embeds the destination's basename, so a configuration where one destination's
file name could be another's temp name is refused at parse time; and a reap
protects every configured destination's file name regardless.

**Configuration** — a named destination inside the legacy sink directory, and a
destination basename too long for the temporary name, are both refused before
the provider is ever called.
"""

from __future__ import annotations

import errno
import fcntl
import os
from pathlib import Path

import pytest

from zitadel_ops import secret_delivery as sd
from zitadel_ops.delivery import DeliveryConfigError, resolve_target
from zitadel_ops.errors import SecretDeliveryError
from zitadel_ops.secret_delivery import (
    MAX_BASENAME_BYTES,
    DestinationSpec,
    SecretDeliverySeam,
    parse_destinations,
    read_destination_bytes,
)
from zitadel_ops.secret_sink import SecretSink
from zitadel_ops.settings import ZitadelSettings

SECRET = "m2m-client-secret-0123456789abcdef"
TOKEN = "0123456789abcdef0123456789abcdef"


def _dir(tmp_path: Path, name: str = "dest") -> Path:
    directory = tmp_path / name
    directory.mkdir(mode=0o700, exist_ok=True)
    directory.chmod(0o700)
    return directory


def _temps(directory: Path) -> list[str]:
    return sorted(
        p.name for p in directory.iterdir() if p.name.endswith(sd._TEMP_SUFFIX)
    )


def _temp_name(target: Path, token: str = TOKEN) -> str:
    return sd._temp_basename(target.name, token)


def _settings(**kwargs) -> ZitadelSettings:
    return ZitadelSettings(base_url="https://idp.example.org", user_id="200000000000000001", **kwargs)


# -- M1: stale temp after a crash between put and unlink ---------------------


def _simulate_crash_after_put(directory: Path, target: Path) -> str:
    """Reproduce the exact on-disk state of a SIGKILL between link and unlink.

    ``os.link`` puts the temp inode at the target; the process dies before
    ``os.unlink(temp)``. The observable state is: the target holds the secret
    and a temp name is a second hard link to the same inode.
    """
    temp = directory / _temp_name(target)
    temp.write_bytes(SECRET.encode())
    temp.chmod(0o600)
    os.link(temp, target)
    assert target.stat().st_ino == temp.stat().st_ino
    return temp.name


def test_a_crash_after_the_put_loses_nothing_and_the_next_delivery_refuses(tmp_path):
    """The SIGKILL lost no secret, and the next delivery refuses to issue again."""
    directory = _dir(tmp_path)
    target = directory / "app-client.secret"
    stale = _simulate_crash_after_put(directory, target)
    assert target.read_text() == SECRET, "the SIGKILL lost no secret: the target already holds it"

    seam = SecretDeliverySeam.load(f"app={target}")
    # The target's link count was 2 (target + stale temp); load() reaps the
    # witness and the file is then an ordinary occupied destination.
    with pytest.raises(SecretDeliveryError) as caught:
        seam.deliver(destination="app", value=SECRET)

    assert "already holds a credential" in str(caught.value)
    assert target.read_text() == SECRET
    assert stale not in _temps(directory), "the stale temp was reaped"
    assert target.stat().st_nlink == 1, "the hard link from the crash is gone"

    # replace=true is the only way to write again, and it does rotate the bytes.
    result = seam.deliver(destination="app", value=SECRET, replace=True)
    assert result["outcome"] == "delivered"
    assert target.read_text() == SECRET


def test_a_crash_left_temp_is_reaped_on_a_brand_new_delivery_too(tmp_path):
    """The reap also runs on a *fresh* process whose seam saw no crash itself."""
    directory = _dir(tmp_path)
    target = directory / "app-client.secret"
    stale = _simulate_crash_after_put(directory, target)
    assert stale in _temps(directory)

    # A new process: nothing in memory knows about the stale name.
    seam = SecretDeliverySeam(destinations={"app": DestinationSpec(name="app", path=str(target))})
    removed = seam.reap_stale_temps()
    assert removed == [stale]
    assert _temps(directory) == []
    assert target.read_text() == SECRET


def test_the_reap_never_follows_a_planted_symlink(tmp_path):
    """A hostile temp *name* that is a symlink to a real file is not unlinked."""
    directory = _dir(tmp_path)
    target = directory / "app-client.secret"
    victim = tmp_path / "victim-important.txt"
    victim.write_text("do-not-delete")
    planted = directory / sd._temp_basename(target.name, "a" * 32)
    planted.symlink_to(victim)

    seam = SecretDeliverySeam.load(f"app={target}")
    seam.reap_stale_temps()

    assert victim.exists() and victim.read_text() == "do-not-delete"
    assert planted.exists(), "the symlink name is left in place (never followed, never removed)"


def test_legacy_and_foreign_names_are_classified_by_exact_shape(tmp_path):
    directory = _dir(tmp_path)
    target = directory / "app-client.secret"
    shared = tmp_path / "shared.bin"
    shared.write_text("someone-else's-data")
    hard = directory / sd._temp_basename(target.name, "b" * 32)
    os.link(shared, hard)
    fifo = directory / sd._temp_basename(target.name, "c" * 32)
    os.mkfifo(fifo)
    inner = directory / sd._temp_basename(target.name, "d" * 32)
    inner.mkdir()
    ours = directory / sd._temp_basename(target.name, "e" * 32)
    ours.write_text("ours")
    ours.chmod(0o600)
    # A name of *another* destination's shape, and a name that merely resembles
    # a temp name (uppercase token / wrong length): neither is this destination's.
    unrelated = directory / sd._temp_basename("other.secret", "f" * 32)
    unrelated.write_text("not this destination")
    lookalike = directory / f".{target.name}-0123456789ABCDEF0123456789ABCDEF.secret.tmp"
    lookalike.write_text("uppercase token is not our shape")
    wrong_length = directory / f".{target.name}-0123456789abcdef.secret.tmp"
    wrong_length.write_text("16 hex is the OLD shape")

    # ``reap_stale_temps`` itself (not ``load``, which reaps first): drive it
    # directly so the result lists exactly what this call removed.
    seam = SecretDeliverySeam(destinations={"app": DestinationSpec(name="app", path=str(target))})
    removed = seam.reap_stale_temps()

    assert removed == [ours.name]
    assert not ours.exists()
    assert shared.read_text() == "someone-else's-data", "the hard-linked source is intact"
    assert hard.exists() and fifo.exists() and inner.is_dir()
    assert unrelated.exists(), "a temp name for another destination is not touched"
    assert lookalike.exists(), "a name with an invalid token is not ours"
    # The old release's shape IS recognised (an upgrade can recover it) but this
    # one is a single link to no destination, so it is not ours to remove.
    assert wrong_length.exists()


def test_a_delivery_still_succeeds_when_a_planted_symlink_sits_in_the_directory(tmp_path):
    """The hostile entry is ignored, never used: the delivery completes."""
    directory = _dir(tmp_path)
    target = directory / "app-client.secret"
    victim = tmp_path / "victim.txt"
    victim.write_text("untouched")
    (directory / sd._temp_basename(target.name, "9" * 32)).symlink_to(victim)

    seam = SecretDeliverySeam.load(f"app={target}")
    result = seam.deliver(destination="app", value=SECRET)

    assert result["outcome"] == "delivered"
    assert target.read_text() == SECRET
    assert victim.read_text() == "untouched"


# -- H1: post-commit directory-fsync failure ---------------------------------


def _fault_at(step: str, code: int = errno.ENOSPC):
    def fault(point: str, _name: str) -> None:
        if point == step:
            raise OSError(code, os.strerror(code))

    return fault


def test_a_directory_fsync_failure_reports_a_committed_secret_without_advice_to_retry(tmp_path):
    directory = _dir(tmp_path)
    target = directory / "app-client.secret"
    seam = SecretDeliverySeam(
        destinations={"app": DestinationSpec(name="app", path=str(target))},
        fault=_fault_at("fsync-dir"),
    )

    with pytest.raises(SecretDeliveryError) as caught:
        seam.deliver(destination="app", value=SECRET)

    error = caught.value
    assert error.committed is True
    assert error.effect_possible is True
    assert target.read_text() == SECRET, "the destination holds the secret"
    text = str(error)
    for phrase in ("now holds the new secret", "Do not issue another credential"):
        assert phrase in text
    for phrase in ("retry", "rotate", "revoke", "issue a new"):
        assert phrase not in text.lower(), f"the message must not advise {phrase!r}"
    assert SECRET not in text


def test_the_same_failure_for_a_replacement_is_also_committed(tmp_path):
    directory = _dir(tmp_path)
    target = directory / "app-client.secret"
    target.write_text("previous")
    target.chmod(0o600)
    seam = SecretDeliverySeam(
        destinations={"app": DestinationSpec(name="app", path=str(target))},
        fault=_fault_at("fsync-dir"),
    )

    with pytest.raises(SecretDeliveryError) as caught:
        seam.deliver(destination="app", value=SECRET, replace=True)

    assert caught.value.committed is True
    assert target.read_text() == SECRET


def test_a_failure_before_the_put_is_not_committed(tmp_path):
    directory = _dir(tmp_path)
    target = directory / "app-client.secret"
    seam = SecretDeliverySeam(
        destinations={"app": DestinationSpec(name="app", path=str(target))},
        fault=_fault_at("fsync"),
    )

    with pytest.raises(SecretDeliveryError) as caught:
        seam.deliver(destination="app", value=SECRET)

    assert caught.value.committed is False
    assert caught.value.effect_possible is False
    assert not target.exists()
    assert _temps(directory) == []


def test_the_post_put_unlink_failure_is_reported_as_committed_not_lost(tmp_path, monkeypatch):
    """A crash-adjacent failure of the *unlink* must not read as a lost secret."""
    directory = _dir(tmp_path)
    target = directory / "app-client.secret"
    real_unlink = os.unlink

    def failing_unlink(path, *, dir_fd=None):
        raise OSError(errno.EIO, os.strerror(errno.EIO))

    seam = SecretDeliverySeam(destinations={"app": DestinationSpec(name="app", path=str(target))})
    monkeypatch.setattr(os, "unlink", failing_unlink)
    try:
        with pytest.raises(SecretDeliveryError) as caught:
            seam.deliver(destination="app", value=SECRET)
    finally:
        monkeypatch.setattr(os, "unlink", real_unlink)

    assert caught.value.committed is True
    assert "now holds the new secret" in str(caught.value)
    assert target.read_text() == SECRET
    assert SECRET not in str(caught.value)
    # The stale name is still there (the unlink failed). The next call reaps
    # the leftover link (it is proven to be the target's own inode) and then
    # refuses — it does not issue, and it does not rewrite the file.
    assert len(_temps(directory)) == 1
    with pytest.raises(SecretDeliveryError) as refused:
        seam.deliver(destination="app", value=SECRET)
    assert "already holds a credential" in str(refused.value)
    assert _temps(directory) == [], "the stale link is reaped by the next call"
    assert target.read_text() == SECRET, "and the credential itself is untouched"
    assert target.stat().st_nlink == 1


def test_an_unexpected_seam_exception_says_maybe_and_names_the_path(tmp_path):
    """An exception whose step is unknown is reported honestly, with no value."""
    directory = _dir(tmp_path)
    target = directory / "app-client.secret"
    seam = SecretDeliverySeam(
        destinations={"app": DestinationSpec(name="app", path=str(target))},
        fault=lambda point, name: (_ for _ in ()).throw(RuntimeError(f"boom {SECRET}")),
    )
    target_obj = resolve_target(_settings(secret_destinations=seam), "app")

    with pytest.raises(SecretDeliveryError) as caught:
        target_obj.store(label="x", value=SECRET, replace=False)

    error = caught.value
    assert error.committed is False
    assert error.effect_possible is True
    assert str(target) in str(error), "the operator is told exactly which file to inspect"
    assert "may or may not" in str(error)
    assert SECRET not in str(error)
    assert "RuntimeError" in str(error)


# -- configuration refused before the provider is called ---------------------


def test_a_destination_inside_the_sink_directory_is_refused(tmp_path):
    sink_dir = _dir(tmp_path, "sink")
    seam = SecretDeliverySeam.load(f"spool={sink_dir / 'named.secret'}")
    settings = _settings(secret_sink=SecretSink.load(str(sink_dir)), secret_destinations=seam)

    with pytest.raises(DeliveryConfigError) as caught:
        resolve_target(settings, None)
    assert caught.value.code == "destination_inside_sink"
    assert "spool" in str(caught.value)


def test_a_destination_in_a_sibling_directory_is_allowed(tmp_path):
    sink_dir = _dir(tmp_path, "sink")
    consumer_dir = _dir(tmp_path, "consumer")
    seam = SecretDeliverySeam.load(f"app={consumer_dir / 'app.secret'}")
    settings = _settings(secret_sink=SecretSink.load(str(sink_dir)), secret_destinations=seam)

    assert resolve_target(settings, None).name == "app"


def test_a_destination_basename_too_long_is_refused_at_parse_time(tmp_path):
    directory = _dir(tmp_path)
    too_long = "a" * (MAX_BASENAME_BYTES + 1)
    with pytest.raises(SecretDeliveryError) as caught:
        parse_destinations(f"app={directory / too_long}")
    assert "longer" in str(caught.value)
    assert MAX_BASENAME_BYTES.__str__() in str(caught.value)


def test_a_basename_at_the_limit_is_accepted(tmp_path):
    directory = _dir(tmp_path)
    at_limit = "a" * (MAX_BASENAME_BYTES - len(".secret"))
    (name,) = parse_destinations(f"app={directory / at_limit}")
    assert name.name == "app"


def test_a_max_length_basename_delivers_without_a_name_error(tmp_path):
    """The temp name (basename + ~60 bytes) must still fit NAME_MAX."""
    directory = _dir(tmp_path)
    at_limit = "a" * (MAX_BASENAME_BYTES - len(".secret"))
    seam = SecretDeliverySeam.load(f"app={directory / at_limit}")
    result = seam.deliver(destination="app", value=SECRET)
    assert result["outcome"] == "delivered"
    assert _temps(directory) == []


def test_a_restart_after_an_interrupted_commit_recovers_the_destination(tmp_path, monkeypatch):
    """A crash *after* the atomic put but *before* the temp unlink, recovered by a
    process restart that loads its configuration from the environment.

    ``load_settings`` builds the seam with ``SecretDeliverySeam.load``, which
    reaps the stale witness at startup; the consumer's file (holding the secret)
    is left intact and its link count returns to one. The important property is
    that starting up after such a crash neither fails nor loses or rewrites the
    credential.
    """
    from zitadel_ops import secret_delivery as sd

    directory = _dir(tmp_path)
    target = directory / "app-client.secret"
    monkeypatch.setenv(sd.ENV_SECRET_DESTINATIONS, f"app={target}")
    seed = SecretDeliverySeam.load(f"app={target}")
    seed.deliver(destination="app", value=SECRET)

    # The crash window: the temp name outlives the process that linked it.
    temp = directory / sd._temp_basename(target.name, "0f" * 16)
    os.link(target, temp)
    assert target.stat().st_nlink == 2

    # "Restart": build the seam from the environment exactly as
    # ``load_settings`` does.
    restarted = SecretDeliverySeam.load(os.environ[sd.ENV_SECRET_DESTINATIONS])

    assert target.read_text() == SECRET
    assert target.stat().st_nlink == 1
    assert not temp.exists()
    assert restarted.names() == ["app"]


def test_a_restart_does_not_rewrite_a_consumer_credential(tmp_path, monkeypatch):
    """The startup reap must not touch the target itself, whatever its content."""
    from zitadel_ops import secret_delivery as sd

    directory = _dir(tmp_path)
    target = directory / "app-client.secret"
    target.write_text("the-consumer's-own-credential")
    target.chmod(0o600)
    before = target.stat()

    monkeypatch.setenv(sd.ENV_SECRET_DESTINATIONS, f"app={target}")
    SecretDeliverySeam.load(os.environ[sd.ENV_SECRET_DESTINATIONS])

    after = target.stat()
    assert target.read_text() == "the-consumer's-own-credential"
    assert (before.st_ino, before.st_mtime_ns) == (after.st_ino, after.st_mtime_ns)


# -- B1: a stray temp never authorises a provider call -----------------------


def _occupied(tmp_path: Path) -> tuple[SecretDeliverySeam, Path]:
    directory = _dir(tmp_path)
    target = directory / "consumer.secret"
    target.write_text("the-credential-the-consumer-uses-today")
    target.chmod(0o600)
    seam = SecretDeliverySeam(
        destinations={"consumer": DestinationSpec(name="consumer", path=str(target))}
    )
    return seam, target


def test_a_stray_single_link_temp_does_not_make_an_occupied_destination_recoverable(tmp_path):
    """The B1 blocker: a stray temp proves nothing and authorises nothing.

    The stray is exactly what a crash *between* ``_write_temp`` and ``_commit``
    leaves (a single link, its own inode), and what a failed ``_unlink_quietly``
    in the pre-commit error path leaves.
    """
    seam, target = _occupied(tmp_path)
    stray = target.parent / sd._temp_basename(target.name, "c" * 32)
    stray.write_text("a-secret-that-never-got-committed")
    stray.chmod(0o600)
    assert target.stat().st_nlink == 1 and stray.stat().st_nlink == 1

    delivery = resolve_target(_settings(secret_destinations=seam), "consumer")
    with pytest.raises(DeliveryConfigError) as caught:
        delivery.preflight(replace=False)

    assert caught.value.code == "destination_exists"
    assert "already holds a file" in str(caught.value)
    assert "no credential was issued" in str(caught.value)
    # A stray is not a witness, so the refusal must not claim one.
    assert "hard-linked to the temporary name" not in str(caught.value)
    assert delivery.recovery_witness() is None
    assert target.read_text() == "the-credential-the-consumer-uses-today"


def test_a_stray_temp_for_a_different_inode_is_not_a_witness_even_with_two_links(tmp_path):
    """Two links are not enough: the link must be to *the target's* inode."""
    seam, target = _occupied(tmp_path)
    other = target.parent / sd._temp_basename(target.name, "d" * 32)
    other.write_text("unrelated bytes")
    other.chmod(0o600)
    alias = target.parent / sd._temp_basename(target.name, "e" * 32)
    os.link(other, alias)  # two temp names, two links, neither is the target
    assert other.stat().st_nlink == 2 and target.stat().st_nlink == 1

    delivery = resolve_target(_settings(secret_destinations=seam), "consumer")
    assert delivery.recovery_witness() is None
    with pytest.raises(DeliveryConfigError) as caught:
        delivery.preflight(replace=False)
    assert caught.value.code == "destination_exists"


def test_a_second_link_outside_the_directory_is_not_a_witness(tmp_path):
    """A hard link elsewhere on the filesystem is not this seam's temp name."""
    seam, target = _occupied(tmp_path)
    outside = tmp_path / "elsewhere.bin"
    os.link(target, outside)
    assert target.stat().st_nlink == 2

    delivery = resolve_target(_settings(secret_destinations=seam), "consumer")
    assert delivery.recovery_witness() is None
    with pytest.raises(DeliveryConfigError) as caught:
        delivery.preflight(replace=False)
    # Refused either way, and never as a recovery: no provider call is made.
    assert caught.value.code in ("destination_exists", "destination_unavailable")
    assert "consumer.secret" in str(caught.value)
    assert "hard-linked to the temporary name" not in str(caught.value)


def test_the_genuine_witness_is_reported_but_still_refused(tmp_path):
    """The M1 state is evidence for the refusal, never permission to issue.

    Even when a temp name *is* the target's inode (so the file very likely
    holds the credential the interrupted delivery wrote), a call without
    ``replace`` must not reach the provider: this server cannot know whether
    asking again repeats the value or invalidates it.
    """
    seam, target = _occupied(tmp_path)
    witness = target.parent / sd._temp_basename(target.name, "f" * 32)
    os.link(target, witness)
    assert target.stat().st_nlink == 2

    delivery = resolve_target(_settings(secret_destinations=seam), "consumer")
    assert delivery.recovery_witness() == witness.name
    with pytest.raises(DeliveryConfigError) as caught:
        delivery.preflight(replace=False)

    message = str(caught.value)
    assert caught.value.code == "destination_exists"
    assert "hard-linked to the temporary name" in message
    assert witness.name in message
    assert "very likely already holds the credential" in message
    assert "no credential was issued" in message
    assert "replace=true" in message

    # Explicitly replacing is the only path that may proceed, and the target is
    # readable through its own leftover link (the read accepts a proven witness).
    assert read_destination_bytes(seam.destinations["consumer"]) == (
        b"the-credential-the-consumer-uses-today"
    )
    preview = delivery.preflight(replace=True)
    assert preview["existing"] is True


def test_a_stray_temp_is_reaped_without_touching_the_destination(tmp_path):
    """The stray is cleaned up; the consumer's credential is not."""
    seam, target = _occupied(tmp_path)
    stray = target.parent / sd._temp_basename(target.name, "a1" * 16)
    stray.write_text("partial")
    stray.chmod(0o600)
    before = target.stat()

    removed = seam.reap_stale_temps()

    assert removed == [stray.name]
    assert not stray.exists()
    after = target.stat()
    assert (before.st_ino, before.st_mtime_ns) == (after.st_ino, after.st_mtime_ns)
    assert target.read_text() == "the-credential-the-consumer-uses-today"


def test_a_temp_held_by_a_live_writer_is_not_reaped(tmp_path):
    """Cleanup must not pull a file out from under a delivery still writing it."""
    directory = _dir(tmp_path)
    target = directory / "consumer.secret"
    live = directory / sd._temp_basename(target.name, "b2" * 16)
    live.write_text("half-written")
    live.chmod(0o600)
    fd = os.open(live, os.O_RDONLY)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)  # stand in for another process
    try:
        seam = SecretDeliverySeam(destinations={"consumer": DestinationSpec(name="consumer", path=str(target))})
        assert seam.reap_stale_temps() == []
        assert live.exists() and live.read_text() == "half-written"
    finally:
        os.close(fd)

    # Once the writer is gone the same name is stale and may be reaped.
    assert seam.reap_stale_temps() == [live.name]


def test_the_delivery_reap_skips_its_own_live_temp(tmp_path, monkeypatch):
    """The in-process signal: a delivery's temp is never reaped mid-write."""
    directory = _dir(tmp_path)
    target = directory / "consumer.secret"
    seen: dict[str, str] = {}

    def look_while_writing(point: str, name: str) -> None:
        if point == "write":
            # Inside the write window: the temp exists and is registered live.
            seen["name"] = name
            seen["live"] = str(name in sd.LIVE_DELIVERY_TEMPS)
            seam = SecretDeliverySeam(
                destinations={"consumer": DestinationSpec(name="consumer", path=str(target))}
            )
            seen["reaped"] = str(seam.reap_stale_temps())

    seam = SecretDeliverySeam(
        destinations={"consumer": DestinationSpec(name="consumer", path=str(target))},
        fault=look_while_writing,
    )
    result = seam.deliver(destination="consumer", value=SECRET)

    assert result["outcome"] == "delivered"
    assert seen["live"] == "True"
    assert seen["reaped"] == "[]", "the in-flight temp was not removed"
    assert target.read_text() == SECRET
    assert _temps(directory) == []


# -- B2: the reap must never remove another destination's live file ----------


def test_a_destination_named_like_anothers_temp_name_is_refused_at_parse_time(tmp_path):
    """The exact B2 configuration: b's file name is a's temp name."""
    directory = _dir(tmp_path)
    a_path = directory / "app.secret"
    b_path = directory / sd._temp_basename(a_path.name, "0" * 32)

    with pytest.raises(SecretDeliveryError) as caught:
        parse_destinations(f"a={a_path},b={b_path}")

    message = str(caught.value)
    assert "shaped like this server's temporary delivery name" in message
    assert "'b'" in message
    assert "rename the file" in message


def test_a_legacy_pid_style_temp_name_is_not_a_destination(tmp_path):
    """Even the old ``.<name>-<pid>-<hex>.secret.tmp`` shape is refused."""
    directory = _dir(tmp_path)
    a_path = directory / "app.secret"
    b_path = directory / f".{a_path.name}-1-0000000000000000.secret.tmp"
    with pytest.raises(SecretDeliveryError):
        parse_destinations(f"a={a_path},b={b_path}")


def test_a_basename_containing_another_is_allowed_when_neither_is_temp_shaped(tmp_path):
    """Ordinary related names are not an overlap: only a real temp *shape* is.

    ``app.secret`` never writes ``app.secret.backup`` — a temp name always ends
    in ``-<32 hex>.secret.tmp`` — so both may be configured. The reap's own
    protection still keeps each file safe.
    """
    directory = _dir(tmp_path)
    specs = parse_destinations(f"a={directory / 'app.secret'},b={directory / 'app.secret.backup'}")
    assert [spec.name for spec in specs] == ["a", "b"]

    seam = SecretDeliverySeam(destinations={spec.name: spec for spec in specs})
    seam.deliver(destination="b", value="consumer-B-credential")
    seam.deliver(destination="a", value=SECRET)
    assert (directory / "app.secret.backup").read_text() == "consumer-B-credential"
    assert (directory / "app.secret").read_text() == SECRET


def test_distinct_basenames_in_one_directory_are_accepted(tmp_path):
    directory = _dir(tmp_path)
    specs = parse_destinations(f"a={directory / 'app.secret'},b={directory / 'billing.secret'}")
    assert [spec.name for spec in specs] == ["a", "b"]


def test_the_same_basename_in_different_directories_is_accepted(tmp_path):
    one = _dir(tmp_path, "one")
    two = _dir(tmp_path, "two")
    specs = parse_destinations(f"a={one / 'app.secret'},b={two / 'app.secret'}")
    assert [spec.name for spec in specs] == ["a", "b"]


def test_delivering_to_one_destination_never_removes_another(tmp_path):
    """A hand-built seam (no parse) still protects every configured name.

    ``parse_destinations`` refuses this pair, so this seam cannot be built from
    the environment; the reap's own protection is what is under test here.
    """
    directory = _dir(tmp_path)
    a_path = directory / "app.secret"
    b_path = directory / sd._temp_basename(a_path.name, "1" * 32)
    seam = SecretDeliverySeam(
        destinations={
            "a": DestinationSpec(name="a", path=str(a_path)),
            "b": DestinationSpec(name="b", path=str(b_path)),
        }
    )

    seam.deliver(destination="b", value="consumer-B-credential")
    assert b_path.read_text() == "consumer-B-credential"

    seam.deliver(destination="a", value=SECRET)
    assert b_path.exists(), "delivering to a removed destination b's live credential"
    assert b_path.read_text() == "consumer-B-credential"
    assert seam.reap_stale_temps() == []
    assert b_path.exists()


def test_a_failed_unlink_after_the_put_leaves_a_witness_that_still_refuses(tmp_path, monkeypatch):
    """The post-commit unlink failure leaves the *genuine* witness, not a stray.

    The file holds the new secret (the error says ``committed``), and the
    leftover link is recognised by inode — but the next call without ``replace``
    is still refused: recognising the witness is not permission to issue again.
    """
    directory = _dir(tmp_path)
    target = directory / "app-client.secret"
    real_unlink = os.unlink

    def failing_unlink(path, *, dir_fd=None):
        raise OSError(errno.EIO, os.strerror(errno.EIO))

    seam = SecretDeliverySeam(destinations={"app": DestinationSpec(name="app", path=str(target))})
    monkeypatch.setattr(os, "unlink", failing_unlink)
    try:
        with pytest.raises(SecretDeliveryError) as caught:
            seam.deliver(destination="app", value=SECRET)
    finally:
        monkeypatch.setattr(os, "unlink", real_unlink)

    assert caught.value.committed is True
    assert target.read_text() == SECRET
    delivery = resolve_target(_settings(secret_destinations=seam), "app")
    assert delivery.recovery_witness() is not None
    with pytest.raises(DeliveryConfigError) as refused:
        delivery.preflight(replace=False)
    assert refused.value.code == "destination_exists"
    assert "hard-linked to the temporary name" in str(refused.value)

    # A refusal does not mutate the filesystem; an explicit replace clears it.
    assert len(_temps(directory)) == 1
    assert seam.deliver(destination="app", value=SECRET, replace=True)["outcome"] == "delivered"
    assert _temps(directory) == []
    assert target.stat().st_nlink == 1