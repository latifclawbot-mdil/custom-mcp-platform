"""Secret sink: the one place a provider-created credential is allowed to land.

The rule these tests pin is narrow and total: a secret that ZITADEL issues once
(child of ``AddSecret``, ``CreateApplication`` or ``GenerateClientSecret``) is
written to the operator's sink directory and nothing derived from it — not the
value, not a prefix of it — ever appears in a tool result, an error message or a
log line.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from zitadel_ops.secret_sink import MAX_SECRET_BYTES, SecretSink, SecretSinkError
from zitadel_ops.settings import SettingsError, load_settings

from fake_zitadel import make_key_pair

ORIGIN = "https://idp.example.org"
SERVICE_USER = "200000000000000001"


def _sink(tmp_path: Path, mode: int = 0o700) -> tuple[Path, SecretSink]:
    directory = tmp_path / "secrets"
    directory.mkdir(mode=mode, exist_ok=True)
    return directory, SecretSink.load(str(directory))


# -- delivery ---------------------------------------------------------------


def test_a_delivered_secret_is_the_exact_file_content_and_metadata_has_no_value(tmp_path):
    directory, sink = _sink(tmp_path)
    value = "s3cr3t-value-0123456789"
    meta = sink.deliver(label="machine-secret-42", value=value)

    path = Path(meta["secretFile"])
    assert path.parent == directory.resolve() or path.parent == directory
    assert path.read_text() == value, "the file is the value, byte for byte"
    assert path.stat().st_mode & 0o777 == 0o600
    assert meta["secretBytes"] == len(value)
    assert meta["secretSha256Prefix"] == hashlib.sha256(value.encode()).hexdigest()[:16]
    assert value not in json.dumps(meta)
    assert value[:8] not in json.dumps(meta)
    assert path.name.startswith("machine-secret-42-")


def test_two_deliveries_never_share_a_file(tmp_path):
    _, sink = _sink(tmp_path)
    first = sink.deliver(label="x", value="one")
    second = sink.deliver(label="x", value="one")
    assert first["secretFile"] != second["secretFile"]
    assert Path(first["secretFile"]).read_text() == Path(second["secretFile"]).read_text() == "one"


def test_a_hostile_label_cannot_choose_the_path(tmp_path):
    directory, sink = _sink(tmp_path)
    meta = sink.deliver(label="../../etc/passwd", value="v")
    path = Path(meta["secretFile"])
    assert path.parent == directory or path.parent == directory.resolve()
    assert "/" not in path.name and ".." not in path.name


def test_an_empty_secret_is_refused(tmp_path):
    _, sink = _sink(tmp_path)
    with pytest.raises(SecretSinkError):
        sink.deliver(label="x", value="")


def test_an_oversized_secret_is_refused_before_anything_is_written(tmp_path):
    directory, sink = _sink(tmp_path)
    with pytest.raises(SecretSinkError):
        sink.deliver(label="x", value="a" * (MAX_SECRET_BYTES + 1))
    assert list(directory.iterdir()) == []


def _fault_at(step: str, code: int = 28):
    def fault(point: str, _name: str) -> None:
        if point == step:
            raise OSError(code, os.strerror(code))

    return fault


def test_a_failed_write_leaves_no_partial_file(tmp_path):
    directory = tmp_path / "secrets"
    directory.mkdir(mode=0o700)
    sink = SecretSink.load(str(directory))
    failing = SecretSink(directory=sink.directory, fault=_fault_at("write"))
    with pytest.raises(SecretSinkError) as caught:
        failing.deliver(label="x", value="half-written-secret")
    assert list(directory.iterdir()) == []
    # Nothing was written, so the sink must not claim a value may be on disk.
    assert caught.value.effect_possible is False
    assert "no secret bytes were written" in str(caught.value)


def test_an_fsync_failure_is_reported_as_an_effect_that_may_have_happened(tmp_path):
    """A failing fsync happens after the bytes were written.

    The sink cannot prove the bytes are gone (the unlink removes the name, not
    what the kernel may have scheduled), so the error must say so; reporting
    "not written" here would be a false statement about a live credential.
    """
    directory = tmp_path / "secrets"
    directory.mkdir(mode=0o700)
    sink = SecretSink(directory=str(directory), fault=_fault_at("fsync"))
    with pytest.raises(SecretSinkError) as caught:
        sink.deliver(label="x", value="committed-but-unconfirmed")
    assert caught.value.effect_possible is True
    assert "may have reached the storage device" in str(caught.value)
    assert "committed-but-unconfirmed" not in str(caught.value)
    assert list(directory.iterdir()) == [], "the name is removed even when the effect is possible"


def test_a_failed_file_create_reports_no_effect(tmp_path):
    directory = tmp_path / "secrets"
    directory.mkdir(mode=0o700)
    sink = SecretSink(directory=str(directory), fault=_fault_at("open-file", 13))
    with pytest.raises(SecretSinkError) as caught:
        sink.deliver(label="x", value="never-touched-disk")
    assert caught.value.effect_possible is False
    assert "nothing was written" in str(caught.value)
    assert list(directory.iterdir()) == []


def test_a_real_fsync_oserror_from_the_kernel_path_is_effect_possible(tmp_path, monkeypatch):
    """Unpatched os.open/os.write, only os.fsync forced to a real OSError."""
    directory = tmp_path / "secrets"
    directory.mkdir(mode=0o700)
    sink = SecretSink.load(str(directory))

    def no_space(fd):
        raise OSError(28, os.strerror(28))

    monkeypatch.setattr(os, "fsync", no_space)
    with pytest.raises(SecretSinkError) as caught:
        sink.deliver(label="x", value="written-then-fsync-failed")
    assert caught.value.effect_possible is True
    assert list(directory.iterdir()) == []


# -- check/open race --------------------------------------------------------


def test_the_directory_descriptor_is_rechecked_not_the_path(tmp_path):
    """A directory that becomes group-readable after load is refused.

    Because the check runs on the descriptor used for the create, there is no
    separate path check to race: the mode that is enforced is the mode seen by
    the same open that the file is created under.
    """
    directory, sink = _sink(tmp_path)
    directory.chmod(0o755)
    with pytest.raises(SecretSinkError) as caught:
        sink.deliver(label="x", value="v")
    assert "group or others" in str(caught.value)
    assert "v" not in str(caught.value)
    assert list(directory.iterdir()) == []


def test_a_directory_swapped_for_a_symlink_after_load_is_refused(tmp_path):
    directory, sink = _sink(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    directory.rmdir()
    directory.symlink_to(elsewhere)
    with pytest.raises(SecretSinkError) as caught:
        sink.deliver(label="x", value="must-not-follow")
    assert "symlink" in str(caught.value)
    assert list(elsewhere.iterdir()) == []


def test_the_sink_opens_with_nofollow_and_directory_flags(tmp_path, monkeypatch):
    """The open call itself carries O_DIRECTORY and O_NOFOLLOW (not just O_RDONLY)."""
    directory, sink = _sink(tmp_path)
    seen: list[int] = []
    real_open = os.open

    def recording_open(path, flags, *args, **kwargs):
        if path == sink.directory:
            seen.append(flags)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", recording_open)
    sink.deliver(label="x", value="v")
    assert seen, "the sink must open the directory itself"
    assert seen[0] & os.O_DIRECTORY
    assert seen[0] & os.O_NOFOLLOW
    assert seen[0] & os.O_RDONLY == os.O_RDONLY


def test_the_secret_file_is_created_relative_to_the_directory_descriptor(tmp_path, monkeypatch):
    directory, sink = _sink(tmp_path)
    real_open = os.open
    calls: list[dict] = []

    def recording_open(path, flags, *args, **kwargs):
        calls.append({"path": path, "dir_fd": kwargs.get("dir_fd")})
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", recording_open)
    meta = sink.deliver(label="x", value="v")
    file_calls = [c for c in calls if c["dir_fd"] is not None]
    assert len(file_calls) == 1, "the file must be created with a dir_fd, not an absolute path"
    assert not os.path.isabs(file_calls[0]["path"])
    assert file_calls[0]["dir_fd"] >= 0
    assert Path(meta["secretFile"]).read_text() == "v"


# -- directory validation ---------------------------------------------------


def test_a_group_readable_sink_is_refused(tmp_path):
    with pytest.raises(SecretSinkError) as caught:
        _sink(tmp_path, mode=0o750)
    assert "0700" in str(caught.value)


def test_a_symlinked_sink_is_refused(tmp_path):
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(SecretSinkError) as caught:
        SecretSink.load(str(link))
    assert "symlink" in str(caught.value)


def test_a_missing_sink_is_refused(tmp_path):
    with pytest.raises(SecretSinkError):
        SecretSink.load(str(tmp_path / "nope"))


def test_a_relative_sink_is_refused(tmp_path):
    with pytest.raises(SecretSinkError):
        SecretSink.load("secrets")


def test_a_regular_file_as_sink_is_refused(tmp_path):
    path = tmp_path / "file"
    path.write_text("x")
    with pytest.raises(SecretSinkError):
        SecretSink.load(str(path))


# -- settings integration ---------------------------------------------------


def _base_env(tmp_path: Path) -> dict[str, str]:
    private_pem, _ = make_key_pair(2048)
    key_file = tmp_path / "key.json"
    key_file.write_text(json.dumps({"type": "serviceaccount", "keyId": "1", "key": private_pem, "userId": SERVICE_USER}))
    key_file.chmod(0o600)
    return {
        "ZITADEL_BASE_URL": ORIGIN,
        "ZITADEL_SERVICE_USER_ID": SERVICE_USER,
        "ZITADEL_PRIVATE_KEY_FILE": str(key_file),
    }


def test_settings_carry_the_sink_and_refuse_an_unsafe_one(tmp_path):
    env = _base_env(tmp_path)
    assert load_settings(env).secret_sink is None
    safe = tmp_path / "secrets"
    safe.mkdir(mode=0o700)
    settings = load_settings({**env, "ZITADEL_MCP_SECRET_SINK_DIR": str(safe)})
    assert settings.secret_sink is not None
    assert settings.secret_sink.describe() == str(safe.resolve())

    unsafe = tmp_path / "unsafe"
    unsafe.mkdir(mode=0o755)
    with pytest.raises(SettingsError) as caught:
        load_settings({**env, "ZITADEL_MCP_SECRET_SINK_DIR": str(unsafe)})
    assert "ZITADEL_MCP_SECRET_SINK_DIR" in str(caught.value)
    assert "group or others" in str(caught.value)


def test_settings_repr_never_mentions_a_secret_value(tmp_path):
    env = _base_env(tmp_path)
    safe = tmp_path / "secrets"
    safe.mkdir(mode=0o700)
    settings = load_settings({**env, "ZITADEL_MCP_SECRET_SINK_DIR": str(safe)})
    text = repr(settings)
    assert "PRIVATE KEY" not in text
    assert str(safe) not in text
