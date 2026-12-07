"""Write-once delivery of provider-created secrets to a local secret sink.

Why this exists
---------------
ZITADEL returns three credentials exactly once and can never show them again:
a machine user's client secret (``AddSecret``), an API application's client
secret (``CreateApplication`` with ``BASIC``), and a rotated application secret
(``GenerateClientSecret``). Putting that value in a tool result would place a
live credential in the MCP response, then in whatever gateway relays it, then in
a model's context, then in every transcript that keeps either. That is not a
place a credential can be revoked from.

So the value is written, by this server, to a directory the operator names, and
the tool result carries only *where* it went and a fingerprint:

* directory: opened with ``O_DIRECTORY|O_NOFOLLOW`` so a rename-to-symlink or a
  swap for another directory cannot redirect the secret; the mode and ownership
  are read from that descriptor with ``fstat`` (not from the path), and a
  directory that is group/other-accessible or not owned by this process's uid
  (or root) is refused. Checked at startup and again on every delivery.
* file: created **relative to that descriptor** (``dir_fd``) with
  ``O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW`` and mode ``0600``, under a name this
  module generates (no caller-supplied path component), then fsynced. The
  secret is the file's exact content — no trailing newline.
* a failed write removes the partial file (by ``dir_fd``) and raises
  :class:`SecretSinkError`; the value is discarded, never returned. When the
  failure happens after the bytes may have reached the file — the ``fsync``
  failing — the error's ``effect_possible`` is ``True`` and the tool reports
  ``secret_delivery_failed`` saying the value may have reached disk. Nothing
  claims a secret was stored unless it was written and fsynced.

What this does **not** do: it does not encrypt at rest, and it does not make the
directory a secret manager. The operator is choosing a filesystem location that
their secret-handling tooling treats as one (a tmpfs, an encrypted volume, a
directory a sidecar watches). The file is owned by the MCP server's uid; a
consumer that runs as another uid cannot read it.

``O_DIRECTORY``/``dir_fd`` need a POSIX host. Where they are missing the sink
refuses to load rather than fall back to a path-based open, because that
fallback is exactly the check/open race this module exists to close.
"""

from __future__ import annotations

import errno
import hashlib
import os
import re
import secrets as _secrets
import stat
import time
from dataclasses import dataclass
from typing import Any, Callable

__all__ = [
    "ENV_SECRET_SINK_DIR",
    "MAX_SECRET_BYTES",
    "SecretSink",
    "SecretSinkError",
]

ENV_SECRET_SINK_DIR = "ZITADEL_MCP_SECRET_SINK_DIR"

#: A provider secret is short. The bound exists so a hostile or broken response
#: cannot be used to fill the sink volume.
MAX_SECRET_BYTES = 8192

_LABEL = re.compile(r"[^a-z0-9-]+")

_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_SUPPORTS_DIR_FD = (
    bool(os.supports_dir_fd and os.open in os.supports_dir_fd)
    and bool(os.supports_fd and os.stat in os.supports_fd)
    and bool(os.supports_dir_fd and os.unlink in os.supports_dir_fd)
)


class SecretSinkError(RuntimeError):
    """The sink is unusable. Messages never contain a secret value.

    ``effect_possible`` is ``True`` only when a failure happened after the
    secret's bytes may have reached the file (a failed ``fsync``), i.e. the
    caller must be told a copy may exist on disk rather than that nothing
    happened.
    """

    def __init__(self, message: str, *, effect_possible: bool = False) -> None:
        super().__init__(message)
        self.effect_possible = effect_possible


def _owner_uid() -> int:
    return os.geteuid() if hasattr(os, "geteuid") else os.getuid()


def _open_directory(path: str) -> int:
    """Open ``path`` as a directory without following a final symlink.

    Returns an owned descriptor. The type, mode and ownership checks are done
    with ``fstat`` on **this** descriptor, so what was checked is what is used:
    there is no window between a path check and a path-based open.
    """
    if not isinstance(path, str) or not path:
        raise SecretSinkError(f"{ENV_SECRET_SINK_DIR} is empty")
    if not os.path.isabs(path):
        raise SecretSinkError(
            f"{ENV_SECRET_SINK_DIR} must be an absolute path (got {path!r})"
        )
    if not _SUPPORTS_DIR_FD or not _O_DIRECTORY or not _O_NOFOLLOW:
        raise SecretSinkError(
            "the secret sink needs a POSIX platform with O_DIRECTORY/O_NOFOLLOW and "
            "dir_fd support; refusing to fall back to a path-based open"
        )
    try:
        fd = os.open(path, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise SecretSinkError(
                f"{ENV_SECRET_SINK_DIR} points at {path!r}, which is a symlink or not a "
                "directory; name a real directory"
            ) from exc
        raise SecretSinkError(
            f"{ENV_SECRET_SINK_DIR} points at {path!r}, which cannot be opened "
            f"({exc.strerror})"
        ) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise SecretSinkError(
                f"{ENV_SECRET_SINK_DIR} points at {path!r}, which is not a directory"
            )
        if st.st_mode & 0o077:
            raise SecretSinkError(
                f"secret sink {path!r} is accessible by group or others "
                f"(mode {oct(st.st_mode & 0o777)}); expected 0700 or stricter"
            )
        uid = _owner_uid()
        if st.st_uid not in (uid, 0):
            raise SecretSinkError(
                f"secret sink {path!r} is owned by uid {st.st_uid}; this process is uid "
                f"{uid} and would write into a directory it does not control"
            )
        if not os.access(path, os.W_OK | os.X_OK):
            raise SecretSinkError(f"secret sink {path!r} is not writable by this process")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _check_directory(path: str) -> str:
    """Validate ``path`` once, at load. Delivery re-opens and re-checks it."""
    fd = _open_directory(path)
    os.close(fd)
    return os.path.abspath(path)


@dataclass(frozen=True)
class SecretSink:
    """A validated directory this server may write one-shot secrets into."""

    directory: str
    #: Test hook: called with ``(step, name)`` after the directory is opened,
    #: where ``step`` is ``"open-file"``, ``"write"`` or ``"fsync"``. Raising an
    #: :class:`OSError` from it injects a storage fault at exactly that step,
    #: which patching ``os`` cannot do for the ``dir_fd`` call reliably.
    fault: Callable[[str, str], None] | None = None

    @classmethod
    def load(cls, path: str | None) -> "SecretSink":
        """Validate ``path`` now and return a sink bound to it."""
        return cls(directory=_check_directory((path or "").strip()))

    def deliver(self, *, label: str, value: str) -> dict[str, Any]:
        """Write ``value`` to a new file and return non-secret metadata.

        The returned mapping is safe to put in a tool result: it names the file,
        its byte length and a SHA-256 prefix. It never contains the value.
        """
        if not isinstance(value, str) or not value:
            raise SecretSinkError("the provider returned an empty secret")
        try:
            raw = value.encode("utf-8")
        except UnicodeEncodeError:
            raise SecretSinkError("the provider secret is not valid UTF-8") from None
        if len(raw) > MAX_SECRET_BYTES:
            raise SecretSinkError(
                f"the provider secret is larger than {MAX_SECRET_BYTES} bytes"
            )
        safe_label = _LABEL.sub("-", label.lower()).strip("-")[:60] or "secret"
        name = f"{safe_label}-{time.time_ns()}-{_secrets.token_hex(6)}.secret"

        # Re-opened and re-checked on every delivery, and the file is created
        # relative to *this* descriptor: a directory swapped after startup (or
        # between the check and the create) cannot receive the secret.
        dir_fd = _open_directory(self.directory)
        file_fd: int | None = None
        try:
            file_fd = self._create(name, dir_fd)
            self._write_and_sync(file_fd, raw, name)
        except BaseException:
            if file_fd is not None:
                # Only on failure: a successful delivery keeps the file. Unlink
                # by descriptor so a swapped path cannot name another file.
                try:
                    os.unlink(name, dir_fd=dir_fd)
                except OSError:
                    pass
            raise
        finally:
            if file_fd is not None:
                os.close(file_fd)
            os.close(dir_fd)

        return {
            "secretFile": os.path.join(os.path.abspath(self.directory), name),
            "secretBytes": len(raw),
            "secretSha256Prefix": hashlib.sha256(raw).hexdigest()[:16],
            "delivery": "file",
        }

    def _create(self, name: str, dir_fd: int) -> int:
        try:
            if self.fault is not None:
                self.fault("open-file", name)
            fd = os.open(
                name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC,
                0o600,
                dir_fd=dir_fd,
            )
        except OSError as exc:
            raise SecretSinkError(
                f"could not create a file in the secret sink {self.directory!r} "
                f"({exc.strerror}); nothing was written",
            ) from None
        mode = os.fstat(fd).st_mode & 0o777
        if mode & 0o077:  # pragma: no cover - O_EXCL+0600 makes this unreachable
            os.close(fd)
            raise SecretSinkError(
                f"secret file was created with mode {oct(mode)} instead of 0600; "
                "refusing to write the secret into it"
            )
        return fd

    def _write_and_sync(self, fd: int, raw: bytes, name: str) -> bool:
        """Write and fsync; return whether any byte was written before a fault."""
        written = False
        try:
            if self.fault is not None:
                self.fault("write", name)
            view = memoryview(raw)
            offset = 0
            while offset < len(view):
                chunk = os.write(fd, view[offset:])
                if chunk <= 0:  # pragma: no cover - os.write raises instead
                    raise OSError(errno.EIO, "short write")
                offset += chunk
                written = True
            if self.fault is not None:
                self.fault("fsync", name)
            os.fsync(fd)
        except OSError as exc:
            # A failure once bytes were written (a failed fsync, or a write
            # that failed after the kernel took part of the buffer) means a
            # copy may be on disk even after the name is unlinked. Say so
            # rather than "nothing happened". Before any byte was accepted,
            # the file is empty and the truthful statement is "not written".
            cause = exc.strerror or type(exc).__name__
            detail = (
                "The sink file was removed, but because the failure came after the "
                "write the value may have reached the storage device and cannot be "
                "confirmed gone."
                if written
                else "The empty sink file was removed; no secret bytes were written."
            )
            raise SecretSinkError(
                f"the secret could not be committed to the secret sink "
                f"{self.directory!r} ({cause}). {detail}",
                effect_possible=written,
            ) from None
        return written

    def describe(self) -> str:
        return self.directory
