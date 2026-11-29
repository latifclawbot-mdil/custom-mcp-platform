"""Deliver an already-stored provider secret to a named, configured destination.

Why this exists
---------------
``secret_sink`` (see :mod:`zitadel_ops.secret_sink`) is where a provider-created
credential *lands*: one new file per issuance, under a directory this server
controls. That is safe but not usable by a consumer that runs as another uid,
another container, or reads a fixed path (a third-party secret-management sidecar
watching ``/run/secrets/<name>``). Handing the value back to the agent is not an
option, and a general "write file at path you name" tool would be arbitrary
filesystem write plus caller-chosen secret handling.

So a delivery is a copy from the sink to a destination the **operator declared**
in the server's environment, keyed by a **name**. The caller (the agent) can only
choose a name from that list; it can never supply a path, a directory, an owner
or a mode. This module is provider-neutral: it copies bytes, it does not know the
bytes are a ZITADEL client secret, so a future provider's one-shot credential can
use the same seam.

Destination configuration (one variable, one line per destination)::

    ZITADEL_MCP_SECRET_DESTINATIONS="m2m-billing=/var/lib/m2m/secrets/billing-client.toml"

* the value is split on ``=`` into a **name** (``[A-Za-z0-9._-]{1,64}``) and an
  **absolute file path**; the destination *is* a file, so there is no path
  component for a caller to influence other than the configured basename;
* the destination's parent directory must already exist, be a real directory (a
  symlink is refused), mode ``0700`` (this server is the only writer of that file,
  so nothing else needs into the directory), owned by this process's uid or root;
* the target file itself may be absent, or a regular non-symlink file owned by
  this process's uid (or root) with mode ``0600`` or stricter. A symlink, a hard
  link, a FIFO or a directory at the target is refused — at startup when it is
  already there, and again **before** any write on every delivery.

What a delivery guarantees
--------------------------
* **Atomic.** The bytes are written to ``.<basename>-<32 hex>.secret.tmp``
  *inside the destination's parent directory* with
  ``O_CREAT|O_EXCL|O_NOFOLLOW`` mode ``0600``, fsynced, then put at the target
  name (``os.link`` for a create, ``os.replace`` for a replacement, both
  ``dir_fd`` relative; the temporary name is unlinked afterwards), then the
  directory is fsynced. A reader sees the old content or the new content, never
  a partial file, and a failure before the put leaves the target exactly as it
  was. A temp name is exactly one name of that shape (never a prefix): a name
  that only looks similar is never treated as a temp.
* **No replacement without an explicit option.** If the target exists and the
  call did not set ``replace: true``, nothing is written, the provider is not
  asked, and the result says ``reason: "destination-exists"``. That holds
  whether the file is a consumer's own credential or the leftover of an
  interrupted delivery: this server cannot tell those apart from the outside,
  and it cannot know whether asking the provider again would return the same
  value or rotate (invalidate) the current one. It therefore never asks.
* **Same bytes are a no-op, but that is not a retry guarantee.** If a write is
  performed and the target already holds **byte-for-byte** those same bytes,
  nothing is written and the outcome is ``unchanged`` (no mtime/inode change).
  That is a statement about the file, not about the provider: it says the file
  already held this value, not that re-issuing a credential is safe. A caller
  that lost a provider response cannot use it to decide anything, because
  reaching it requires already holding the value it would have to ask for.
* **Collision-safe temp names.** The temp name carries a random token and
  ``O_EXCL``; two concurrent deliverables to one destination cannot interleave.
* **Ownership and permissions preserved.** The target keeps its existing mode
  (or is created ``0600``); it is always owned by the writing uid.
* **Honest failure reporting.** A failure *before* the put raises
  :class:`SecretDeliveryError` with ``effect_possible=False`` — the destination
  cannot have changed. A failure *after* the put (including the closing
  directory fsync, or unlinking the now-redundant temporary name) raises with
  ``effect_possible=True``; when the target name is known to hold the new
  content the error also sets ``committed=True`` and the message says so, and
  specifically does **not** tell the caller to retry or to rotate the
  credential. Nothing ever claims "the consumer has it": the result names the
  file this server wrote; whether the consumer picks it up is the consumer's
  concern and is stated as such.
* **A crash mid-delivery never loses or exposes the secret.** A ``SIGKILL``
  between the put and the unlink of the temporary name leaves a stale
  ``.<basename>-<32 hex>.secret.tmp`` hard-linked to the target (the
  *crash witness*: the target's ``nlink >= 2`` and the temp name is the same
  inode). The target already holds the secret, so nothing is lost, and the
  stale name contains no *new* information. The next delivery reaps such names
  **without following any link**: the name is opened ``O_NOFOLLOW``, ``fstat``ed,
  and skipped unless it is a regular file of ours with one link, or with the
  second link being the destination itself (``nlink >= 2`` on the target);
  unlink is ``dir_fd``-relative on that validated name, and only when no live
  writer holds it (exclusive ``flock``). Any ``OSError`` during the reap is
  swallowed, so a hostile entry can be *ignored* but never used to write or
  remove something else. A stray temp that is **not** a link to the target
  (a crash before the put, a failed cleanup) is never evidence of an interrupted
  delivery: it is reaped as a stale file, and the destination is treated as
  occupied.
* **A witness is evidence, not permission.** Detecting the witness does not
  authorise an issuance: the file is occupied, so a call without
  ``replace: true`` is refused exactly like any other occupied destination. The
  witness only improves what the refusal can say ("this file is still
  hard-linked to a temporary name from an interrupted delivery, so it very
  likely already holds the credential that delivery wrote") and lets a later
  ``replace: true`` or a startup reap clean the stale link. Deciding whether
  the value on disk is the one the provider currently honours is the consumer's
  job; this server has no way to ask without possibly invalidating it.
* **Disjoint names.** A temp name embeds the destination's basename, so
  :func:`parse_destinations` refuses a configuration where one destination's
  file name could be another's temp name (a basename shaped like a temp name,
  or two basenames in one directory where one contains the other). No reap and
  no delivery can then create or remove another configured destination's file.
* **Never returns the material.** Results carry the destination name, the path,
  byte length and a SHA-256 prefix — never the value, not a prefix of it.

Non-goals (deliberately absent): writing to an arbitrary path, creating the
parent directory, changing the destination's mode or owner, deleting the sink
file, verifying a consumer read it, and any network/secret-manager API. A
destination for a remote secret manager is a sidecar that reads the file this
seam produces, not something this module talks to.
"""

from __future__ import annotations

import errno
import fcntl
import hashlib
import os
import re
import secrets as _secrets
import stat
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

from .errors import SecretDeliveryError

__all__ = [
    "DEFAULT_DELIVERY_MODE",
    "DestinationSpec",
    "ENV_SECRET_DEFAULT_DESTINATION",
    "ENV_SECRET_DESTINATIONS",
    "MAX_DESTINATIONS",
    "MAX_SECRET_BYTES",
    "read_destination_bytes",
    "recovery_witness",
    "SecretDeliveryError",
    "SecretDeliverySeam",
    "parse_destinations",
]

ENV_SECRET_DESTINATIONS = "ZITADEL_MCP_SECRET_DESTINATIONS"
#: Optional: the destination a call that omits ``destination`` uses. Without
#: it, the only configured destination is used; with several, the call must
#: name one.
ENV_SECRET_DEFAULT_DESTINATION = "ZITADEL_MCP_SECRET_DEFAULT_DESTINATION"

#: Same bound as the sink: a provider secret is short.
MAX_SECRET_BYTES = 8192

#: A misconfigured environment should fail loudly, not build a huge table.
MAX_DESTINATIONS = 32

#: Longest destination file name this seam accepts, in bytes. The temporary
#: name around it (``.`` + basename + ``-`` + 32 hex + ``.secret.tmp``, 47 bytes
#: at worst) must stay under the 255-byte NAME_MAX of ext4, XFS and tmpfs, so 190
#: is the bound.
MAX_BASENAME_BYTES = 190

#: The operator-set variable a destination's name is configured under. It is
#: another destination in :func:`reap_stale_temps`, never a stale temporary
#: file, whatever its basename looks like.
ENV_SECRET_DESTINATIONS = "ZITADEL_MCP_SECRET_DESTINATIONS"

#: How the value is materialised. Only ``raw``: the file is exactly the secret
#: bytes. There is no env var for it; adding a format (an env-file line, a JSON
#: wrapper) would be a reviewable code change here, not a free-form string an
#: environment file could switch into a shape the consumer does not expect.
DEFAULT_DELIVERY_MODE = "raw"

_NAME = re.compile(r"[A-Za-z0-9._-]{1,64}")
_TEMP_PREFIX = "."
#: Suffix of a temporary delivery file.
_TEMP_SUFFIX = ".secret.tmp"
#: The token part of a current temporary name: 32 random lowercase hex digits.
#: It replaces the pid of earlier releases: after a restart a pid is meaningless
#: (and reusable), so nothing classifies a name by pid any more. Classification
#: is the exact name shape **plus** the "is it a link to the target" proof.
_TEMP_TOKEN = re.compile(r"[0-9a-f]{32}")
#: Any temporary name, for the configuration check that refuses a destination
#: whose *file name* would collide with one (the basename part may itself
#: contain dashes, so the token is anchored at the end).
_TEMP_LEGACY_TOKEN = re.compile(r"[0-9]{1,10}-[0-9a-f]{16}")
_TEMP_NAME_SHAPES = (
    re.compile(r"^\..+-[0-9a-f]{32}" + re.escape(_TEMP_SUFFIX) + r"$"),
    re.compile(r"^\..+-[0-9]{1,10}-[0-9a-f]{16}" + re.escape(_TEMP_SUFFIX) + r"$"),
)


class _LiveTemps:
    """Temp names a delivery **in this process** is still writing.

    ``flock`` is per process, so a reap running in the same process as a
    delivery cannot use the lock to tell that delivery's temp from a stale one;
    this set is the same signal within one process (a writer adds its temp name
    when it creates it and discards it when the commit has finished). The reap
    consults it before removing a name, so cleanup can never pull a
    half-written temp out from under its writer, in this process or another.
    """

    def __init__(self) -> None:
        self._names: set[str] = set()

    def add(self, name: str) -> None:
        self._names.add(name)

    def discard(self, name: str) -> None:
        self._names.discard(name)

    def __contains__(self, name: object) -> bool:
        return name in self._names

    def clear(self) -> None:  # pragma: no cover - test hygiene
        self._names.clear()


#: See :class:`_LiveTemps`.
LIVE_DELIVERY_TEMPS = _LiveTemps()

_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_UNSUPPORTED_PLATFORM = (
    "secret delivery needs a POSIX platform with O_DIRECTORY/O_NOFOLLOW, dir_fd and "
    "os.replace(dir_fd=...); refusing a path-based fallback"
)


#: The primitives every delivery relies on, resolved once at import so a name
#: rebound elsewhere (a monkeypatching test, a site hook) cannot silently change
#: the platform verdict below.
_PLATFORM_PRIMITIVES = (os.open, os.stat, os.unlink, os.rename, os.link)
_CAPABLE = (
    bool(_O_DIRECTORY and _O_NOFOLLOW)
    and all(fn in os.supports_dir_fd for fn in _PLATFORM_PRIMITIVES if fn is not os.stat)
    and os.stat in os.supports_fd
)


def _supported() -> bool:
    """Whether this interpreter can do every descriptor-relative step atomically.

    Checked at call time (not at the first delivery) so a test can exercise the
    refusal path, and so a platform missing one primitive refuses delivery
    outright rather than silently falling back to a check-then-open by path.
    """
    return _CAPABLE


def _owner_uid() -> int:
    return os.geteuid() if hasattr(os, "geteuid") else os.getuid()


@dataclass(frozen=True)
class DestinationSpec:
    """One operator-declared destination: a name and the exact file it writes."""

    name: str
    path: str

    @property
    def directory(self) -> str:
        return os.path.dirname(self.path)

    @property
    def basename(self) -> str:
        return os.path.basename(self.path)

    def describe(self) -> dict[str, str]:
        """Non-secret description for a capability report."""
        return {
            "name": self.name,
            "path": self.path,
            "mode": DEFAULT_DELIVERY_MODE,
            "delivery": "replace-on-request",
        }


def parse_destinations(raw: str | None) -> tuple[DestinationSpec, ...]:
    """Parse ``ZITADEL_MCP_SECRET_DESTINATIONS`` into validated specs.

    Format: comma- and/or newline-separated ``name=/absolute/path`` pairs.
    Refuses (with a message naming the offending entry and never a value that
    could be a secret): a duplicate name, a duplicate path, a name that is not
    ``[A-Za-z0-9._-]{1,64}``, a relative path or a path with no basename, and
    more than :data:`MAX_DESTINATIONS` entries. It does not touch the filesystem;
    :class:`SecretDeliverySeam` does that at load and again per delivery.
    """
    text = (raw or "").strip()
    if not text:
        return ()
    entries = [part.strip() for part in re.split(r"[,\n]", text) if part.strip()]
    if len(entries) > MAX_DESTINATIONS:
        raise SecretDeliveryError(
            f"{ENV_SECRET_DESTINATIONS} declares more than {MAX_DESTINATIONS} destinations"
        )
    specs: list[DestinationSpec] = []
    by_name: dict[str, DestinationSpec] = {}
    by_path: dict[str, str] = {}
    for entry in entries:
        name, sep, path = entry.partition("=")
        name = name.strip()
        path = path.strip()
        if not sep or not name or not path:
            raise SecretDeliveryError(
                f"{ENV_SECRET_DESTINATIONS} entry {entry!r} is not "
                "'name=/absolute/path'"
            )
        if not _NAME.fullmatch(name):
            raise SecretDeliveryError(
                f"{ENV_SECRET_DESTINATIONS} name {name!r} must be 1..64 characters of "
                "[A-Za-z0-9._-]"
            )
        if not os.path.isabs(path):
            raise SecretDeliveryError(
                f"{ENV_SECRET_DESTINATIONS} destination {name!r} must be an absolute "
                "file path"
            )
        normalised = os.path.normpath(path)
        if normalised in ("/", ) or os.path.basename(normalised) in ("", ".", ".."):
            raise SecretDeliveryError(
                f"{ENV_SECRET_DESTINATIONS} destination {name!r} must name a file, "
                "not a directory"
            )
        basename = os.path.basename(normalised)
        if len(basename.encode("utf-8", "surrogateescape")) > MAX_BASENAME_BYTES:
            # The temp file's name is built from this basename; one too long for
            # the filesystem would fail every delivery *after* the provider had
            # already issued the credential. Refuse the configuration at load
            # instead, so the operator sees it at boot and not in a lost secret.
            raise SecretDeliveryError(
                f"{ENV_SECRET_DESTINATIONS} destination {name!r} has a file name longer "
                f"than {MAX_BASENAME_BYTES} bytes ({len(basename.encode('utf-8', 'surrogateescape'))}); "
                "name a shorter file"
            )
        if name in by_name:
            raise SecretDeliveryError(
                f"{ENV_SECRET_DESTINATIONS} declares name {name!r} twice"
            )
        if normalised in by_path:
            raise SecretDeliveryError(
                f"{ENV_SECRET_DESTINATIONS} destinations {by_path[normalised]!r} and "
                f"{name!r} point at the same file"
            )
        spec = DestinationSpec(name=name, path=normalised)
        by_name[name] = spec
        by_path[normalised] = name
        specs.append(spec)
    # A temporary name embeds the destination's whole basename, so a destination
    # whose *file name* is shaped like one of this server's temporary names could
    # be created or removed by another destination's delivery or reap. Both names
    # are operator-declared, so neither may silently lose: refuse the name. The
    # shape test is exact (a real token, a real suffix), so ordinary names that
    # merely resemble a temp name — `.env`, `app.secret.bak` — stay allowed.
    for spec in specs:
        if _looks_like_a_temp_name(spec.basename):
            raise SecretDeliveryError(
                f"{ENV_SECRET_DESTINATIONS} destination {spec.name!r} has a file name "
                f"{spec.basename!r} that is shaped like this server's temporary delivery "
                f"name ({_TEMP_PREFIX}<basename>-<32 hex>{_TEMP_SUFFIX}); rename the "
                "file so the reap of another destination can never confuse it with a "
                "stale temporary file"
            )
    return tuple(specs)


def _temp_basename(basename: str, token: str) -> str:
    """The temporary name a delivery to ``basename`` uses (pure; no filesystem)."""
    return f"{_TEMP_PREFIX}{basename}-{token}{_TEMP_SUFFIX}"


def _temp_shape_for(basename: str, name: str) -> str | None:
    """``"current"``/``"legacy"`` when ``name`` is one temp name of ``basename``.

    Exact shape only — ``.<basename>-<32 lowercase hex>.secret.tmp`` for a name
    this release writes, and ``.<basename>-<pid>-<16 hex>.secret.tmp`` for one an
    earlier release could have left. A name that merely starts with the pattern
    (and so could be another destination's file, or a consumer's) never matches.

    ``"legacy"`` is a weaker claim and every caller treats it as such: a
    single-link file of that shape is never removed (it cannot be proven to be
    ours), but it can still be the second link of a stale crash witness, and
    removing *that* is how an upgrade gets a destination with ``nlink == 2``
    back to a state the seam can read. It never authorises an issuance either
    way: an occupied destination is always refused without ``replace=true``.
    """
    token = _temp_token_for(basename, name)
    if token is None:
        return None
    if _TEMP_TOKEN.fullmatch(token):
        return "current"
    if _TEMP_LEGACY_TOKEN.fullmatch(token):
        return "legacy"
    return None


def _temp_token_for(basename: str, name: str) -> str | None:
    """The token part when ``name`` is one temp name of ``basename``, else ``None``."""
    head = f"{_TEMP_PREFIX}{basename}-"
    if not (name.startswith(head) and name.endswith(_TEMP_SUFFIX)):
        return None
    return name[len(head) : -len(_TEMP_SUFFIX)]


def _is_temp_for(basename: str, name: str) -> bool:
    return _temp_shape_for(basename, name) is not None


def _looks_like_a_temp_name(name: str) -> bool:
    """Whether ``name`` has the shape of *some* temp name, current or legacy.

    ``.<anything>-<32 hex>.secret.tmp`` or ``.<anything>-<pid>-<16 hex>.secret.tmp``.
    Used to refuse a *destination file name* of that shape: one delivery could
    create any other destination's temp name, so such a name is ambiguous.
    """
    return any(shape.match(name) for shape in _TEMP_NAME_SHAPES)


def _open_parent(spec: DestinationSpec) -> int:
    """Open and validate the destination's parent directory; return its fd."""
    directory = spec.directory
    if not _supported():
        raise SecretDeliveryError(_UNSUPPORTED_PLATFORM)
    try:
        fd = os.open(directory, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise SecretDeliveryError(
                f"destination {spec.name!r}: parent {directory!r} is a symlink or not a "
                "directory"
            ) from None
        raise SecretDeliveryError(
            f"destination {spec.name!r}: parent {directory!r} cannot be opened "
            f"({exc.strerror})"
        ) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):  # pragma: no cover - O_DIRECTORY guarantees it
            raise SecretDeliveryError(
                f"destination {spec.name!r}: parent {directory!r} is not a directory"
            )
        if st.st_mode & 0o077:
            raise SecretDeliveryError(
                f"destination {spec.name!r}: parent {directory!r} is accessible by group "
                f"or others (mode {oct(st.st_mode & 0o777)}); expected 0700 or stricter"
            )
        uid = _owner_uid()
        if st.st_uid not in (uid, 0):
            raise SecretDeliveryError(
                f"destination {spec.name!r}: parent {directory!r} is owned by uid "
                f"{st.st_uid}; this process is uid {uid}"
            )
        if not os.access(directory, os.W_OK | os.X_OK):
            raise SecretDeliveryError(
                f"destination {spec.name!r}: parent {directory!r} is not writable by "
                "this process"
            )
    except BaseException:
        os.close(fd)
        raise
    return fd


@dataclass(frozen=True)
class SecretDeliverySeam:
    """The operator-declared destinations this server may copy a secret to.

    ``fault`` is a test hook: called with ``("write", temp_name)``,
    ``("fsync", temp_name)``, ``("commit", temp_name)`` or
    ``("fsync-dir", temp_name)`` at the named step; raising :class:`OSError`
    injects a storage fault at exactly that point.
    """

    destinations: Mapping[str, DestinationSpec]
    fault: Callable[[str, str], None] | None = field(default=None, compare=False)

    @classmethod
    def load(cls, raw: str | None) -> "SecretDeliverySeam":
        """Parse ``raw``, validate every destination, and reap stale temp files."""
        specs = parse_destinations(raw)
        for spec in specs:
            # Validate the parent now, and the target too if it already exists:
            # an unsafe existing file (symlink, hard link, foreign owner, loose
            # mode) is a startup error rather than a failure after the provider
            # has already issued a credential for it.
            read_destination_bytes(spec)
        seam = cls(destinations={spec.name: spec for spec in specs})
        # A delivery killed after the put leaves a temporary name behind. Reaping
        # it here (and on every delivery) keeps the directory tidy without ever
        # following a link that a hostile writer could have planted there.
        seam.reap_stale_temps()
        return seam

    def reap_stale_temps(self) -> list[str]:
        """Remove stale temporary names this seam may own.

        Only for this seam's own destinations, in each destination's own
        directory, and only names that open as a regular file of ours with
        exactly one link, or with a second link that is the destination itself
        (the crash witness). Symlinks, devices, foreign-owned files and a hard
        link to anything else are left alone. A name that is *another configured
        destination's file name* is never removed, whatever it looks like, and
        neither is a temporary name another live process still holds
        (``flock``). Returns the names removed, for logging and tests. Never
        raises: a directory that cannot be listed, or an entry that changes
        between listing and opening, is skipped.
        """
        removed: list[str] = []
        # Every configured destination's file name, per directory: the reap of
        # one destination must never be able to remove another's live file.
        protected: dict[str, set[str]] = {}
        for spec in self.destinations.values():
            protected.setdefault(spec.directory, set()).add(spec.basename)
        seen_dirs: set[str] = set()
        for spec in self.destinations.values():
            if spec.directory in seen_dirs:  # pragma: no cover - duplicate dirs
                continue
            seen_dirs.add(spec.directory)
            try:
                dir_fd = _open_parent(spec)
            except SecretDeliveryError:  # pragma: no cover - validated at load
                continue
            try:
                try:
                    entries = os.listdir(dir_fd)
                except OSError:  # pragma: no cover - unlistable directory
                    continue
                for name in self._reapable(spec, entries):
                    if name in protected[spec.directory]:
                        continue  # another destination's file, not a temp
                    if _unlink_if_private_regular_file(
                        name,
                        dir_fd,
                        protect=spec.basename,
                        single_link_ok=_temp_shape_for(spec.basename, name) == "current",
                    ):
                        removed.append(name)
            finally:
                os.close(dir_fd)
        return removed

    @staticmethod
    def _reapable(spec: DestinationSpec, entries: Iterable[str]) -> list[str]:
        """Candidate stale temp names of ``spec`` among ``entries`` (same directory).

        Exact pattern only (see :func:`_is_temp_for`): ``entries`` is the listing
        of ``spec.directory``, and a name that is another destination's file, or
        any other name, is never a candidate. Candidates are still only *names*:
        the caller opens and ``fstat``s each before unlinking it.
        """
        out = []
        for name in entries:
            if _is_temp_for(spec.basename, name):
                out.append(name)
        return sorted(out)

    def names(self) -> list[str]:
        return sorted(self.destinations)

    def describe(self) -> dict[str, Any]:
        return {
            "configured": True,
            "destinations": [spec.describe() for spec in self.destinations.values()],
        }

    def deliver(
        self,
        *,
        destination: str,
        value: str,
        replace: bool = False,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Copy ``value`` to the configured destination ``destination``.

        Returns non-secret metadata. Raises :class:`SecretDeliveryError` when the
        destination is not configured, the target is in an unsafe state, or the
        write fails.
        """
        spec = self.destinations.get(destination) if isinstance(destination, str) else None
        if spec is None:
            configured = ", ".join(self.names()) or "none"
            raise SecretDeliveryError(
                f"destination {destination!r} is not configured on this server. "
                f"Configured destinations: {configured}. The operator chooses "
                f"destinations in {ENV_SECRET_DESTINATIONS}; a call cannot add one."
            )
        raw = _secret_bytes(value)
        digest = hashlib.sha256(raw).hexdigest()
        if not isinstance(replace, bool) or not isinstance(dry_run, bool):
            raise SecretDeliveryError("replace and dry_run must be booleans")

        dir_fd = _open_parent(spec)
        try:
            # A crash in an earlier delivery can leave a temp name; reap before
            # the content check so a retry sees a clean directory. Safe on a
            # populated directory: only regular files of ours are removed, and a
            # name another live writer still holds (flock) is left alone, as is
            # another configured destination's file.
            protected = {other.basename for other in self.destinations.values()
                         if other.directory == spec.directory}
            for stale in self._reapable(spec, _listdir(dir_fd)):
                if stale in protected:
                    continue
                _unlink_if_private_regular_file(
                    stale,
                    dir_fd,
                    protect=spec.basename,
                    single_link_ok=_temp_shape_for(spec.basename, stale) == "current",
                )
            current = _read_target(spec, dir_fd)
            if current is not None and not replace and not dry_run:
                # Occupied and no explicit replace: refuse whatever the content
                # is. Equal bytes do not make an issuance safe to retry — this
                # server cannot know whether asking the provider again returns
                # the same value or rotates (invalidates) the one on disk — and
                # a caller that lost a response does not have those bytes to
                # compare with in the first place.
                raise SecretDeliveryError(
                    f"destination {spec.name!r}: {spec.path!r} already holds a "
                    "credential and replace was not set (pass replace=true to rotate "
                    "it deliberately). The destination is unchanged and nothing was "
                    "issued; read the file to learn what it holds."
                )
            if dry_run:
                outcome, effect = "would-deliver", "none"
            else:
                created = current is None
                temp, temp_fd = self._write_temp(spec, dir_fd, raw)
                try:
                    self._commit(spec, dir_fd, temp, replace=replace)
                except BaseException as exc:
                    # ``_commit`` sets ``committed`` when the target name already
                    # holds the new content. Only a failure *before* the put may
                    # remove the temp file; after it, a removal is pointless and
                    # could confuse the "what exists?" answer, so it is skipped.
                    if not getattr(exc, "committed", False):
                        _unlink_quietly(temp, dir_fd)
                    raise
                finally:
                    # Forgetting the name *and* closing its descriptor releases
                    # the writer lock. Order matters: the name stays marked live
                    # while a reap in this process could still judge it, and the
                    # failed-unlink path leaves no stale entry behind.
                    _close_quietly(temp_fd)
                    LIVE_DELIVERY_TEMPS.discard(temp)
                outcome = "delivered"
                effect = "created" if created else "replaced"
        finally:
            os.close(dir_fd)

        return {
            # ``secretFile`` is the key every secret-returning tool already
            # returned for a sink delivery; keeping it means a consumer-side
            # operator sees one shape regardless of which mechanism wrote it.
            "secretFile": spec.path,
            "destination": spec.name,
            "destinationPath": spec.path,
            "deliveryMode": DEFAULT_DELIVERY_MODE,
            "outcome": outcome,
            "effect": effect,
            "secretBytes": len(raw),
            "secretSha256Prefix": digest[:16],
            # ``alreadyCurrent`` is kept (always false under the occupied-refusal
            # rule) so a consumer parsing an older result shape does not break;
            # it is no longer a field this server can produce.
            "alreadyCurrent": False,
            "dryRun": bool(dry_run),
            "replaced": effect == "replaced",
            "materialReturned": False,
            "consumerAcknowledged": False,
            "note": _NOTE[outcome],
        }

    # -- internals -----------------------------------------------------------

    def _write_temp(self, spec: DestinationSpec, dir_fd: int, raw: bytes) -> tuple[str, int]:
        """Create, write, fsync and lock a private temp file next to the target.

        Returns ``(name, fd)``; the caller keeps the fd open until the commit is
        done, because an exclusive ``flock`` on it is what tells any concurrent
        reaper (in this process or another) that the name belongs to a live
        writer. A reaper only removes a name it can lock itself, so a temp file
        being written is never removed out from under its writer.

        The name is ``.<basename>-<32 hex>.secret.tmp`` with no pid: after
        a restart a pid says nothing (and can be reused), so the crash witness is
        identified by *provenance* — the name's token is random, and the link
        count plus inode identity (see :func:`_delivery_witness_links`) prove
        that the name is a second link to the destination this seam itself put
        there.
        """
        for _ in range(8):
            temp = _temp_basename(spec.basename, _secrets.token_hex(16))
            if temp in LIVE_DELIVERY_TEMPS:  # pragma: no cover - random collision
                continue
            try:
                fd = os.open(
                    temp,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC,
                    0o600,
                    dir_fd=dir_fd,
                )
                break
            except FileExistsError:
                continue  # collision with a random name: try another
            except OSError as exc:
                raise SecretDeliveryError(
                    f"destination {spec.name!r}: could not create a temporary file in "
                    f"{spec.directory!r} ({exc.strerror}); the destination is unchanged",
                ) from None
        else:  # pragma: no cover - 8 random collisions are not a real scenario
            raise SecretDeliveryError(
                f"destination {spec.name!r}: could not create a unique temporary file"
            )
        # Take the writer lock first, then write. Failing to take it (a
        # filesystem without flock) is not fatal: the lock is a courtesy to
        # concurrent reapers, and this process's own reap excludes its live
        # writers by name as well.
        _flock_exclusive(fd)
        LIVE_DELIVERY_TEMPS.add(temp)
        written = False
        try:
            if self.fault is not None:
                self.fault("write", temp)
            view = memoryview(raw)
            offset = 0
            while offset < len(view):
                chunk = os.write(fd, view[offset:])
                if chunk <= 0:  # pragma: no cover - os.write raises instead
                    raise OSError(errno.EIO, "short write")
                offset += chunk
                written = True
            if self.fault is not None:
                self.fault("fsync", temp)
            os.fsync(fd)
        except OSError as exc:
            _close_quietly(fd)
            LIVE_DELIVERY_TEMPS.discard(temp)
            _unlink_quietly(temp, dir_fd)
            detail = (
                "the temporary file was removed; the destination file itself was not "
                "modified"
                if written
                else "no secret bytes were written"
            )
            raise SecretDeliveryError(
                f"destination {spec.name!r}: could not write the temporary file "
                f"({exc.strerror or type(exc).__name__}); {detail}",
            ) from None
        return temp, fd

    def _commit(self, spec: DestinationSpec, dir_fd: int, temp: str, *, replace: bool) -> None:
        """Put ``temp`` at the target name atomically, then fsync the directory.

        Creating a destination that does not exist uses ``os.link`` of the
        private temp file onto the target name, which fails with ``EEXIST`` if
        anything appeared there in the meantime — so the no-replacement rule
        holds against a concurrent writer, not just against the check that ran
        moments earlier. A replacement uses ``os.replace``, the atomic rename.
        The temporary name is unlinked afterwards; a crash between the put and
        that unlink leaves a stale temp (reaped on the next delivery).

        Once the put has succeeded the error contract changes: any later
        failure (the unlink, or the directory fsync) raises with
        ``committed=True`` so the caller is told the destination *does* hold the
        secret and is not invited to retry into the same file.
        """
        try:
            if self.fault is not None:
                self.fault("commit", temp)
            if replace:
                os.replace(temp, spec.basename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            else:
                os.link(
                    temp,
                    spec.basename,
                    src_dir_fd=dir_fd,
                    dst_dir_fd=dir_fd,
                    follow_symlinks=False,
                )
        except FileExistsError:
            raise SecretDeliveryError(
                f"destination {spec.name!r}: {spec.path!r} was created by another writer "
                "while this delivery was in progress and replace was not set; the "
                "destination is unchanged",
            ) from None
        except OSError as exc:
            # ``os.replace`` is atomic, so a raise means nothing was moved.
            raise SecretDeliveryError(
                f"destination {spec.name!r}: could not move the new content into "
                f"{spec.path!r} ({exc.strerror or type(exc).__name__}); the destination "
                "is unchanged",
            ) from None

        # -- from here on the destination name holds the new secret ----------
        if not replace:
            try:
                os.unlink(temp, dir_fd=dir_fd)
            except OSError as exc:
                # The secret is safe at the target; only the redundant temp name
                # outlived it. Report the commit, not a lost credential.
                raise SecretDeliveryError(
                    f"destination {spec.name!r}: {spec.path!r} now holds the new secret, "
                    f"but the temporary file {temp!r} could not be removed "
                    f"({exc.strerror or type(exc).__name__}). The credential is in place; "
                    "the stale temporary name is a second copy of the same bytes and is "
                    "removed automatically on the next delivery to this destination.",
                    committed=True,
                ) from None
        try:
            if self.fault is not None:
                self.fault("fsync-dir", temp)
            os.fsync(dir_fd)
        except OSError as exc:
            raise SecretDeliveryError(
                f"destination {spec.name!r}: {spec.path!r} now holds the new secret, "
                f"but the directory fsync failed ({exc.strerror or type(exc).__name__}). "
                "The credential is in place and usable where it landed, but the write "
                "is unconfirmed durable across a power loss or crash of this host (it "
                "may be lost on a crash). "
                "Do not issue another credential for this consumer — re-running the "
                "same call would rewrite the destination with a different secret.",
                committed=True,
            ) from None


_NOTE: dict[str, str] = {
    "delivered": (
        "The destination file now holds the secret, written atomically from the "
        "secret sink. This server has not verified that any consumer has read or "
        "loaded it."
    ),
    "would-deliver": (
        "dry run: the destination would be created or replaced. Nothing was written."
    ),
    "destination-exists": (
        "The destination file already holds a credential and replace was not set. "
        "Nothing was written. Pass replace=true to rotate it deliberately (the "
        "consumer may need to be restarted to pick up new content)."
    ),
}


def _secret_bytes(value: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise SecretDeliveryError("the secret to deliver is empty")
    try:
        raw = value.encode("utf-8")
    except UnicodeEncodeError:
        raise SecretDeliveryError("the secret to deliver is not valid UTF-8") from None
    if len(raw) > MAX_SECRET_BYTES:
        raise SecretDeliveryError(
            f"the secret is larger than {MAX_SECRET_BYTES} bytes"
        )
    return raw


def _inspect_inode(spec: DestinationSpec, dir_fd: int) -> tuple[int, int] | None:
    """``(st_dev, st_ino)`` of the destination's current file, or ``None`` if absent.

    Cheap identity read for the witness check: it does not read the content and
    does not apply the delivery's safety verdict (``_read_target`` does, and the
    preflight already ran it).
    """
    try:
        st = os.stat(spec.basename, dir_fd=dir_fd, follow_symlinks=False)
    except OSError:
        return None
    return (st.st_dev, st.st_ino)


def _delivery_witness_links(spec: DestinationSpec, dir_fd: int) -> list[str]:
    """Temp names that provably hold the *same inode* as this destination.

    This is the crash witness of the M1 window (a ``SIGKILL`` between the
    atomic put and the temp unlink): the destination exists with ``nlink >= 2``
    and one of its links is a temp name this seam created.

    A name counts only when **all** of these hold, checked on descriptors:

    * it is exactly one temporary name for this destination
      (:func:`_is_temp_for`) in the destination's own directory;
    * it opens ``O_NOFOLLOW`` as a regular file of ours (this uid or root);
    * its ``(st_dev, st_ino)`` equals the destination's — so it *is* a link to
      the target, not a file that merely looks like a temp;
    * the target's ``st_nlink >= 2`` — so removing this link can never remove
      the last link to the secret;
    * no live writer holds it (we can take the exclusive ``flock``), so it is
      not a delivery in progress.

    Anything else — a stray single-link temp from a crash before the put, a
    file planted by anyone, a hard link to some other inode — is **not** a
    witness: preflight must refuse an occupied destination instead of calling
    the provider. Returns the names, for the reap; ``[]`` means "no recovery".
    """
    directory_link: tuple[int, int] | None = None
    out: list[str] = []
    for name in SecretDeliverySeam._reapable(spec, _listdir(dir_fd)):
        try:
            fd = os.open(
                name,
                os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | getattr(os, "O_NONBLOCK", 0),
                dir_fd=dir_fd,
            )
        except OSError:
            continue
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid not in (_owner_uid(), 0):
                continue
            if directory_link is None:
                directory_link = _inspect_inode(spec, dir_fd)
            if directory_link is None or (st.st_dev, st.st_ino) != directory_link:
                continue
            if st.st_nlink < 2:
                continue
            if name in LIVE_DELIVERY_TEMPS:
                continue  # this process's own delivery is still writing it
            if not _flock_exclusive(fd):
                continue  # a live writer owns this name; not a stale witness
        finally:
            os.close(fd)
        out.append(name)
    return out


def _same_file(name: str, other: str, dir_fd: int) -> bool:
    try:
        a = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        b = os.stat(other, dir_fd=dir_fd, follow_symlinks=False)
    except OSError:
        return False
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


def _read_target(spec: DestinationSpec, dir_fd: int) -> bytes | None:
    """Return the target's current content, or ``None`` if it does not exist.

    Refuses a target that is a symlink, a hard link (nlink > 1), a directory, a
    FIFO or a device, and one owned by neither this uid nor root or readable by
    group/others. Uses ``O_NOFOLLOW`` and ``fstat`` on the opened descriptor.
    The one extra link that is not refused is this destination's own stale temp
    name (the crash witness, proven by inode): that file is readable, and the
    caller still refuses to issue into it without ``replace: true``.
    """
    try:
        fd = os.open(
            spec.basename,
            os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | getattr(os, "O_NONBLOCK", 0),
            dir_fd=dir_fd,
        )
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SecretDeliveryError(
                f"destination {spec.name!r}: {spec.path!r} is a symlink; refusing to "
                "read or replace through it"
            ) from None
        raise SecretDeliveryError(
            f"destination {spec.name!r}: {spec.path!r} cannot be opened "
            f"({exc.strerror})"
        ) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SecretDeliveryError(
                f"destination {spec.name!r}: {spec.path!r} is not a regular file"
            )
        if st.st_nlink > 1:
            # The only acceptable extra link is this destination's own stale
            # temp (a crash between put and unlink); anything else is refused.
            own = set(_delivery_witness_links(spec, dir_fd))
            if st.st_nlink - len(own) > 1:
                raise SecretDeliveryError(
                    f"destination {spec.name!r}: {spec.path!r} has {st.st_nlink} hard links; "
                    "excluding further links is the point, so refusing"
                )
        if st.st_mode & 0o077:
            raise SecretDeliveryError(
                f"destination {spec.name!r}: {spec.path!r} is accessible by group or "
                f"others (mode {oct(st.st_mode & 0o777)}); expected 0600 or stricter"
            )
        uid = _owner_uid()
        if st.st_uid not in (uid, 0):
            raise SecretDeliveryError(
                f"destination {spec.name!r}: {spec.path!r} is owned by uid {st.st_uid}; "
                f"this process is uid {uid}"
            )
        if st.st_size > MAX_SECRET_BYTES:
            # Content comparison is bounded like a delivery; an oversized existing
            # file is not something this seam wrote, so it is refused rather than
            # read whole.
            raise SecretDeliveryError(
                f"destination {spec.name!r}: {spec.path!r} is larger than "
                f"{MAX_SECRET_BYTES} bytes; refusing to treat it as a delivery target"
            )
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_destination_bytes(spec: DestinationSpec) -> bytes | None:
    """The destination's current content, or ``None`` when it does not exist.

    Public so a caller (the plan preview) can compare without duplicating the
    safety checks; it performs exactly the same open and ``fstat`` checks as a
    delivery and raises :class:`SecretDeliveryError` for an unsafe target. A
    target carrying its own stale crash-witness link is readable (the link is
    proven by inode); the decision not to issue into it is the caller's.
    """
    dir_fd = _open_parent(spec)
    try:
        return _read_target(spec, dir_fd)
    finally:
        os.close(dir_fd)


def recovery_witness(spec: DestinationSpec) -> str | None:
    """The temp name that *proves* this destination's delivery was interrupted.

    Proof is identity, not name shape: the destination must be a regular file of
    ours with ``nlink >= 2`` and one of its temporary names must be a link to
    *that same inode*. When it returns a name, the destination very likely
    already holds what the interrupted delivery put there.

    This is **evidence, not permission**. It never authorises a provider call:
    the destination is occupied, so a delivery without ``replace: true`` is
    refused exactly like any other occupied one. It is used to explain that
    refusal honestly and to recognise the leftover link as ours when reading or
    reaping (so the file can be inspected and the link removed).

    A temp name that merely matches the pattern — left by a crash *before* the
    put, by a failed cleanup of a temp that was never linked, or planted by
    someone — is a different inode and proves nothing; it returns ``None``, and
    for a destination whose directory cannot be opened.
    """
    try:
        dir_fd = _open_parent(spec)
    except SecretDeliveryError:
        return None
    try:
        for name in _delivery_witness_links(spec, dir_fd):
            return name
    finally:
        os.close(dir_fd)
    return None


def _unlink_quietly(name: str, dir_fd: int) -> None:
    try:
        os.unlink(name, dir_fd=dir_fd)
    except OSError:  # pragma: no cover - best effort cleanup of our own temp file
        pass


def _close_quietly(fd: int | None) -> None:
    if fd is None:  # pragma: no cover - nothing to close
        return
    try:
        os.close(fd)
    except OSError:  # pragma: no cover - an already-closed descriptor
        pass


def _flock_exclusive(fd: int) -> bool:
    """Try to take this process's exclusive advisory lock on ``fd``.

    Returns False when another holder exists, or when the platform cannot lock
    at all (then callers fall back to the descriptor checks, which are still
    atomic). A descriptor is locked for its whole lifetime, so the lock marks
    a *live writer* exactly as long as the writer keeps the fd open. Locks are
    per-process: within one process a reap can take the lock of a temp its own
    delivery is writing, so callers inside a delivery exclude their own live
    temp names by name as well.
    """
    if not hasattr(fcntl, "flock"):
        return True  # pragma: no cover - non-POSIX
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    return True


def _live_writer_holds(name: str, dir_fd: int) -> bool:
    """Whether a live writer (in another process) holds ``name`` open and locked.

    Opened ``O_NOFOLLOW`` and only after the caller's own descriptor checks, so
    this cannot succeed on a planted symlink or a device.
    """
    try:
        fd = os.open(
            name,
            os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | getattr(os, "O_NONBLOCK", 0),
            dir_fd=dir_fd,
        )
    except OSError:
        return False
    try:
        return not _flock_exclusive(fd)
    finally:
        os.close(fd)


def _listdir(dir_fd: int) -> list[str]:
    """Names in the directory, or none if it cannot be listed."""
    try:
        return os.listdir(dir_fd)
    except OSError:  # pragma: no cover - an unlistable directory has nothing to reap
        return []


def _unlink_if_private_regular_file(
    name: str, dir_fd: int, *, protect: str | None = None, single_link_ok: bool = True
) -> bool:
    """Unlink ``name`` only if it is a regular file this seam may remove.

    The name is opened ``O_NOFOLLOW`` (so a symlink planted at it is refused
    with ``ELOOP`` rather than followed) and ``O_NONBLOCK`` (so a FIFO cannot
    block the open), then ``fstat``ed on that descriptor: a non-regular file, a
    file owned by neither this uid nor root, or one with more than one link
    **that is not also the destination's own inode** is left alone. A file a
    live writer still holds (exclusive ``flock`` taken elsewhere) is left
    alone too, so cleanup can never pull the file out from under a delivery
    that is still writing it.

    The one extra-link exception is the M1 state: a crash between the atomic
    put and the temp unlink leaves the temp hard-linked to ``protect`` (the
    target). That name is a pure duplicate of the target, so it is removed — but
    only while the target still has the second link (``st_nlink >= 2``), so this
    can never remove the last link to the secret. The unlink is
    ``dir_fd``-relative, so it removes the name in the checked directory and
    nothing else. Returns True only when this call removed the name.
    """
    try:
        fd = os.open(
            name,
            os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | getattr(os, "O_NONBLOCK", 0),
            dir_fd=dir_fd,
        )
    except OSError:
        # Missing, a symlink (ELOOP), a directory (EISDIR), not permitted, or a
        # transient descriptor shortage: all mean "not something this reap may
        # remove". Never let one such name abort a reap that was asked to tidy a
        # directory — the caller's message promises it will be removed.
        return False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid not in (_owner_uid(), 0):
            return False
        if st.st_nlink != 1:
            if protect is None or st.st_nlink < 2 or not _same_file(name, protect, dir_fd):
                return False
        elif not single_link_ok:
            # A single-link name of an *earlier release's* shape: it cannot be
            # proven to be ours (that release also put the pid in it, and any
            # file could carry the shape), so it is left in place. Only a name
            # this release writes, or a proven link to the destination, is ours
            # to remove.
            return False
    except OSError:  # pragma: no cover - fstat on our own descriptor
        return False
    finally:
        os.close(fd)
    if name in LIVE_DELIVERY_TEMPS:
        return False  # this process's own delivery is still writing it
    if _live_writer_holds(name, dir_fd):
        return False  # another process's delivery still owns this name
    try:
        os.unlink(name, dir_fd=dir_fd)
    except OSError:
        # Lost a race with another reaper, or the unlink itself is failing for a
        # reason that outlives this call (EIO, EACCES on a sticky directory…).
        # This is cleanup, and it must never turn a delivery into a failure: the
        # destination itself is fine, and the "removed on the next delivery"
        # message stays true because the next attempt runs this again.
        return False
    return True


def destination_names(specs: Iterable[DestinationSpec]) -> list[str]:
    return sorted(spec.name for spec in specs)