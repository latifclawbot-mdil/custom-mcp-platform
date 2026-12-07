"""Runtime configuration for the unified Play Console MCP server.

Two package scopes, both fail closed
------------------------------------
Reading and writing are configured by **two independent allowlists**:

``PLAY_UNIFIED_READ_PACKAGES``
    The packages the GET-only read tools may touch. Required and non-empty.

``PLAY_UNIFIED_WRITE_PACKAGES``
    The packages the non-financial write tools may touch. Required to be
    present; it may be explicitly empty, which means "this process writes
    nothing".

They are independent on purpose. The predecessor servers each had their own
list, and a merged server with a single list silently promoted every read-only
target to a writable one: an operator who configured ``com.example.app`` for
reading suddenly had a server that would stage changes to it. That is the exact
widening this module refuses to repeat. Neither list is ever derived from the
other, and a package in the read list is **not** writable unless it also appears
in the write list.

A write-only package (writable, not readable through a read tool) is legal: the
verification read-back after a write is authorised by the write scope, not by
the read scope, so the two directions stay independent without leaving writes
unverified.

Everything is read once from the environment. Credentials are resolved lazily, so
``initialize`` and ``tools/list`` work with no credential present (useful for
tool discovery / LiteLLM registration). Secrets are never in ``repr`` output or
tool results.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Mapping

from .validation import ValidationError, validate_package_name

__all__ = ["Settings", "SettingsError", "load_settings"]

READ_ALLOWLIST_ENV = "PLAY_UNIFIED_READ_PACKAGES"
WRITE_ALLOWLIST_ENV = "PLAY_UNIFIED_WRITE_PACKAGES"
CREDENTIALS_ENV = "PLAY_UNIFIED_CREDENTIALS_FILE"
SUBJECT_ENV = "PLAY_UNIFIED_SUBJECT"
TIMEOUT_ENV = "PLAY_UNIFIED_REQUEST_TIMEOUT"
MAX_PAGE_SIZE_ENV = "PLAY_UNIFIED_MAX_PAGE_SIZE"
MAX_REPLY_LENGTH_ENV = "PLAY_UNIFIED_MAX_REPLY_LENGTH"
ENABLE_ARTIFACT_UPLOAD_ENV = "PLAY_UNIFIED_ENABLE_ARTIFACT_UPLOAD"
ENABLE_RELEASE_GATE_ENV = "PLAY_UNIFIED_ENABLE_RELEASE_GATE"
USER_PROJECT_ENV = "PLAY_UNIFIED_USER_PROJECT"
#: The single-list variable an earlier revision of this server used. It is
#: refused rather than migrated: mapping it to both scopes would recreate the
#: exact widening this module exists to prevent, and mapping it to one scope
#: would silently drop authority the operator believes is configured.
SUPERSEDED_ALLOWLIST_ENV = "PLAY_UNIFIED_ALLOWED_PACKAGES"
#: Allowlist variables from the two servers this one replaces, each checked
#: against the scope it used to control. They are **not** merged: a leftover one
#: naming a package outside its own new scope is a startup error. Silently
#: ignoring it would let an operator believe a package is still readable (or
#: writable) after a migration that dropped it.
LEGACY_READ_ALLOWLIST_ENV = "PLAY_CONSOLE_ALLOWED_PACKAGES"
LEGACY_WRITE_ALLOWLIST_ENV = "PLAY_WRITER_ALLOWED_PACKAGES"
LEGACY_ALLOWLIST_ENVS = (LEGACY_READ_ALLOWLIST_ENV, LEGACY_WRITE_ALLOWLIST_ENV)
#: Loopback-only base override, so an end-to-end test can point a subprocess at
#: an in-process fake upstream. Any non-loopback value is a startup error; there
#: is no way to aim production at a host other than Google.
TEST_LOOPBACK_BASE_ENV = "PLAY_UNIFIED_TEST_LOOPBACK_BASE"
#: Static bearer token for an end-to-end test against the loopback fake. Only
#: honoured together with ``PLAY_UNIFIED_TEST_LOOPBACK_BASE``; setting it without
#: a loopback base is a startup error, so it can never be used against Google.
TEST_STATIC_TOKEN_ENV = "PLAY_UNIFIED_TEST_STATIC_TOKEN"

DEFAULT_TIMEOUT = 20.0
DEFAULT_MAX_PAGE_SIZE = 100
DEFAULT_MAX_REPLY_LENGTH = 350
#: Upper bound on the configured review-reply length, and therefore on the
#: advertised ``reply_text.maxLength``. It is the Android Publisher limit (the
#: API refuses a longer developer reply); configuration may lower it but never
#: raise it past the API's own cap.
MAX_REPLY_LENGTH_CEILING = 350

_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off", ""}


class SettingsError(RuntimeError):
    """Invalid or unsafe server configuration."""


@dataclass(frozen=True, repr=False)
class Settings:
    """Resolved, immutable server configuration.

    ``read_packages`` and ``write_packages`` are the two hard allowlists. An
    empty read list cannot be constructed through :func:`load_settings`; an
    empty write list is a deliberate "no writes" configuration and every write
    tool refuses with a message naming the write variable.

    ``enable_artifact_upload`` gates the binary upload operations (bundle/apk
    staging, images and deobfuscation files). ``enable_release_gate`` gates the
    two track methods. Both default to **off**, exactly as the writer server had
    them, so the shipped default surface cannot stage a release or upload a
    binary. Nothing in either gate can publish: there is no commit tool.
    """

    read_packages: frozenset[str] = field(default_factory=frozenset)
    write_packages: frozenset[str] = field(default_factory=frozenset)
    credentials_path: str | None = None
    subject: str | None = None
    request_timeout: float = DEFAULT_TIMEOUT
    max_page_size: int = DEFAULT_MAX_PAGE_SIZE
    max_reply_length: int = DEFAULT_MAX_REPLY_LENGTH
    enable_artifact_upload: bool = False
    enable_release_gate: bool = False
    test_loopback_base: str | None = None
    test_static_token: str | None = None
    user_project: str | None = None

    def __repr__(self) -> str:  # pragma: no cover - trivial
        return (
            f"Settings(read_packages={len(self.read_packages)}, "
            f"write_packages={len(self.write_packages)}, "
            f"credentials=<redacted>, subject=<redacted>, "
            f"request_timeout={self.request_timeout}, "
            f"max_page_size={self.max_page_size}, "
            f"max_reply_length={self.max_reply_length}, "
            f"enable_artifact_upload={self.enable_artifact_upload}, "
            f"enable_release_gate={self.enable_release_gate}, "
            f"test_loopback_base={'set' if self.test_loopback_base else 'unset'})"
        )

    __str__ = __repr__

    def require_readable_package(self, package_name: str) -> str:
        """Validate a package name and confirm the read scope covers it.

        Used by every GET-only read tool. The message names the package and the
        variable but never the list, so a caller cannot enumerate it by probing.
        """
        validated = self._validate_package(package_name)
        if validated not in self.read_packages:
            raise SettingsError(
                f"package {validated!r} is not in {READ_ALLOWLIST_ENV}; refusing "
                "to read it"
            )
        return validated

    def require_writable_package(self, package_name: str) -> str:
        """Validate a package name and confirm the write scope covers it.

        Used by every write tool. A package that is readable but not writable is
        refused here, before any credential is acquired or request is sent.
        """
        validated = self._validate_package(package_name)
        if validated not in self.write_packages:
            raise SettingsError(
                f"package {validated!r} is not in {WRITE_ALLOWLIST_ENV}; "
                "refusing to modify it"
            )
        return validated

    @staticmethod
    def _validate_package(package_name: str) -> str:
        try:
            return validate_package_name(package_name)
        except ValidationError as exc:
            raise SettingsError(f"invalid package_name: {exc}") from exc

    def clamp_page_size(self, requested: int | None) -> int:
        """Apply a hard upper bound to a caller-requested page size."""
        if requested is None:
            return self.max_page_size
        if isinstance(requested, bool) or not isinstance(requested, int):
            raise SettingsError("max_results must be an integer")
        if requested < 1:
            raise SettingsError("max_results must be at least 1")
        return min(requested, self.max_page_size)

    def require_artifact_upload_enabled(self, operation: str) -> None:
        """Fail closed on a binary-upload operation when the gate is off."""
        if not self.enable_artifact_upload:
            raise SettingsError(
                f"{operation} is disabled by configuration; set "
                f"{ENABLE_ARTIFACT_UPLOAD_ENV}=true to enable binary uploads"
            )

    def require_release_gate_enabled(self, operation: str) -> None:
        """Fail closed on a release-gated operation when the gate is off.

        ``edits.tracks.update`` and ``edits.tracks.create`` are the two methods
        that decide what a release would ship. They are off unless an operator
        deliberately turns them on. (``edits.commit`` is not gated — it is
        disabled outright; see ``policy.DISABLED_METHODS``.)
        """
        if not self.enable_release_gate:
            raise SettingsError(
                f"{operation} is disabled by configuration; set "
                f"{ENABLE_RELEASE_GATE_ENV}=true to enable the release gate"
            )


def _parse_timeout(raw: str | None) -> float:
    if raw is None or raw.strip() == "":
        return DEFAULT_TIMEOUT
    try:
        value = float(raw)
    except (TypeError, ValueError) as exc:
        raise SettingsError(f"{TIMEOUT_ENV} must be a number of seconds") from exc
    if not (0.1 <= value <= 300.0):
        raise SettingsError(f"{TIMEOUT_ENV} must be between 0.1 and 300 seconds")
    return value


def _parse_int(raw: str | None, env_name: str, default: int, low: int, high: int) -> int:
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise SettingsError(f"{env_name} must be an integer") from exc
    if not (low <= value <= high):
        raise SettingsError(f"{env_name} must be between {low} and {high}")
    return value


def _parse_bool(raw: str | None, env_name: str) -> bool:
    """Unambiguous booleans only. A typo is a startup error, not a silent off."""
    if raw is None:
        return False
    value = raw.strip().lower()
    if value in _TRUE:
        return True
    if value in _FALSE:
        return False
    raise SettingsError(
        f"{env_name} must be one of: true/false/1/0/yes/no/on/off"
    )


def _parse_loopback_base(raw: str | None) -> str | None:
    """Accept a base URL only if it is loopback; refuse anything else loudly."""
    if raw is None or raw.strip() == "":
        return None
    from urllib.parse import urlparse

    value = raw.strip()
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or (parsed.hostname or "").lower() not in {
        "127.0.0.1", "::1", "localhost"
    }:
        raise SettingsError(
            f"{TEST_LOOPBACK_BASE_ENV} must point at a loopback address; the "
            "Android Publisher API host is fixed and cannot be redirected"
        )
    return value.rstrip("/")


def _parse_static_token(raw: str | None, loopback_base: str | None) -> str | None:
    """A static test token is only legal alongside a loopback base."""
    if raw is None or raw.strip() == "":
        return None
    if not loopback_base:
        raise SettingsError(
            f"{TEST_STATIC_TOKEN_ENV} is only valid together with "
            f"{TEST_LOOPBACK_BASE_ENV}; refusing to start with a static token "
            "for the real API host"
        )
    return raw.strip()


def _parse_package_list(raw: str | None, env_name: str) -> frozenset[str]:
    """Parse one comma-separated allowlist. ``None`` means "variable absent"."""
    if raw is None:
        raise SettingsError(
            f"{env_name} is required: list the Android package names this "
            "server may use for this direction, comma-separated. It is never "
            "derived from the other direction's list."
        )
    packages: set[str] = set()
    for chunk in raw.split(","):
        candidate = chunk.strip()
        if not candidate:
            continue
        try:
            packages.add(validate_package_name(candidate))
        except ValidationError as exc:
            raise SettingsError(
                f"invalid package in {env_name}: {candidate!r} ({exc})"
            ) from exc
    return frozenset(packages)


def _check_superseded_allowlist(env: Mapping[str, str]) -> None:
    """Refuse the old single list instead of guessing which scope it meant."""
    raw = env.get(SUPERSEDED_ALLOWLIST_ENV)
    if raw is None or raw.strip() == "":
        return
    raise SettingsError(
        f"{SUPERSEDED_ALLOWLIST_ENV} is no longer read: it granted write "
        "access to every package it listed. Replace it with "
        f"{READ_ALLOWLIST_ENV} and {WRITE_ALLOWLIST_ENV}; they are configured "
        "independently and neither is derived from the other."
    )


def _parse_legacy_list(raw: str, env_name: str) -> frozenset[str]:
    legacy: set[str] = set()
    for chunk in raw.split(","):
        candidate = chunk.strip()
        if not candidate:
            continue
        try:
            legacy.add(validate_package_name(candidate))
        except ValidationError as exc:
            raise SettingsError(
                f"invalid package in legacy {env_name}: {candidate!r} ({exc})"
            ) from exc
    return frozenset(legacy)


def _check_legacy_allowlists(env: Mapping[str, str], *,
                             read_packages: frozenset[str],
                             write_packages: frozenset[str]) -> None:
    """Refuse a leftover predecessor allowlist naming a package its scope lost.

    Each legacy variable is checked against the scope it used to control — the
    read server's list against the read scope, the writer's against the write
    scope. It is not merged (merging would widen authority on the strength of a
    variable this server does not own) and not ignored (an operator who dropped
    a package would otherwise get a server that quietly refuses it).
    """
    checks = (
        (LEGACY_READ_ALLOWLIST_ENV, read_packages, READ_ALLOWLIST_ENV),
        (LEGACY_WRITE_ALLOWLIST_ENV, write_packages, WRITE_ALLOWLIST_ENV),
    )
    for legacy_name, packages, env_name in checks:
        raw = env.get(legacy_name)
        if raw is None or raw.strip() == "":
            continue
        missing = sorted(_parse_legacy_list(raw, legacy_name) - packages)
        if missing:
            raise SettingsError(
                f"legacy {legacy_name} lists package(s) {missing} that are not "
                f"in {env_name}. The unified server keeps separate read and "
                "write scopes; remove the legacy variable or add those packages "
                "to the matching scope deliberately."
            )


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    """Build :class:`Settings` from ``env`` (defaults to ``os.environ``).

    Fails closed: a missing read list, a missing write list, an empty read list
    or a malformed package is an error, never a permissive default; an
    unparseable gate value is an error, never "off"; the superseded single list
    and a leftover predecessor list naming a dropped package are errors.
    """
    env = os.environ if env is None else env

    _check_superseded_allowlist(env)
    read_packages = _parse_package_list(env.get(READ_ALLOWLIST_ENV), READ_ALLOWLIST_ENV)
    if not read_packages:
        raise SettingsError(
            f"{READ_ALLOWLIST_ENV} must list at least one package; the read "
            "allowlist may not be empty."
        )
    write_packages = _parse_package_list(env.get(WRITE_ALLOWLIST_ENV), WRITE_ALLOWLIST_ENV)
    _check_legacy_allowlists(env, read_packages=read_packages,
                             write_packages=write_packages)

    subject = env.get(SUBJECT_ENV) or None
    credentials_path = env.get(CREDENTIALS_ENV) or None
    if subject and not credentials_path:
        raise SettingsError(
            f"{SUBJECT_ENV} requires {CREDENTIALS_ENV}: domain-wide delegation "
            "only applies to a delegated service account."
        )

    loopback_base = _parse_loopback_base(env.get(TEST_LOOPBACK_BASE_ENV))
    return Settings(
        read_packages=read_packages,
        write_packages=write_packages,
        credentials_path=credentials_path,
        subject=subject,
        request_timeout=_parse_timeout(env.get(TIMEOUT_ENV)),
        max_page_size=_parse_int(env.get(MAX_PAGE_SIZE_ENV), MAX_PAGE_SIZE_ENV,
                                 DEFAULT_MAX_PAGE_SIZE, 1, 1000),
        max_reply_length=_parse_int(env.get(MAX_REPLY_LENGTH_ENV), MAX_REPLY_LENGTH_ENV,
                                    DEFAULT_MAX_REPLY_LENGTH, 1,
                                    MAX_REPLY_LENGTH_CEILING),
        enable_artifact_upload=_parse_bool(env.get(ENABLE_ARTIFACT_UPLOAD_ENV),
                                           ENABLE_ARTIFACT_UPLOAD_ENV),
        enable_release_gate=_parse_bool(env.get(ENABLE_RELEASE_GATE_ENV),
                                        ENABLE_RELEASE_GATE_ENV),
        test_loopback_base=loopback_base,
        test_static_token=_parse_static_token(env.get(TEST_STATIC_TOKEN_ENV), loopback_base),
        user_project=env.get(USER_PROJECT_ENV) or None,
    )
