"""Fail-closed property allowlists — one for reads, one for writes.

The allowlist is the single most important control in this server: it is what
stops an MCP caller from reading search performance for a property it was never
granted, and what stops a caller from mutating a property it may not touch.

Two design rules follow from that:

1. There is no permissive default. An empty or missing allowlist raises at
   construction time, so a misconfigured deployment cannot silently enumerate
   or mutate every property the credential can reach.
2. Matching is exact, after a *narrow* normalization. Normalization exists only
   to absorb the two ways the same property is legitimately spelled differently
   (case of a Domain property's host, and the optional trailing slash of a
   URL-prefix property). It never widens a match into a prefix or substring.

**Read and write are separate instances with separate variables.** Unifying the
two servers must not unify their permissions: a deployment can grant the read
tools visibility into properties the write tools may not mutate. A property in
``GSC_ALLOWED_SITES`` gains nothing for ``gsc_add_site``. The two classes below
are the same class with different configuration, not a hierarchy where one can
be substituted for the other.
"""

from __future__ import annotations

import os
from typing import Iterable, Mapping, Optional

from .errors import EmptyAllowlistError

READ_SITES_ENV = "GSC_ALLOWED_SITES"
WRITE_SITES_ENV = "GSC_WRITE_ALLOWED_SITES"


def normalize_property(value: str) -> str:
    """Normalize a Search Console property identifier for exact comparison.

    - ``sc-domain:`` (Domain) properties: the whole prefix and the host are
      lowercased (hosts are case-insensitive).
    - ``http(s)://`` (URL-prefix) properties: a trailing ``/`` is added if
      missing; the rest of the string is preserved byte-for-byte, because URL
      paths are case-sensitive.

    Any other scheme is returned stripped but otherwise untouched, so an
    unexpected format matches only itself (fail-closed rather than fail-open).
    """
    s = value.strip()
    if not s:
        raise EmptyAllowlistError("property identifier is empty")
    lowered = s.lower()
    if lowered.startswith("sc-domain:"):
        rest = s[len("sc-domain:") :]
        return "sc-domain:" + rest.lower()
    if lowered.startswith("http://") or lowered.startswith("https://"):
        return s if s.endswith("/") else s + "/"
    return s


class PropertyAllowlist:
    """An immutable set of exact property identifiers one half may act on.

    ``purpose`` is ``"read"`` or ``"write"``; it only selects the wording of the
    startup error and the rejection message, never the matching rule.
    """

    __slots__ = ("_entries", "_lookup", "_purpose", "_env_name")

    def __init__(
        self,
        entries: Iterable[str],
        *,
        purpose: str = "read",
        env_name: Optional[str] = None,
    ) -> None:
        if purpose not in ("read", "write"):
            raise ValueError(f"unknown allowlist purpose: {purpose!r}")
        self._purpose = purpose
        self._env_name = env_name or (WRITE_SITES_ENV if purpose == "write" else READ_SITES_ENV)
        normalized: list[str] = []
        for raw in entries:
            if not isinstance(raw, str) or not raw.strip():
                continue
            normalized.append(normalize_property(raw))
        if not normalized:
            if purpose == "write":
                message = (
                    f"no writable Search Console properties configured; set "
                    f"{self._env_name} to a comma-separated list of exact "
                    f"property identifiers (e.g. 'sc-domain:example.com,"
                    f"https://www.example.com/'). Refusing to start with an empty "
                    f"write allowlist."
                )
            else:
                message = (
                    f"no allowed Search Console properties configured; set "
                    f"{self._env_name} to a comma-separated list of exact "
                    f"property identifiers (e.g. 'sc-domain:example.com,"
                    f"https://www.example.com/'). Refusing to start with an empty "
                    f"allowlist."
                )
            raise EmptyAllowlistError(message)
        # Preserve author-declared order, drop duplicates.
        seen: dict[str, None] = {}
        for item in normalized:
            seen.setdefault(item, None)
        self._entries: tuple[str, ...] = tuple(seen)
        self._lookup = frozenset(self._entries)

    @classmethod
    def for_reads(cls, env: Optional[Mapping[str, str]] = None) -> "PropertyAllowlist":
        source = os.environ if env is None else env
        return cls(source.get(READ_SITES_ENV, "").split(","), purpose="read")

    @classmethod
    def for_writes(cls, env: Optional[Mapping[str, str]] = None) -> "PropertyAllowlist":
        source = os.environ if env is None else env
        return cls(source.get(WRITE_SITES_ENV, "").split(","), purpose="write")

    @property
    def purpose(self) -> str:
        return self._purpose

    @property
    def entries(self) -> tuple[str, ...]:
        """The normalized, de-duplicated allowed properties, in declared order."""
        return self._entries

    def contains(self, candidate: object) -> bool:
        """Whether ``candidate`` is exactly an allowed property.

        Non-strings are denied rather than coerced.
        """
        if not isinstance(candidate, str):
            return False
        try:
            normalized = normalize_property(candidate)
        except EmptyAllowlistError:
            return False
        return normalized in self._lookup

    def require(self, candidate: object) -> str:
        """Return the normalized property, or raise ``SiteNotAllowedError``.

        The returned value — not the caller's raw string — is what later code
        must use to build request URLs, so no un-normalized input can reach the
        URL builder.
        """
        from .errors import SiteNotAllowedError

        if not isinstance(candidate, str) or not candidate.strip():
            raise SiteNotAllowedError("site_url is required")
        try:
            normalized = normalize_property(candidate)
        except EmptyAllowlistError:
            raise SiteNotAllowedError("site_url is empty") from None
        if normalized not in self._lookup:
            if self._purpose == "write":
                message = "property is not in the configured write allowlist"
            else:
                message = "property is not in the configured allowlist"
            raise SiteNotAllowedError(message, details={"reason": "not_allowlisted"})
        return normalized

    def __contains__(self, candidate: object) -> bool:
        return self.contains(candidate)

    def __len__(self) -> int:
        return len(self._entries)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"PropertyAllowlist({self._purpose}, {len(self._entries)} entries)"


__all__ = [
    "READ_SITES_ENV",
    "WRITE_SITES_ENV",
    "PropertyAllowlist",
    "normalize_property",
]
