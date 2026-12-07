"""The four write tool specs: definitions, validation order, result envelopes.

Plain Python, no MCP SDK, and the *only* place the four mutations are named.

Validation order, a security property rather than an implementation detail:

1. argument shape (an object, known keys, required keys present);
2. property *shape* (a well-formed Search Console identifier);
3. property *authorisation* (exact match in the **write** allowlist);
4. sitemap scope (inside the normalised property);
5. only then is a client — and therefore a credential — constructed.

A refused call performs no credential lookup at all.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from .allowlist import PropertyAllowlist
from .errors import EmptyAllowlistError, InvalidArgumentError
from .read_registry import validate_arguments
from .validation import validate_property_identifier, validate_sitemap_url

_PREVALIDATE = Callable[[Mapping[str, Any], str], None]


@dataclass(frozen=True)
class WriteToolSpec:
    """A write tool's public contract, including its truthful annotations."""

    name: str
    description: str
    required: tuple[str, ...] = ()
    optional: tuple[str, ...] = ()
    has_property_argument: bool = False
    prevalidate: _PREVALIDATE | None = None
    # Truthful MCP hints. All four tools write; only the two deletes destroy.
    # PUT and DELETE are idempotent at the HTTP level.
    destructive: bool = False
    idempotent: bool = True
    open_world: bool = True
    # The handler receives the *normalized* allowlisted property, so a write
    # can never be built from the caller's raw spelling.
    handler: Callable[[Any, Mapping[str, Any], str], dict[str, Any]] = field(default=None)  # type: ignore[assignment]

    @property
    def accepted(self) -> tuple[str, ...]:
        return self.required + self.optional

    @property
    def allows_extra(self) -> bool:
        return False

    def input_schema(self) -> dict[str, Any]:
        properties: dict[str, Any] = {}
        for name in self.accepted:
            properties[name] = _PROPERTY_SCHEMAS[name]
        return {
            "type": "object",
            "properties": properties,
            "required": list(self.required),
            "additionalProperties": False,
        }


_PROPERTY_SCHEMAS: dict[str, dict[str, Any]] = {
    "site_url": {
        "type": "string",
        "description": (
            "Search Console property identifier, exactly as configured in the "
            "write allowlist (e.g. 'sc-domain:example.com' or "
            "'https://www.example.com/')."
        ),
    },
    "sitemap_url": {
        "type": "string",
        "description": (
            "Absolute http(s) URL of the sitemap, inside site_url. It is "
            "submitted to or deleted from Search Console; Google fetches it "
            "itself, this server never does."
        ),
    },
}


class WriteToolRegistry:
    """Owns the write tool set and dispatches validated calls."""

    def __init__(
        self,
        *,
        client_factory: Callable[[], Any],
        allowlist: PropertyAllowlist,
    ) -> None:
        if len(allowlist) == 0:
            raise EmptyAllowlistError("allowlist must not be empty")
        if allowlist.purpose != "write":
            # Fail closed: a read allowlist wired into the write registry would
            # silently grant mutation rights to properties the operator only
            # configured for reading.
            raise ValueError("the write registry requires a write allowlist")
        self._client_factory = client_factory
        self._allowlist = allowlist
        self._specs: dict[str, WriteToolSpec] = {}
        self._register_defaults()

    # -- registration ------------------------------------------------------

    def _register_defaults(self) -> None:
        self._add(
            WriteToolSpec(
                name="gsc_add_site",
                description=(
                    "WRITE: add a property to the Search Console account "
                    "(sites.add, HTTP PUT). The property must be in this "
                    "server's write allowlist. Adds a property you already "
                    "own; it does not verify ownership."
                ),
                required=("site_url",),
                has_property_argument=True,
                destructive=False,
                handler=lambda client, args, normalized: client.add_site(
                    site_url=args["site_url"]
                ),
            )
        )
        self._add(
            WriteToolSpec(
                name="gsc_delete_site",
                description=(
                    "WRITE, DESTRUCTIVE: remove a property from the Search "
                    "Console account (sites.delete, HTTP DELETE). The property "
                    "must be in this server's write allowlist. This removes the "
                    "property from the account; it does not delete the site."
                ),
                required=("site_url",),
                has_property_argument=True,
                destructive=True,
                handler=lambda client, args, normalized: client.delete_site(
                    site_url=args["site_url"]
                ),
            )
        )
        self._add(
            WriteToolSpec(
                name="gsc_submit_sitemap",
                description=(
                    "WRITE: submit a sitemap URL for an allowlisted property "
                    "(sitemaps.submit, HTTP PUT). The sitemap URL must be inside "
                    "the property. Google fetches the sitemap; this server does "
                    "not download it."
                ),
                required=("site_url", "sitemap_url"),
                has_property_argument=True,
                prevalidate=_prevalidate_sitemap,
                destructive=False,
                handler=lambda client, args, normalized: client.submit_sitemap(
                    site_url=args["site_url"], sitemap_url=args["sitemap_url"]
                ),
            )
        )
        self._add(
            WriteToolSpec(
                name="gsc_delete_sitemap",
                description=(
                    "WRITE, DESTRUCTIVE: remove a sitemap from an allowlisted "
                    "property (sitemaps.delete, HTTP DELETE). The sitemap URL "
                    "must be inside the property."
                ),
                required=("site_url", "sitemap_url"),
                has_property_argument=True,
                prevalidate=_prevalidate_sitemap,
                destructive=True,
                handler=lambda client, args, normalized: client.delete_sitemap(
                    site_url=args["site_url"], sitemap_url=args["sitemap_url"]
                ),
            )
        )

    def _add(self, spec: WriteToolSpec) -> None:
        self._specs[spec.name] = spec

    # -- introspection -----------------------------------------------------

    def names(self) -> list[str]:
        return list(self._specs)

    def specs(self) -> list[WriteToolSpec]:
        return list(self._specs.values())

    def get(self, name: str) -> WriteToolSpec | None:
        return self._specs.get(name)

    # -- dispatch ----------------------------------------------------------

    def call(self, name: str, arguments: object) -> dict[str, Any]:
        """Validate and dispatch. Returns a payload mapping; never raises a GscError."""
        spec = self._specs.get(name)
        if spec is None:
            raise InvalidArgumentError("unknown tool")

        args = validate_arguments(spec, arguments)
        normalized = ""
        if spec.has_property_argument:
            # Shape first, so a malformed property is reported as malformed
            # rather than as "not allowlisted" (which would also disclose
            # allowlist membership probing).
            validate_property_identifier(args.get("site_url"))
            normalized = self._allowlist.require(args.get("site_url"))
        if spec.prevalidate is not None:
            spec.prevalidate(args, normalized)

        client = self._client_factory()
        payload = spec.handler(client, args, normalized)
        if not isinstance(payload, Mapping):
            raise InvalidArgumentError("result could not be serialised")
        return dict(payload)


def _prevalidate_sitemap(args: Mapping[str, Any], normalized: str) -> None:
    """Prove the sitemap URL is inside the property, before any credential."""
    validate_sitemap_url(normalized, args.get("sitemap_url"))


__all__ = ["WriteToolRegistry", "WriteToolSpec"]
