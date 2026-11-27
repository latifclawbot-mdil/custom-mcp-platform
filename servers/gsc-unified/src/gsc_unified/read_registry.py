"""The four read tool specs: definitions, validation order, result envelopes.

This module is plain Python and knows nothing about the MCP SDK, so every
security decision is testable in-process. It is the *only* place the four read
operations are named.

Every tool returns a JSON envelope as text::

    {"ok": true,  "tool": "...", "site_url": ..., ...payload}
    {"ok": false, "tool": "...", "error": {"code": "...", "message": "..."}}

Validation order, which is a security property rather than an implementation
detail:

1. argument shape (an object, known keys, required keys present);
2. property authorisation against the **read** allowlist;
3. pure value validation (dates, bounds, URL shape, language tag);
4. only then is a client — and therefore a credential — constructed.

A refused call performs no credential lookup at all.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from .allowlist import PropertyAllowlist
from .errors import EmptyAllowlistError, GscError, InvalidArgumentError


@dataclass(frozen=True)
class ReadToolSpec:
    """A read tool's public contract."""

    name: str
    description: str
    required: tuple[str, ...] = ()
    optional: tuple[str, ...] = ()
    # When True the call names a property, and it is checked against the read
    # allowlist *before* a client (and therefore a credential) is constructed.
    has_property_argument: bool = False
    # Optional pure validation that runs before a client is constructed, so
    # argument errors never trigger credential acquisition. It receives the
    # *normalized* allowlisted property (empty when the tool takes none), which
    # lets scope checks that need the canonical form run this early too.
    prevalidate: Callable[[Mapping[str, Any], str], None] | None = None
    handler: Callable[[Any, Mapping[str, Any]], dict[str, Any]] = field(default=None)  # type: ignore[assignment]

    @property
    def accepted(self) -> tuple[str, ...]:
        return self.required + self.optional

    #: Deliberately always False. A free-form kwargs tool could smuggle a host,
    #: a token, or an unknown query parameter past validation.
    @property
    def allows_extra(self) -> bool:
        return False

    @property
    def destructive(self) -> bool:
        return False

    @property
    def idempotent(self) -> bool:
        return True

    @property
    def open_world(self) -> bool:
        return True

    def input_schema(self) -> dict[str, Any]:
        """A JSON Schema for the tool's arguments, matching the MCP contract."""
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
            "allowlist (e.g. 'sc-domain:example.com' or "
            "'https://www.example.com/')."
        ),
    },
    "start_date": {
        "type": "string",
        "description": "Start of the date range, inclusive, as YYYY-MM-DD.",
    },
    "end_date": {
        "type": "string",
        "description": "End of the date range, inclusive, as YYYY-MM-DD.",
    },
    "dimensions": {
        "type": "array",
        "items": {"type": "string"},
        "description": "Zero or more dimensions to group by.",
    },
    "row_limit": {
        "type": "integer",
        "minimum": 1,
        "maximum": 25000,
        "description": "Rows per API page, 1-25000 (default 1000).",
    },
    "start_row": {
        "type": "integer",
        "minimum": 0,
        "description": "Zero-based row offset for pagination.",
    },
    "search_type": {
        "type": "string",
        "description": "web, image, video, news, discover, or googleNews.",
    },
    "aggregation": {
        "type": "string",
        "description": "auto, byPage, byProperty, or byNewsShowcasePanel.",
    },
    "data_state": {
        "type": "string",
        "description": "'final' (default) or 'all' for fresh, possibly incomplete data.",
    },
    "filters": {
        "type": "array",
        "items": {"type": "object"},
        "description": "Dimension filter objects (ANDed together).",
    },
    "url": {
        "type": "string",
        "description": "Fully-qualified http(s) URL to inspect; must be inside site_url.",
    },
    "language_code": {
        "type": "string",
        "description": "BCP-47 language for translated messages, e.g. 'en-US'.",
    },
}


class ReadToolRegistry:
    """Owns the read tool set and dispatches validated calls.

    ``client_factory`` is called at most once per call, and only after argument
    validation has passed. That ordering is what makes credential acquisition
    lazy: a rejected call never constructs a client, so it never triggers a
    credential lookup.
    """

    def __init__(
        self,
        *,
        client_factory: Callable[[], Any],
        allowlist: PropertyAllowlist,
    ) -> None:
        if len(allowlist) == 0:
            raise EmptyAllowlistError("allowlist must not be empty")
        if allowlist.purpose != "read":
            # Fail closed: a write allowlist wired into the read registry would
            # silently grant read access to writable properties only, which is
            # a different permission set than the operator configured.
            raise ValueError("the read registry requires a read allowlist")
        self._client_factory = client_factory
        self._allowlist = allowlist
        self._specs: dict[str, ReadToolSpec] = {}
        self._register_defaults()

    # -- registration ------------------------------------------------------

    def _register_defaults(self) -> None:
        self._add(
            ReadToolSpec(
                name="gsc_list_sites",
                description=(
                    "List the Search Console properties the configured credential "
                    "can access, marking which of them this server is permitted to "
                    "query. Read-only. Takes no arguments."
                ),
                handler=lambda client, args: client.list_sites(),
            )
        )
        self._add(
            ReadToolSpec(
                name="gsc_search_analytics",
                description=(
                    "Query Search Console Search Analytics (clicks, impressions, "
                    "CTR, average position) for one allowlisted property over a "
                    "bounded date range. Read-only. Supports grouping dimensions, "
                    "filters, pagination, and an explicit returned-row cap."
                ),
                required=("site_url", "start_date", "end_date"),
                optional=(
                    "dimensions",
                    "row_limit",
                    "start_row",
                    "search_type",
                    "aggregation",
                    "data_state",
                    "filters",
                ),
                has_property_argument=True,
                prevalidate=_prevalidate_search_analytics,
                handler=self._handle_search_analytics,
            )
        )
        self._add(
            ReadToolSpec(
                name="gsc_list_sitemaps",
                description=(
                    "List sitemaps submitted for one allowlisted property, with "
                    "their submission and download state, warning and error "
                    "counts, and per-content-type entry counts. Read-only."
                ),
                required=("site_url",),
                has_property_argument=True,
                handler=lambda client, args: client.list_sitemaps(
                    site_url=args["site_url"]
                ),
            )
        )
        self._add(
            ReadToolSpec(
                name="gsc_inspect_url",
                description=(
                    "Inspect Google's indexed information for a single URL that is "
                    "inside an allowlisted property: index verdict, coverage state, "
                    "robots and indexing state, canonical selection, and last crawl "
                    "time. Read-only; it does not request indexing."
                ),
                required=("site_url", "url"),
                optional=("language_code",),
                has_property_argument=True,
                prevalidate=_prevalidate_inspect,
                handler=lambda client, args: client.inspect_url(
                    site_url=args["site_url"],
                    url=args["url"],
                    language_code=args.get("language_code"),
                ),
            )
        )

    def _add(self, spec: ReadToolSpec) -> None:
        self._specs[spec.name] = spec

    # -- introspection -----------------------------------------------------

    def names(self) -> list[str]:
        return list(self._specs)

    def specs(self) -> list[ReadToolSpec]:
        return list(self._specs.values())

    def get(self, name: str) -> ReadToolSpec | None:
        return self._specs.get(name)

    # -- dispatch ----------------------------------------------------------

    def call(self, name: str, arguments: object) -> dict[str, Any]:
        """Validate and dispatch. Returns a payload mapping; never raises."""
        spec = self._specs.get(name)
        if spec is None:
            raise InvalidArgumentError("unknown tool")

        args = validate_arguments(spec, arguments)
        # The property is checked against the read allowlist *here*, before any
        # client or credential exists. The client re-checks it (defence in
        # depth), but a disallowed property must never reach credential
        # acquisition at all.
        normalized = ""
        if spec.has_property_argument:
            normalized = self._allowlist.require(args.get("site_url"))
        if spec.prevalidate is not None:
            spec.prevalidate(args, normalized)

        client = self._client_factory()
        payload = spec.handler(client, args)
        if not isinstance(payload, Mapping):
            raise GscError("invalid_response", "result could not be serialised")
        return dict(payload)

    def _handle_search_analytics(self, client: Any, args: Mapping[str, Any]) -> dict[str, Any]:
        return client.search_analytics(
            site_url=args["site_url"],
            start_date=args["start_date"],
            end_date=args["end_date"],
            dimensions=args.get("dimensions"),
            row_limit=args.get("row_limit", 1000),
            start_row=args.get("start_row", 0),
            search_type=args.get("search_type"),
            aggregation=args.get("aggregation"),
            data_state=args.get("data_state"),
            filters=args.get("filters"),
        )


def _prevalidate_search_analytics(args: Mapping[str, Any], normalized: str) -> None:
    """Validate everything about a search-analytics call that needs no credential."""
    from .read_client import build_search_analytics_body

    build_search_analytics_body(
        start_date=args.get("start_date"),
        end_date=args.get("end_date"),
        dimensions=args.get("dimensions"),
        row_limit=args.get("row_limit", 1000),
        start_row=args.get("start_row", 0),
        search_type=args.get("search_type"),
        aggregation=args.get("aggregation"),
        data_state=args.get("data_state"),
        filters=args.get("filters"),
    )


def _prevalidate_inspect(args: Mapping[str, Any], normalized: str) -> None:
    """Validate URL shape, scope and language code before credential acquisition.

    Runs after the allowlist has normalized the property, so the scope check is
    against the server's canonical form and a URL outside the property is
    refused **without a credential being built**. The client repeats both checks
    (defence in depth), which is why this cannot widen anything: it can only
    reject earlier, and with the same code and details.
    """
    from urllib.parse import urlsplit

    from .read_client import validate_inspection_target, validate_language_code

    url = args.get("url")
    if not isinstance(url, str) or not url:
        raise InvalidArgumentError("url must be a non-empty string")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise InvalidArgumentError("url must be an absolute http:// or https:// URL")
    if not parts.netloc or parts.username or parts.password or parts.fragment:
        raise InvalidArgumentError(
            "url must be an absolute URL with a host and no credentials or fragment"
        )
    validate_inspection_target(normalized, url)
    validate_language_code(args.get("language_code"))


def validate_arguments(spec: Any, arguments: object) -> dict[str, Any]:
    """Check argument presence and key set. Value validation happens deeper.

    Fail closed: a non-object argument set is an error, not an empty dict.
    """
    if arguments is None:
        raise InvalidArgumentError("arguments must be an object")
    if not isinstance(arguments, Mapping):
        raise InvalidArgumentError("arguments must be an object")
    unknown = set(arguments) - set(spec.accepted)
    if unknown and not spec.allows_extra:
        raise InvalidArgumentError(
            "unknown argument(s) were supplied",
            details={"count": str(len(unknown))},
        )
    missing = [name for name in spec.required if arguments.get(name) in (None, "")]
    if missing:
        raise InvalidArgumentError(
            "required argument(s) are missing", details={"count": str(len(missing))}
        )
    return {k: v for k, v in arguments.items() if k in spec.accepted}


__all__ = ["ReadToolRegistry", "ReadToolSpec", "validate_arguments"]
