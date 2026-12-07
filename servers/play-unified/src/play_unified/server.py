"""MCP stdio server entry point: Google Play Console reads AND non-financial writes.

One MCP server, two package scopes, one credential, one tool namespace. It is the
merge of the former read-only server and the non-financial writer, with no loss
of safety on either side:

Startup contract
----------------
* ``PLAY_UNIFIED_READ_PACKAGES`` and ``PLAY_UNIFIED_WRITE_PACKAGES`` are both
  mandatory and independent. Without either the server exits before serving
  anything (fail closed). A package in the read scope is **not** writable unless
  it is also in the write scope, so a read-only target can never be modified by
  a deployment that only meant to read it.
* The release gate (``PLAY_UNIFIED_ENABLE_RELEASE_GATE``) and the artifact-upload
  gate (``PLAY_UNIFIED_ENABLE_ARTIFACT_UPLOAD``) default to **off**, so the
  server as shipped cannot stage a release and cannot upload binaries.
  ``edits.commit`` is not gated: it is disabled outright (no tool, no spec).
* Credentials are resolved lazily on the first API call, so ``initialize`` and
  ``tools/list`` work with no credentials present (LiteLLM discovery).
* Read tools are annotated ``readOnlyHint=True``; write tools ``False``.
  Destructive write tools carry ``destructiveHint=True``. **Annotations are
  client hints, not authorization**: they are not enforced here and must not be
  used as a permission source. Per-tool permissions belong to the LiteLLM
  gateway in front of this server.
* Every ``tools/call`` argument object is validated against the tool's declared
  schema at the transport layer, before any handler, allowlist check or
  credential use. Policy, validation and upstream failures are ``isError``
  results via :class:`ToolError`, never successful payloads.
"""
from __future__ import annotations

import json
import re
import sys
from typing import Any, Mapping

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.mcpserver.tools import Tool
from mcp.types import ToolAnnotations

from . import __version__
from .auth import CredentialError, load_credentials
from .capability import capability_report
from .client import METHOD_SPECS, PATH_ROOT, GooglePlayClient
from .edit_registry import EditRegistry
from .errors import LocalError, PolicyError, UpstreamError, WriteOutcomeUnknown
from .operations import READ_TOOL_SPECS, TOOL_SPECS, PlayOperations, method_for_tool
from .policy import READ_METHODS, READ_TOOL_METHODS
from .schema import SchemaError
from .schema import validate as validate_schema
from .settings import SettingsError, load_settings
from .validation import ValidationError

SERVER_NAME = "play-unified"

CAPABILITY_TOOL = "play_describe_capability"

#: Tools that destroy or unrecoverably change stored state.
_DESTRUCTIVE_TOOLS = frozenset({
    "play_listing_delete",
    "play_listings_delete_all",
    "play_image_delete",
    "play_images_delete_all",
    "play_edit_delete",
})

#: Non-idempotent writes: a retry creates a second edit/track or a second
#: staged artifact rather than replacing the first.
_NON_IDEMPOTENT_METHODS = frozenset({"edits.insert", "edits.tracks.create"})

# Python types for each JSON schema type used by the tool specs' properties.
_PY_TYPE = {
    "string": "str",
    "integer": "int",
    "boolean": "bool",
    "number": "float",
    "object": "dict",
    "array": "list",
}

_TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


class _StaticToken:
    """Test-only credential carrying a fixed bearer token.

    Only reachable when ``PLAY_UNIFIED_TEST_LOOPBACK_BASE`` and
    ``PLAY_UNIFIED_TEST_STATIC_TOKEN`` are both set; settings refuses the token
    without a loopback base. It exists so an end-to-end test can exercise the
    real stdio protocol against a fake upstream with no Google credential.
    """

    def __init__(self, token: str) -> None:
        self.token = token
        self.valid = True
        self.expired = False

    def refresh(self, request=None) -> None:  # pragma: no cover - never needed
        return None


def _json_result(payload: dict[str, Any]) -> str:
    return json.dumps(payload, indent=2, sort_keys=True, default=str)


def _error_result(tool_name: str, message: str) -> Any:
    """A ``CallToolResult`` carrying an error, for transport-layer refusals."""
    from mcp.types import CallToolResult, TextContent

    text = _json_result({
        "operation": tool_name,
        "error": {"code": "invalid_argument", "message": message},
    })
    return CallToolResult(content=[TextContent(type="text", text=text)], is_error=True)


def _effective_schema(tool_name: str, spec: dict[str, Any], settings) -> dict[str, Any]:
    """The schema a caller is shown *and* the handler enforces.

    ``TOOL_SPECS`` carries the shipped defaults. One of them depends on
    configuration, and advertising the default while enforcing the configured
    value (or vice versa) is exactly the kind of silent discrepancy this server
    refuses: the review-reply cap is whatever ``Settings.max_reply_length``
    says, so it is patched in here from that single source.
    """
    schema = json.loads(json.dumps(spec["schema"]))
    if settings is not None and tool_name == "play_review_reply":
        schema["properties"]["reply_text"]["maxLength"] = settings.max_reply_length
    return schema


def build_all_schemas(settings=None) -> dict[str, dict[str, Any]]:
    """The advertised schema of every tool, including the capability tool.

    Schemas are deep-copied so a caller can never mutate the registry through an
    introspected tool object.
    """
    schemas: dict[str, dict[str, Any]] = {}
    for name, spec in {**TOOL_SPECS, **READ_TOOL_SPECS}.items():
        schemas[name] = _effective_schema(name, spec, settings)
    schemas[CAPABILITY_TOOL] = {
        "type": "object", "properties": {}, "required": [],
        "additionalProperties": False,
    }
    return schemas


def schema_guard(schemas: dict[str, dict[str, Any]]) -> Any:
    """Middleware that validates ``tools/call`` arguments against the schemas.

    Necessary because the MCP SDK derives its argument model from the handler
    signature and **silently drops** any key not in that signature. A caller
    sending ``{"package_name": "...", "price": "9.99"}`` would otherwise have
    ``price`` vanish and the call succeed — the opposite of fail-closed, and
    exactly the shape a financial-argument injection would take.

    Running at the transport layer also means rejection happens before any tool
    code, before the package allowlist check, and before credential acquisition.
    """

    def _arguments(params: Any) -> Any:
        if isinstance(params, dict):
            return params.get("arguments")
        return getattr(params, "arguments", None)

    def _name(params: Any) -> Any:
        if isinstance(params, dict):
            return params.get("name")
        return getattr(params, "name", None)

    async def middleware(ctx: Any, call_next: Any) -> Any:
        if getattr(ctx, "method", None) == "tools/call":
            params = getattr(ctx, "params", None)
            name = _name(params)
            schema = schemas.get(name) if isinstance(name, str) else None
            if schema is not None:
                arguments = _arguments(params)
                if arguments is None:
                    arguments = {}
                try:
                    validate_schema(schema, arguments)
                except SchemaError as exc:
                    return _error_result(str(name), str(exc))
        return await call_next(ctx)

    return middleware


def _annotations(tool_name: str, method_id: str | None) -> ToolAnnotations:
    """Client hints only. Never treated as an authorization decision."""
    if tool_name == CAPABILITY_TOOL:
        return ToolAnnotations(
            title="Describe Play server capability",
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=False,
        )
    if method_id is not None and method_id in READ_METHODS:
        return ToolAnnotations(
            title=tool_name.replace("_", " "),
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=True,
        )
    return ToolAnnotations(
        title=tool_name.replace("_", " "),
        read_only_hint=False,
        destructive_hint=tool_name in _DESTRUCTIVE_TOOLS,
        # Idempotent unless the underlying method repeats an effect on retry.
        idempotent_hint=method_id not in _NON_IDEMPOTENT_METHODS,
        open_world_hint=True,
    )


def build_server(settings=None, *, client=None, transport=None,
                 credentials=None, credential_config=None,
                 registry: EditRegistry | None = None) -> MCPServer:
    """Construct the MCP server.

    ``settings``/``client``/``transport``/``credentials`` are injectable for
    tests; in production everything is derived from the environment and there is
    no path to a fake upstream — the wire always goes to Google.
    """
    if settings is None:
        settings = load_settings()

    if client is None:
        if settings.test_static_token:
            # End-to-end test path: a loopback fake that accepts a fixed token.
            # Settings refuses to load a static token without a loopback base,
            # so this branch cannot point at Google.
            credentials = _StaticToken(settings.test_static_token)
        elif credential_config is None and credentials is None:
            credential_config = load_credentials(
                credentials_path=settings.credentials_path,
                subject=settings.subject,
                lazy=True,
            )
        client = GooglePlayClient(
            settings=settings,
            credentials=credentials,
            credential_config=credential_config,
            transport=transport,
            **({"api_root": settings.test_loopback_base}
               if settings.test_loopback_base else {}),
        )
        if settings.user_project:
            client._client.headers["x-goog-user-project"] = settings.user_project

    ops = PlayOperations(client=client, settings=settings, registry=registry)

    specs = {**TOOL_SPECS, **READ_TOOL_SPECS}
    tools: list[Tool] = []
    for tool_name, spec in specs.items():
        tools.append(_build_tool(tool_name, spec, ops, client, settings))
    tools.append(_build_capability_tool(settings))

    return MCPServer(
        name=SERVER_NAME,
        version=__version__,
        instructions=(
            "Google Play Console access in one server: GET-only read tools plus "
            "non-financial write tools. Package names are restricted by two "
            "mandatory server-side allowlists: a read scope for the read tools "
            "and an independent write scope for the write tools. A package that "
            "is readable is not writable unless it is in the write scope. There "
            "is NO generic API call tool: only explicitly named operations "
            "exist, and no financial method (refunds, price/tax setters, "
            "purchase acknowledgement/consumption/cancellation, "
            "activate/deactivate/archive, product deletion, users/grants) is "
            "reachable. Staged edits cannot be published: commit is disabled "
            "outright, and releases/uploads are behind gates that default off. "
            "Call play_describe_capability to see exactly what is supported."
        ),
        tools=tools,
        middleware=[schema_guard(build_all_schemas(settings))],
    )


def _build_capability_tool(settings) -> Tool:
    """Build the read-only capability-description tool."""

    async def play_describe_capability() -> str:
        return _json_result(
            {
                "operation": CAPABILITY_TOOL,
                "data": capability_report(
                    release_gate_enabled=settings.enable_release_gate,
                    artifact_upload_enabled=settings.enable_artifact_upload,
                    read_package_count=len(settings.read_packages),
                    write_package_count=len(settings.write_packages),
                ),
            }
        )

    play_describe_capability.__name__ = CAPABILITY_TOOL
    play_describe_capability.__doc__ = (
        "Describe this server's surface: read tools, implemented write methods, "
        "gates, the financial methods excluded, and the operations that are "
        "deliberately not supported."
    )
    tool = Tool.from_function(
        play_describe_capability,
        name=CAPABILITY_TOOL,
        description=play_describe_capability.__doc__,
        annotations=_annotations(CAPABILITY_TOOL, None),
        structured_output=False,
    )
    tool.parameters = {"type": "object", "properties": {}, "required": [],
                       "additionalProperties": False}
    return tool


def _build_tool(tool_name: str, spec: dict[str, Any],
                ops: PlayOperations, client: GooglePlayClient,
                settings=None) -> Tool:
    """Build one tool with an explicit, introspectable signature.

    The MCP SDK derives the advertised JSON schema from the handler signature,
    so each handler is generated with the exact parameter names of its spec
    (``None`` defaults make a parameter optional) and dispatch happens through a
    single closure. The generated handler also re-validates its arguments
    against the same schema, because the SDK advertises but does not enforce
    ``additionalProperties: false``.

    The advertised schema is then replaced with the registry's explicit one, so
    the enums, bounds and ``additionalProperties: false`` a caller sees are the
    constraints the handler actually enforces.
    """
    if not _TOOL_NAME_RE.match(tool_name):  # pragma: no cover - guard
        raise RuntimeError(f"unsafe tool name in registry: {tool_name!r}")
    tool_schema = _effective_schema(tool_name, spec, settings)
    properties: dict[str, Any] = tool_schema["properties"]
    required: set[str] = set(tool_schema.get("required", []))

    params: list[str] = []
    for name, prop in properties.items():
        annotation = _PY_TYPE.get(prop.get("type", "string"), "Any")
        if name in required:
            params.append(f"{name}: {annotation}")
        else:
            params.append(f"{name}: {annotation} | None = None")
    signature = ", ".join(params)
    # Build the argument mapping as a dict literal of ``"name": name`` pairs.
    call_args = ", ".join(f"{name!r}: {name}" for name in properties)

    namespace: dict[str, Any] = {
        "ops": ops,
        "client": client,
        "tool_schema": tool_schema,
        "validate_schema": validate_schema,
        "json_result": _json_result,
        "ToolError": ToolError,
        "SettingsError": SettingsError,
        "PolicyError": PolicyError,
        "LocalError": LocalError,
        "UpstreamError": UpstreamError,
        "WriteOutcomeUnknown": WriteOutcomeUnknown,
        "CredentialError": CredentialError,
        "ValidationError": ValidationError,
        "SchemaError": SchemaError,
        "Any": Any,
    }

    dispatcher = _make_dispatcher(tool_name, ops, client, spec, tool_schema)
    namespace["dispatch"] = dispatcher

    source = f"""
async def handler({signature}) -> str:
    return dispatch({{{call_args}}})
"""
    exec(source, namespace)  # noqa: S102 - generated from a trusted static spec
    handler = namespace["handler"]
    handler.__name__ = tool_name
    handler.__doc__ = spec["description"]

    tool = Tool.from_function(
        handler,
        name=tool_name,
        description=spec["description"],
        annotations=_annotations(tool_name, method_for_tool(tool_name)),
        # Unstructured text output: the JSON envelope is already a string, so
        # the SDK must not try to model it a second time.
        structured_output=False,
    )
    tool.parameters = json.loads(json.dumps(tool_schema))
    return tool


def _make_dispatcher(tool_name: str, ops: PlayOperations,
                     client: GooglePlayClient, spec: dict[str, Any],
                     tool_schema: dict[str, Any] | None = None):
    """Build the shared body: validate args, call the operation, map errors."""
    schema = tool_schema if tool_schema is not None else spec["schema"]

    def dispatch(kwargs: dict[str, Any]) -> str:
        # Refuse an unknown *key* before dropping unset optionals. Dropping
        # ``None`` first would let ``{"price": None}`` vanish and the call
        # succeed as if the argument had been honoured — the opposite of
        # fail-closed. A declared optional may still be explicitly null.
        declared = schema.get("properties") or {}
        unknown = [key for key in kwargs if key not in declared]
        if unknown:
            raise ToolError(
                f"invalid arguments: {', '.join(sorted(unknown))} is not a "
                "recognised argument for this tool"
            )

        # Drop unset optional parameters so operation defaults apply.
        cleaned = {k: v for k, v in kwargs.items() if v is not None}

        # Re-validate against the declared schema: the SDK advertises but does
        # not enforce additionalProperties:false, so an unknown argument would
        # otherwise reach the handler.
        try:
            validate_schema(schema, cleaned)
        except SchemaError as exc:
            raise ToolError(f"invalid arguments: {exc}") from None

        handler = getattr(ops, spec["attr"])
        try:
            data = handler(**cleaned)
        except (SettingsError, ValidationError, SchemaError) as exc:
            raise ToolError(f"rejected by policy: {exc}") from None
        except PolicyError as exc:
            raise ToolError(str(exc)) from None
        except WriteOutcomeUnknown as exc:
            raise ToolError(str(exc)) from None
        except LocalError as exc:
            raise ToolError(str(exc)) from None
        except UpstreamError as exc:
            raise ToolError(str(exc)) from None
        except CredentialError as exc:
            raise ToolError(str(exc)) from None
        except TypeError as exc:
            raise ToolError(f"invalid arguments: {exc}") from None

        return _json_result(
            {
                "operation": tool_name,
                "method_id": method_for_tool(tool_name),
                "request": _last_request(client, method_for_tool(tool_name)),
                "data": data,
            }
        )

    return dispatch


_TOKEN_SEGMENT = re.compile(r"(/tokens/)[^/]+")
_WHOLE_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
#: A template segment of the form ``{name}:verb`` — the Google custom-method
#: shape, e.g. ``{reviewId}:reply`` or ``{editId}:validate``.
_PLACEHOLDER_PREFIX = re.compile(r"^\{([A-Za-z_][A-Za-z0-9_]*)\}:")
_TOKEN_SEGMENT_FIELDS = frozenset({"token", "reviewId", "orderId", "sku"})
_TOKEN_QUERY_KEYS = frozenset({
    "token", "page_token", "pagetoken", "access_token", "accesstoken",
    "id_token", "refresh_token",
})


def _mask_token_segments(path: str) -> str:
    return _TOKEN_SEGMENT.sub(r"\1***", path)


def _mask_render_path(path: str, method_id: str | None) -> str:
    """Mask path values that are bearer-like handles rather than identifiers.

    Purchase tokens, order ids, review ids and SKUs are bearer-like: anyone
    holding one can query Play state for it (MCP clients routinely log tool
    results), so the audit echo masks them even though the caller supplied them.
    Package names, edit ids, languages and track ids are kept: they are what
    makes the echo useful, and none of them grants access on its own.

    Matching is segment-by-segment against the registry template, so a path that
    does not line up with its template is echoed unmasked rather than guessed
    at — the template, not the value, decides which segment is a handle.

    A custom-method segment (``{reviewId}:reply``) shares its last path segment
    with its verb, so the whole-placeholder match alone would miss it; the
    ``{name}:`` prefix is matched too, and the value is masked while the verb
    suffix is kept (it names the call, the id does not).
    """
    spec = METHOD_SPECS.get(method_id or "")
    if spec is not None:
        template_segments = (PATH_ROOT.rstrip("/") + "/" + spec.path_template).split("/")
        path_segments = path.split("/")
        if len(template_segments) == len(path_segments):
            for index, segment in enumerate(template_segments):
                match = _WHOLE_PLACEHOLDER.fullmatch(segment)
                if match and match.group(1) in _TOKEN_SEGMENT_FIELDS:
                    path_segments[index] = "***"
                    continue
                prefix = _PLACEHOLDER_PREFIX.match(segment)
                if prefix and prefix.group(1) in _TOKEN_SEGMENT_FIELDS:
                    suffix = segment[prefix.end():]
                    path_segments[index] = f"***:{suffix}"
            path = "/".join(path_segments)
    return _mask_token_segments(path)


def _last_request(client: GooglePlayClient, method_id: str | None) -> dict[str, Any]:
    """Echo of the upstream request for auditability, with tokens masked.

    The *write* request is preferred over the read-back GET that usually follows
    it, so the echo names the mutation the caller asked for. Read tools have no
    write to prefer, so they echo their own GET.
    """
    recorded = getattr(client, "_last_write_request", None)
    if method_id is not None and method_id in READ_METHODS:
        recorded = getattr(client, "_last_request", None)
    elif not isinstance(recorded, dict):
        recorded = getattr(client, "_last_request", None)
    if not isinstance(recorded, dict):
        return {"root": "https://androidpublisher.googleapis.com"}
    result = dict(recorded)
    query = result.get("query")
    if isinstance(query, dict):
        masked_query: dict[str, Any] = {}
        masked = False
        for key, value in query.items():
            if str(key).lower() in _TOKEN_QUERY_KEYS:
                masked_query[key] = "***"
                masked = True
            else:
                masked_query[key] = value
        result["query"] = masked_query
        if masked:
            result["token_masked"] = True
    path = result.get("path")
    if isinstance(path, str):
        masked_path = _mask_render_path(path, result.get("method_id"))
        if masked_path != path:
            result["token_masked"] = True
        result["path"] = masked_path
    return result



def main() -> None:
    """Console entry point: build from the environment and serve over stdio."""
    try:
        settings = load_settings()
    except SettingsError as exc:
        print(f"{SERVER_NAME}: configuration error: {exc}", file=sys.stderr)
        raise SystemExit(2) from None

    server = build_server(settings)
    server.run("stdio")


if __name__ == "__main__":  # pragma: no cover - exercised via subprocess
    main()
