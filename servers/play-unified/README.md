# play-unified — one Google Play Console MCP server for reads and writes

One MCP server for a Google Play Console deployment: GET-only **read** tools and a
fixed set of **non-financial write** tools, in one process, behind two
independent package scopes (read and write) and one credential. It merges the
former read-only server (`servers/play-console`) and the non-financial writer
(`servers/play-console-writer`) without weakening either half.

Live deployments (Coolify, Docker, LiteLLM registrations) are **not** changed by
this directory. See "Remaining gaps" at the end.

## Tool surface

40 tools: 17 reads, 22 non-financial writes, 1 capability report.

### Reads (GET only, never gated)

`list_reviews`, `get_review`, `list_device_tier_configs`,
`get_device_tier_config`, `list_in_app_products`, `get_in_app_product`,
`list_subscriptions`, `get_subscription`, `list_one_time_products`,
`get_one_time_product`, `list_subscription_offers`,
`get_subscription_purchase_v2`, `get_product_purchase`,
`list_voided_purchases`, `get_order`, `list_app_recoveries`, `play_edit_get`.

These are the read-only server's surface, unchanged in name and in the literal
upstream path they hit (`tests/test_read_parity.py` asserts that case by case).
`play_edit_get` is the one addition: the writer had `edits.get` only as a
read-back, so a human could not inspect an edit session at all.

Reading financial state is allowed and intended — prices on subscriptions, order
and refund *history*. No read can change any of it: the verb table fixes every
read to GET, the read path refuses a body or media, and only GETs are retried.

### Writes (non-financial, named operations only)

* edit session: `play_edit_insert`, `play_edit_validate`, `play_edit_delete`
* store listing text: `play_listing_update`, `play_listing_patch`,
  `play_listing_delete`, `play_listings_delete_all`
* app details: `play_details_update`, `play_details_patch`
* testers (Google Groups only): `play_testers_update`, `play_testers_patch`
* declarations: `play_data_safety_update`, `play_device_tier_config_create`
* reviews: `play_review_reply` (text only)
* images: `play_image_upload`\*, `play_image_delete`, `play_images_delete_all`
* artifacts: `play_bundle_upload`\*, `play_apk_upload`\*,
  `play_deobfuscation_file_upload`\*
* releases: `play_track_update`\*, `play_track_create`\*

`*` behind a gate that defaults **off** (see below).

### Not here, on purpose

* **`edits.commit` — no tool, no spec.** The Android Publisher API cannot list
  what is staged in an edit and an edit id is a shared handle, so a commit
  cannot be proven free of a financial change staged by another actor. Gating it
  would still ship it; it is disabled outright (`policy.DISABLED_METHODS`).
* **No financial method, ever.** Refunds, price/tax setters, purchase
  acknowledge/consume/cancel/defer, base-plan and offer activate/deactivate/
  archive/price migrations, product deletion, `users.*` / `grants.*` (privilege
  escalation), and external-transaction bookkeeping. `play_describe_capability`
  returns the whole list with reasons.
* **No generic request tool**, for reads or writes. A caller names a method from
  the frozen registry; a caller cannot supply a path, a verb or a URL.

## Gates and package scopes

| Variable | Default | Meaning |
| --- | --- | --- |
| `PLAY_UNIFIED_READ_PACKAGES` | **required** | Packages the GET-only read tools may touch. Missing or empty = exit 2 before serving. |
| `PLAY_UNIFIED_WRITE_PACKAGES` | **required** (may be empty) | Packages the write tools may touch. Missing = exit 2 before serving; explicitly empty = a server that writes nothing. |
| `PLAY_UNIFIED_ENABLE_RELEASE_GATE` | off | `play_track_update`, `play_track_create`. |
| `PLAY_UNIFIED_ENABLE_ARTIFACT_UPLOAD` | off | `play_bundle_upload`, `play_apk_upload`, `play_image_upload`, `play_deobfuscation_file_upload`. |
| `PLAY_UNIFIED_CREDENTIALS_FILE` | ADC | Service-account JSON. |
| `PLAY_UNIFIED_SUBJECT` | none | Domain-wide delegation subject; needs the credentials file. |
| `PLAY_UNIFIED_REQUEST_TIMEOUT` | 20 | Seconds, 0.1–300. |
| `PLAY_UNIFIED_MAX_PAGE_SIZE` | 100 | Hard cap on a caller-requested page size. |
| `PLAY_UNIFIED_MAX_REPLY_LENGTH` | 350 | Review reply cap, 1–350 (the API's own limit). It is also the advertised `reply_text.maxLength`, so configuration and schema cannot disagree. |
| `PLAY_UNIFIED_USER_PROJECT` | none | `x-goog-user-project` header. |

A gate value that is not a recognisable boolean (`ture`) is a startup error, not
a silent "off".

**Two independent package scopes.** `PLAY_UNIFIED_READ_PACKAGES` and
`PLAY_UNIFIED_WRITE_PACKAGES` are configured separately and neither is derived
from the other. A package in the read scope is **not** writable unless it also
appears in the write scope, so a deployment that only meant to read a package
cannot stage a change to it; that widening was the single highest-risk finding in
review and is now refused before any credential is loaded or request is sent
(`tests/test_review_fixes.py`). A write-only package is legal: the verification
read-back after a write is authorised by the write scope. Per-tool *permission*
(which caller may call which tool) is deliberately the LiteLLM gateway's job:
see "Authorization is not annotations".

**Migration guard.** The single-list variable an earlier revision used
(`PLAY_UNIFIED_ALLOWED_PACKAGES`) is now a startup error naming both new
variables, never a silent migration. The predecessor variables
`PLAY_CONSOLE_ALLOWED_PACKAGES` and `PLAY_WRITER_ALLOWED_PACKAGES` are not read
and not merged; each is checked against the scope it used to control, and a
leftover naming a package missing from that scope fails startup with the reason.

## Run

```sh
export PLAY_UNIFIED_READ_PACKAGES="com.example.app,com.example.readonly"
export PLAY_UNIFIED_WRITE_PACKAGES="com.example.app"
export PLAY_UNIFIED_CREDENTIALS_FILE=/run/secrets/play-sa.json
python -m play_unified            # stdio
```

### Over authenticated Streamable HTTP

```sh
export MCP_HTTP_AUTH_TOKEN="$(python -m mcp_http_transport.generate_token)"
export MCP_HTTP_HOST=0.0.0.0 MCP_HTTP_PORT=8080
# Required with a wildcard bind: the concrete Host value(s) clients send.
export MCP_HTTP_ALLOWED_HOSTS="play-unified.internal,localhost"
python -m play_unified.http_main  # or: play-unified-mcp-http
```

The HTTP entry point is a thin adapter over the same `build_server` — same 40
tools, same schemas, same two scopes, same gates, same disabled commit. It
authenticates the *caller of the endpoint* with the shared bearer token exactly
as the platform's other MCP servers do; per-tool permissions are the LiteLLM
gateway's, in front of it. Startup fails closed (exit 2) on a missing package
scope, a missing bearer token, or an unparseable gate before the socket is bound.

`MCP_HTTP_ALLOWED_HOSTS` is **not optional and not derived from a wildcard
bind**. A wildcard bind (`0.0.0.0`, `::`) says which interfaces to listen on; it
is never a `Host` header any client sends, so using it as the allowlist answered
every real request with `421 Invalid Host header`. When `MCP_HTTP_HOST` is a
wildcard (or unset, which defaults to `0.0.0.0`), `MCP_HTTP_ALLOWED_HOSTS` must
list the concrete `Host` values clients send, comma-separated; startup refuses
(exit 2) otherwise. A concrete bind address is used as its own single allowed
Host value.

Every allowlist entry is validated: `host`, `host:port`, `host:*`, `[::1]` and
`[::1]:port` are accepted; `*`, `0.0.0.0`, `::`, `[::]`, `0.0.0.0:*`, `0.0.0.0/0`,
a scheme, a path, whitespace and a port outside 1-65535 are refused. There is no
`*` entry and no permissive default. `MCP_HTTP_PATH`, `MCP_HTTP_MAX_SESSIONS` and
`MCP_HTTP_SESSION_IDLE_TIMEOUT` behave as documented in
`packages/mcp_http_transport`.

## Authorization is not annotations

`readOnlyHint` / `destructiveHint` are **client hints**. Nothing in this server
branches on them and nothing decides access from them: a write tool is a write
tool because of its binding in `operations.TOOL_BINDINGS` and its method's verb
in `policy.DISCOVERY_METHOD_IDS`, not because of a hint. Per-tool permissions
belong to the LiteLLM gateway in front of this server and are a separate
integration task. Do not implement "read-only mode" by filtering on
annotations.

## Safety invariants (all asserted in tests)

* **Import-time verb guard.** `client.METHOD_SPECS` must match
  `policy.DISCOVERY_METHOD_IDS` exactly: every GET must be a declared read,
  every non-GET a declared write, every spec's verb must equal the discovery
  document's (checked against `tests/fixtures/androidpublisher_v3_methods.json`).
  A read that turns into a write fails at import.
* **One tool, one method.** Every tool is bound to exactly one method id; every
  allowlisted write method has exactly one tool.
* **Transport schema guard.** `tools/call` arguments are validated against the
  declared schema before any handler, allowlist check or credential use, so an
  unknown key (e.g. `price`) is refused rather than dropped.
* **Shared-edit interlock.** Every staged write must name an edit id this
  process opened (`EditRegistry`), so nothing is staged into an edit whose other
  contents it cannot account for.
* **Single-shot writes.** No POST/PUT/PATCH/DELETE is retried; a transport
  failure after send raises `WriteOutcomeUnknown` ("OUTCOME UNKNOWN").
* **Read-back, honestly.** A write returns `applied` only if the read-back ran,
  returned a resource, and contained every field that was written; a missing
  field, an empty resource or a mismatch is `applied_unverified` with guidance
  not to blind-retry. (An absent field used to be skipped, which verified every
  write against a resource that never showed it.) The API's documented set-like
  fields — `googleGroups`, `versionCodes`, `countries`, and `releaseNotes`
  keyed by language — are compared without regard to element order, because the
  API returns them in an order of its own; any difference in membership,
  duplicates or value is still a mismatch with the observed value.
* **Host allowlist.** A wildcard bind needs an explicit
  `MCP_HTTP_ALLOWED_HOSTS`; the wildcard address is never a valid Host value.
* **Fixed host.** `https://androidpublisher.googleapis.com` only; the loopback
  override is test-only and validated.
* **Echo masking.** Purchase tokens (and order/review/SKU values) are masked in
  the audit echo, including custom-method segments such as
  `reviews/{reviewId}:reply`; a review reply also masks the id in its result.
  Upstream error text is reduced to canonical status labels.

## Tests

```sh
cd servers/play-unified
python -m pytest -q
```

Tests drive the real `MCPServer` object (real registry, handlers, client, httpx,
loopback fake upstream) and, for both shipped entry points, a real subprocess:
`python -m play_unified` over stdio and `python -m play_unified.http_main` over
authenticated Streamable HTTP driven by the SDK's own client.

## Remaining gaps

* **Not wired into any deployment.** No compose file, Dockerfile, LiteLLM
  registration, ACL or secret mount in this worktree references `play_unified`.
  The frozen writer deployment policy
  (`tests/test_writer_deploy.py` in the repo root, `docs/writer-deployment.md`)
  was not touched, and it pins the two-server topology.
* **Per-tool permissions are not implemented here.** The LiteLLM ACL layer that
  decides which caller may call which tool is a separate task; this server only
  makes the surface explicit and enumerable (fixed tool names, one method each).
* **HTTP entry point is not wired into a deployment.** `http_main.py` serves the
  same server object over the shared authenticated transport, but no compose
  file, DNS record, LiteLLM registration or secret mount in this worktree points
  at it yet.
* **POST-verb reads are not exposed.** `monetization.*.offers.batchGet` are
  read-only but POST; the read path is GET-only, so they remain excluded.
* **Read-back cannot prove an edit is financial-free.** Unchanged from the
  writer server; it is why `commit` stays disabled. That is a property of the
  API, not a gap this server can close.
