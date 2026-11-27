# gsc-unified-mcp

**One** MCP server for Google Search Console, exposing four read tools and four
write tools. It exists so the LiteLLM MCP gateway sees a single Search Console
provider it can grant or deny per key, instead of two endpoints that each expose
half the provider.

It is built from `servers/search-console` (read) and
`servers/search-console-writer` (write), with their behaviour preserved and
their permissions kept separate. It does **not** import either package; each is
copied in and owns one half.

## Tools

Read — requests scope `webmasters.readonly`, allowlist `GSC_ALLOWED_SITES`:

| Tool | Google method | HTTP |
|---|---|---|
| `gsc_list_sites` | `sites.list` | `GET /webmasters/v3/sites` |
| `gsc_search_analytics` | `searchanalytics.query` | `POST .../sites/{siteUrl}/searchAnalytics/query` |
| `gsc_list_sitemaps` | `sitemaps.list` | `GET .../sites/{siteUrl}/sitemaps` |
| `gsc_inspect_url` | `urlInspection.index.inspect` | `POST /v1/urlInspection/index:inspect` |

Write — requests scope `webmasters`, allowlist `GSC_WRITE_ALLOWED_SITES`:

| Tool | Google method | HTTP |
|---|---|---|
| `gsc_add_site` | `sites.add` | `PUT /webmasters/v3/sites/{siteUrl}` |
| `gsc_delete_site` | `sites.delete` | `DELETE /webmasters/v3/sites/{siteUrl}` |
| `gsc_submit_sitemap` | `sitemaps.submit` | `PUT .../sites/{siteUrl}/sitemaps/{feedpath}` |
| `gsc_delete_sitemap` | `sitemaps.delete` | `DELETE .../sites/{siteUrl}/sitemaps/{feedpath}` |

These are the complete read and non-financial write operations used by the two
original servers. There is no fifth write, no "request indexing" tool, no
sitemap-download tool, and no generic request tool.

MCP annotations are per tool and truthful: `readOnlyHint=true` on the four read
tools; `false` on the four writes; `destructiveHint=true` only on the two
deletes; `idempotentHint=true` everywhere (PUT/DELETE are idempotent at the HTTP
level). Annotations are advisory metadata for the client. **No authorisation
decision in this server reads them.**

## What a scope does and does not establish

The scope strings above are what this server **requests** from the OAuth token
endpoint. They are a ceiling on the token, and they are not the permission
boundary:

- **They do not grant access.** Whether the principal can read or mutate a given
  property is decided by Google IAM and by the property's own user/permission
  list. A token carrying `webmasters` for an account that is not a user of the
  property gets `403` from Google, not access. This server cannot verify that
  relationship without an extra API call, so it does not claim to.
- **They are not proof of what was granted.** `google.auth.default(scopes=...)`
  attaches the requested set to the credential object; on some runtimes (notably
  a Compute Engine VM) the metadata server ignores requested scopes entirely.
  The authoritative record is the token response, which this process never sees.
- **What *is* checked, fail-closed where possible:** when the resolved credential
  exposes a non-empty `scopes` set, a credential carrying anything outside its
  half's expected set is refused rather than used, and a credential declaring an
  empty set is refused. When the credential exposes no scope set, the check
  cannot run: the server logs that the scopes are unverifiable and records the
  verdict as `unverified` (`gsc_unified.auth.scope_verdict("read"|"write")`)
  instead of reporting a verification it did not perform.
- **What is enforced structurally:** the read and write halves hold *different
  credential objects* in different client instances. No code path can attach the
  read credential to a `PUT`/`DELETE` or the write credential to a `GET`.

## Where authorisation happens

Three different controls, deliberately not confused:

1. **Which operations** a caller may invoke is decided by the **LiteLLM MCP
   gateway**, using its per-key tool permissions (`allowed_tools` /
   tool-name rules). A key granted only the read tools never reaches a write
   tool. This server does not implement, and does not claim to implement,
   per-operation approval.
2. **Which properties** an operation may touch is decided **here**, by the
   allowlist for that tool's half. A read tool consults only
   `GSC_ALLOWED_SITES`; a write tool consults only `GSC_WRITE_ALLOWED_SITES`.
3. **Whether Google permits the operation at all** is decided by Google, from
   IAM and the property's user list. A call this server allows can still be
   refused upstream (`unauthorized` / `not_found`); that is the expected and
   correct outcome, not a bug in the allowlist.

The endpoint itself requires a shared bearer token over HTTP (or the spawning
process's stdio pipe). That authenticates the endpoint, not an individual
operation.

A recommended gateway layout is one logical provider with two keys: a
read-only key and a write key. Nothing in this server depends on that layout;
it simply makes it possible in one place.

## Configure

| Variable | Required | Meaning |
|---|---|---|
| `GSC_ALLOWED_SITES` | **yes** | Comma-separated exact properties readable through the read tools |
| `GSC_WRITE_ALLOWED_SITES` | **yes** | Comma-separated exact properties mutable through the write tools |
| `GSC_WRITE_SERVICE_ACCOUNT_FILE` | no | Service-account JSON for the **write** principal; preferred over ADC |
| `GOOGLE_APPLICATION_CREDENTIALS` | no | Standard ADC, used with the read-only scope for reads and (absent the write SA) the read/write scope for writes |
| `GSC_LOG_LEVEL` / `GSC_WRITE_LOG_LEVEL` | no | stderr log level, default `WARNING` (`gsc-unified` is the fallback) |
| `MCP_HTTP_AUTH_TOKEN` / `MCP_HTTP_AUTH_TOKEN_FILE` | HTTP only | Bearer token the endpoint requires |
| `MCP_HTTP_HOST` / `MCP_HTTP_PORT` | HTTP only | Bind address and port (default `0.0.0.0:8080`) |
| `MCP_HTTP_ALLOWED_HOSTS` | HTTP, **when binding a wildcard** | Comma-separated `Host` header values clients send, e.g. `gsc.internal,localhost` |

The server **refuses to start** (exit code 2) when either allowlist is unset or
empty, naming the missing variable. There is no permissive default and no
wildcard.

The same applies to the HTTP settings, which are validated **before** binding:

- `MCP_HTTP_PORT` must be an integer in `1-65535`; `abc`, `0`, `-1` and `8080.5`
  exit 2 with a one-line message and no traceback.
- `MCP_HTTP_ALLOWED_HOSTS` must be set whenever `MCP_HTTP_HOST` is a wildcard
  (`0.0.0.0`, `::`). A wildcard bind address is never a `Host` header, so using
  it as the allowlist would answer `421` to every real request. The allowlist
  accepts `host`, `host:port` and `host:*`; it refuses `*`, `0.0.0.0`, `::`,
  schemes, paths and whitespace. With a **concrete** bind address the bind
  address itself is used as the single allowed `Host` value, which is correct
  for a loopback or single-interface deployment.

Two credentials are resolved, each with its own scope request: `webmasters.readonly`
for reads (ADC only) and `webmasters` for writes
(`GSC_WRITE_SERVICE_ACCOUNT_FILE` if set, else ADC). A resolved credential whose
*declared* scopes lie outside its half's expected set is refused; see
[What a scope does and does not establish](#what-a-scope-does-and-does-not-establish).

**The Host allowlist is required whenever the bind is a wildcard.** For a
wildcard bind (`0.0.0.0`, `::`) set `MCP_HTTP_ALLOWED_HOSTS` to the values
clients send:

```bash
MCP_HTTP_ALLOWED_HOSTS=gsc.internal,localhost
```

A concrete bind (for example `MCP_HTTP_HOST=127.0.0.1`) needs no allowlist: the
bind address itself becomes the single allowed `Host` value.

## Run

```bash
# stdio (spawned by an MCP client)
GSC_ALLOWED_SITES='sc-domain:example.com' \
GSC_WRITE_ALLOWED_SITES='sc-domain:example.com' \
GSC_WRITE_SERVICE_ACCOUNT_FILE=/run/secrets/gsc-write.json \
.venv/bin/python -m gsc_unified

# authenticated Streamable HTTP
MCP_HTTP_AUTH_TOKEN=... \
MCP_HTTP_ALLOWED_HOSTS=gsc.internal,localhost \
GSC_ALLOWED_SITES='sc-domain:example.com' \
GSC_WRITE_ALLOWED_SITES='sc-domain:example.com' \
.venv/bin/python -m gsc_unified.http_main
```

### Status codes

| Condition | Response |
|---|---|
| No / wrong `Authorization: Bearer` | `401`, before any tool dispatch or credential lookup |
| `Host` not in the allowlist | `421` |
| `initialize`, `tools/list` | `200`; no Google credential is resolved |
| `tools/call` refused by allowlist or argument gate | `200` with `isError: true` and a structured envelope; no upstream request, no credential |
| `tools/call` needing a credential that cannot be resolved | `200` with `isError: true`, code `not_configured` |
| Google refuses the operation | `200` with `isError: true`, code `unauthorized` / `not_found` |

## Security properties preserved from both originals

- **Two allowlists, two instances, fail-closed.** Exact match after narrow
  normalisation. A property that is readable is not thereby writable, and the
  reverse. The startup error names the missing variable only.
- **Validation before credentials.** Argument shape → allowlist → pure value
  checks (dates, bounds, URL scope, sitemap scope, language tag) → *then* a
  client, and only then a credential. Refused calls perform no credential
  lookup; tests prove `google.auth.default` is never called for them.
- **Routing by tool name, never by argument.** A tool belongs to one half at
  construction; name collisions between halves are a construction error. No
  argument can select a verb, host, scheme, path, header, or transport option.
- **Fixed host and fixed verbs.** Read half emits only `GET`/`POST`; write half
  only `PUT`/`DELETE`; both re-checked at the transport call as defence in
  depth. Segments are percent-encoded with `safe=""`. Percent-encoding is
  decoded exactly once when checking paths, so `%20` is a space and `%2520` is a
  literal `%20`.
- **One bounded timeout per request.** No retry loop anywhere.
- **No automatic retry of an ambiguous write.** A transport failure that may
  have been delivered is `ambiguous_outcome` with `may_have_applied: unknown`;
  a 5xx carries `may_have_applied: true`; a connect timeout is `network_error`
  with `may_have_applied: false`.
- **Redirects are never followed on writes.** `allow_redirects=False`, a `3xx`
  is `unexpected_redirect` (never a success), and a non-empty response history
  is refused.
- **Untrusted upstream text is bounded and redacted.** One redactor, the
  stricter of the two originals (bounded message/detail lengths, URL, token,
  key and numeric-ID scrubbing), applied to every error in both halves. A
  `Retry-After` is accepted only as delta-seconds or an HTTP-date.
- **One envelope shape.** `{"tool", "ok", ...}` with errors as
  `{"ok": false, "error": {"code", "message"}}`; `isError` agrees with `ok`.
- **Argument gate, two layers.** Unknown tool names and unknown arguments are
  refused before dispatch with a structured envelope. The transport middleware
  answers with the registry's envelope; underneath it, each tool's SDK argument
  model is `extra="forbid"`, so a caller reaching the SDK directly (or a future
  SDK that parses before middleware) is refused in validation instead of having
  the unknown key silently dropped. Both layers are regression-tested.
- **Startup fails closed before binding.** Missing allowlist, missing token,
  non-integer/out-of-range port, URL-shaped bind address, wildcard bind without
  an explicit `Host` allowlist, and wildcard or malformed `Host` entries all exit
  `2` with one stderr line and no traceback (`tests/test_http_startup.py`).

## Known limitations

Stated plainly, because none of these is enforced here:

- **Tool-level authorisation is the gateway's.** This server cannot tell two
  callers apart: every HTTP caller presenting the shared token is one identity,
  and the read tools and write tools are all reachable by anyone holding it.
  Per-key tool permissions in LiteLLM are what separate them. Deploy the
  endpoint on a private network behind the gateway; it does not rate limit, and
  it does not terminate TLS.
- **Scope checks prove intent, not grants.** See
  [What a scope does and does not establish](#what-a-scope-does-and-does-not-establish).
  A credential type with no declared scope set is used with its scopes
  unverified (logged, and reported by `scope_verdict`).
- **Property scope is textual, not canonicalising.** A URL-prefix property is
  matched as a literal string prefix at a segment boundary, plus a case-insensitive
  exact host match. No IDN/punycode normalisation, no default-port equivalence
  (`https://example.com:8443/` is not `https://example.com/`), and no trailing-slash
  rewriting of the candidate path. This errs toward refusal, never toward
  widening.
- **`sites.add` / `sites.delete` act on the account's property list**, not on the
  property's content: they add or remove a property from the credential's Search
  Console set. The allowlist bounds *which property names* can be passed, not
  what the account already contains.

## Sitemap and inspection scope: what is enforced

A sitemap URL, and an inspected URL, must be **inside** the property the call
names. Both checks share one implementation (`gsc_unified.validation.url_scope_reason`):

- **Host.** `sc-domain:example.com` accepts `example.com` and any subdomain.
  A URL-prefix property accepts only its exact host.
- **Scheme.** For a URL-prefix property, `http://` and `https://` are different
  properties; a mismatch is `scheme_out_of_scope`.
- **Path.** For a URL-prefix property the candidate path must start with the
  property's path **at a segment boundary**. For `https://example.com/blog/`,
  `https://example.com/blog-evil/x.xml` and `https://example.com/blog2/x.xml`
  are refused (`path_out_of_scope`); `https://example.com/blog/x.xml` is
  accepted. This is asserted over MCP in `tests/test_review_regressions.py` and
  `tests/test_stdio_unified.py`, not inferred from reading the code.

Two things this deliberately does **not** do:

- It does not decode before comparing. Search Console URL-prefix properties are
  literal string prefixes, and decoding first would let `/blog%2Fx` stand in for
  `/blog/x`. Encoded separators stay encoded, so they cannot widen the property.
- It does not treat a non-`/`-terminated property path as a bare prefix. Even
  though `PropertyAllowlist` normalises a URL-prefix property to end in `/`, the
  scope check also refuses `blog-evil` for an unnormalised `.../blog` property,
  so the two layers agree.

Dot-segments (`/a/../b`, `%2e%2e`, `%2E%2E`) and control characters (`%00`,
`%0A`) are refused before scope is even considered: a path that resolves
elsewhere cannot be proven to be inside a property. Percent-encoding is decoded
**once** with `urllib.parse.unquote`, matching what a server does: `%20` is a
space, `%2520` is a literal `%20`. Decoding twice would invent traversals that
can never occur and would silently change legitimate sitemap names.

What the caller supplies is what Google receives: the inspected URL travels
unchanged in the JSON body, and a sitemap URL is percent-encoded exactly once
into its path segment, so a single decode recovers the exact input
(`tests/test_review_regressions.py::test_space_in_a_sitemap_path_is_accepted_and_sent_unchanged`).

## Test

```bash
cd servers/gsc-unified
PYTHONPATH="src:../../packages/mcp_http_transport/src" ../../.venv/bin/python -m pytest
```

- `tests/test_stdio_unified.py` — real `initialize` / `tools/list` /
  `tools/call` over stdio against a fake provider; one read and one write
  through one server, per-half credentials, refusals with zero upstream
  requests, error mapping and redaction, redirects not followed, startup
  fail-closed.
- `tests/test_http_unified.py` — the same server on the authenticated HTTP
  transport: 401 before dispatch, Host allowlist, eight tools, read+write over
  HTTP, write-allowlist refusal.
- `tests/test_permission_invariants.py` — routing, allowlist separation,
  credential laziness and scope checks, verb sets, envelope behaviour.
- `tests/test_source_guarantees.py` — no imports of the original packages, no
  new origins, fixed verb sets, no free-form argument specs.
- `tests/test_review_regressions.py` — the defects found in review, each pinned
  by a test that fails on the pre-fix code: declared-scope verdicts
  (`verified` vs `unverified`), segment-boundary property scope, single-pass
  percent-decoding (`%20` / `%2520` / `%00`), exact preservation of the caller's
  URL, unknown-argument rejection at the SDK model *and* the middleware, and
  allowlist independence.
- `tests/test_http_startup.py` — the real `python -m gsc_unified.http_main`
  subprocess: exit `2` without a traceback for a bad port, a wildcard bind
  without a Host allowlist, a wildcard/malformed Host entry, a missing token and
  a missing allowlist; then `401` / `421` / `200` status codes on a live
  endpoint, and credential laziness in both directions (discovery needs no
  credential; a validated call resolves one; a refused call never does).

The suite denies all non-loopback network in a session fixture. The startup
tests use an unreadable `GOOGLE_APPLICATION_CREDENTIALS` path so credential
resolution fails locally and immediately instead of reaching the network.
