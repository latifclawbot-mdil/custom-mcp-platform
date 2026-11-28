# Live LiteLLM / Coolify inspection — Play and Search migration baseline

**Observed:** 2026-11-28T02:05–02:26Z. Read-only. No MCP server, key, team, env var,
container or deployment was created, modified or restarted. No provider API was
called. No credential value is recorded here.

Gateway: `https://proxy.xsama.org`, LiteLLM **1.111.0** (from `/openapi.json`),
`/health/readiness` = `{"status":"healthy","db":"connected"}`.

## 1. Existing Play / Search MCP containers (Coolify 4.7.9)

| Role | App UUID | Name | Compose | Branch | Commit | Alias on `coolify` net | Token env |
|---|---|---|---|---|---|---|---|
| read-only | `adlnps34rroh8ohvw0vkjkqd` | custom-mcp-private | `/deploy/docker-compose.yml` | `main` | `eb12bc61` | `play-console-mcp`, `search-console-mcp` | `PLAY_MCP_TOKEN_FILE`, `GSC_MCP_TOKEN_FILE` |
| writers | `catxsbtuvjovljpc5pefze9e` | custom-mcp-writers | `/deploy/docker-compose.writers.yml` | `feature/write-integration` | `61f719d4` | `play-console-writer-mcp`, `search-console-writer-mcp` | `PLAY_WRITER_MCP_TOKEN_FILE`, `SEARCH_WRITER_MCP_TOKEN_FILE` |

Both: `running:healthy`, `restart_count: 0`, no `ports_mappings`, no persistent or
file storages (secrets arrive as Compose `file:` secrets). Only one app deployment
exists for each (`eb12bc61` on 2026-11-01/02); the writers app was created
2026-11-04 against `feature/write-integration`.

The read container was observed serving MCP sessions to the gateway on
2026-11-24/25 (peer `172.18.0.15`, `172.18.0.4`, `172.18.0.35` on the `coolify`
bridge), so at least one live MCP registration points at these containers.

Target unified containers (not deployed, not registered): same four aliases, but
`play-unified` in place of `play-console` (39 tools, 4-packaged 40 per server docs).

## 2. MCP servers currently registered in LiteLLM (`GET /v1/mcp/server`)

| server_name / alias | server_id | transport / auth | tools served to caller key | health |
|---|---|---|---|---|
| cloudflare | `7288c5c8-3e78-4968-a98a-6ecfe0e103f8` | http / bearer_token | 4 | healthy |
| coolify | `14576deb-d546-41c6-99f0-7371317f7992` | http / bearer_token | 83 | healthy |
| figma | `f0721dd2-7e8f-4826-add3-10f2f28f2b2b` | http / oauth2 | 50 | unknown |
| Graphify | `c2146dc3-9030-4ce3-a25d-2d821493cd6f` | http / bearer_token | 17 | healthy |
| hugging_face | `4922f069-3a36-43f4-a79e-f98a20b3e448` | http / oauth2 | 6 | unknown |
| n8n | `1247373c-4a25-48a9-8a1d-331d5d56117f` | http / bearer_token | 50 | healthy |

**No Play or Search (GSC) server registration is visible in this gateway.** No
registered server exposes the alias `play-console-mcp`, `search-console-mcp`,
`play-console-writer-mcp` or `search-console-writer-mcp`, and no tool names of the
form `play_*`, `gsc_*` or `listings*` appear in `/v1/mcp/tools` (210 tools total) or
via `mcp_tool_search`.

Evidence: `/v1/mcp/server`, `/v1/mcp/tools`, `GET /v1/mcp/server/<id>`,
`/v1/mcp/server/health`, `GET /public/mcp_hub` (empty), and
`POST /mcp-rest/tools/call` `mcp_tool_search` for "google play console",
"search console gsc", "android app reviews" (10 results each, zero Play/GSC hits).

**Blocker:** whether the Play and Search MCPs are served through this gateway at all
cannot be established from outside as a non-admin, and the observation above is
incomplete on purpose: `GET /v1/mcp/server` returns only servers **the calling key
may use**. This key demonstrably lacks Play/GSC access (no Play/GSC tool appears in
its 210-tool view or in `mcp_tool_search`), so a restricted Play/GSC registration
would be invisible to it — absence here is **not** proof of absence. Only a LiteLLM
admin read of the full server table and the key/team permission rows can settle it.
If they are expected here, the registration may be missing, disabled, or granted only
to other principals. `approval_status` is `active` for all six visible servers, so
that field hides nothing.

## 2b. The gateway does serve these containers, to someone

On 2026-11-24T14:14Z and 2026-11-25T17:16–17:17Z **both** the read app and the
writers app logged a complete MCP handshake (`POST /mcp` 200 / 202, `GET /mcp` 200,
`DELETE /mcp` 200) from the same peer addresses `172.18.0.4` and `172.18.0.35`, one
second apart from each other. On 2026-11-28T02:07Z the same pattern came from
`172.18.0.6`, inside the same window in which this inspection's own requests were
only to `proxy.xsama.org` over TLS. That correlation is consistent with, but does not
prove, the gateway health-checking MCP servers; container IPs cannot be mapped to
container names from outside the Docker host.

Conclusion: when these containers are called, the caller sees the **pre-unified**
catalogs (Play read-only, GSC read-only, and the two writer catalogs as separate
servers). Nothing observed shows a unified catalog in use.

## 3. Key/team access surface as seen by the caller key

- All six secrets in `~/.hermes/.env` — `LITELLM_GATEWAY`,
  `HERMES_CUSTOM_PROXY_XSAMA_ORG_API_KEY`, `MCP_LITELLM_PROXY_API_KEY` — are the
  **same** `sk-…` virtual key (25 chars).
- `GET /key/info` → 403 `Only allowed to call routes: ['llm_api_routes']`; the same
  for `/user/info`, `/team/list`, `/key/list`, `/v1/mcp/access_groups`,
  `/v1/mcp/discover`, `/v1/mcp/toolset`, `/v1/mcp/server/<id>/user-credentials`.
  → the key is a restricted **LLM-API-only** virtual key. Its `object_permission`
  (mcp_servers / mcp_tool_permissions / mcp_access_groups / mcp_tool_search_enabled)
  is **not readable with this credential**.
- Nevertheless `GET /mcp-rest/tools/list?server_id=<id>` returns 200 for **all six**
  servers, and `GET /v1/mcp/tools` returns the union (210) — access is not restricted
  per server for this key.
- All six registered servers have `allow_all_keys: false`, `mcp_access_groups: []`,
  `teams: []`, `available_on_public_internet` true except cloudflare, `is_byok: false`,
  `delegate_auth_to_upstream: false`, `credentials: null` on read (bearer values are
  not returned). So the grant to this key is explicit-per-key, not
  team/group inheritance — but the grant table itself is only visible to an admin.
- The gateway is reachable anonymously for `/health/*`, `/openapi.json`, `/ui/`
  (200, SSO-gated in practice) and `/public/mcp_hub` (empty).

**Implication for the migration:** "existing credentials are reusable" is **false**
for gateway administration. Nothing in the retrievable set can create a server, read
or write key/team permissions, or read another principal's grants. A LiteLLM admin
key (or UI session) is required for step 4 of `docs/unified-mcp-cutover.md`.

## 4. Precise semantics found while reading the live contract

From `/openapi.json` (1.111.0) — these drive the permission model:

- `NewMCPServerRequest` / `UpdateMCPServerRequest`: `server_name`, `alias`,
  `transport`, `url`, `auth_type` ∈ {none, api_key, bearer_token, basic,
  authorization, oauth2, …}, `credentials.auth_value` (`MCPCredentials`),
  `allowed_tools`, `mcp_access_groups`, `allow_all_keys`,
  `available_on_public_internet`, `timeout`, `max_concurrent_requests`, `rpm`.
- `LiteLLM_ObjectPermissionBase` (used by `GenerateKeyRequest.object_permission` and
  `UpdateKeyRequest`): `mcp_servers` (UUIDs), `mcp_access_groups`,
  `mcp_tool_permissions` (map `server UUID → [tool names]`), `mcp_toolsets`,
  `blocked_tools`, `mcp_tool_search_enabled`, `models`, `agents`, `vector_stores`.
- Registration is `POST /v1/mcp/server` (201), edit `PUT /v1/mcp/server`, remove
  `DELETE /v1/mcp/server/<id>`. API auth header for these routes is
  `x-litellm-api-key` **or** `Authorization: Bearer` (securityScheme `APIKeyHeader`).

Direct probe (`GET /mcp-rest/tools/list?server_id=…&tool_name=…`): the `tool_name`
query parameter is **ignored** — a granted and a non-granted tool name both returned
the full 50-tool n8n catalog. Do not use it as a policy probe; use the hard-coded
`POST /mcp-rest/tools/call {"name":"<alias>-<tool>"}` 403 path as
`docs/litellm-per-tool-evidence.md` does, or the `/mcp` client path.

## 5. Exact IDs and tool names for the plan

Live (to be replaced): four containers on two aliases each with its own bearer
token; 8 GSC tools, Play read-only catalog in `custom-mcp-private`, Play writer +
search writer catalogs in `custom-mcp-writers`.

Replacement targets (unregistered):
- `gsc-unified` — 8 tools: `gsc_list_sites`, `gsc_search_analytics`,
  `gsc_list_sitemaps`, `gsc_inspect_url` (read) / `gsc_add_site`, `gsc_delete_site`,
  `gsc_submit_sitemap`, `gsc_delete_sitemap` (write).
- `play-unified` — 39 tools (17 read + 22 write). Read: `list_reviews`, `get_review`,
  `list_device_tier_configs`, `get_device_tier_config`, `list_in_app_products`,
  `get_in_app_product`, `list_subscriptions`, `get_subscription`,
  `list_one_time_products`, `get_one_time_product`, `list_subscription_offers`,
  `get_subscription_purchase_v2`, `get_product_purchase`, `list_voided_purchases`,
  `get_order`, `list_app_recoveries`, `play_edit_get`. Write: `play_edit_insert`,
  `play_edit_validate`, `play_edit_delete`, `play_listing_update`,
  `play_listing_patch`, `play_listing_delete`, `play_listings_delete_all`,
  `play_details_update`, `play_details_patch`, `play_testers_update`,
  `play_testers_patch`, `play_data_safety_update`,
  `play_device_tier_config_create`, `play_review_reply`, `play_track_update`,
  `play_track_create`, `play_image_upload`, `play_image_delete`,
  `play_images_delete_all`, `play_bundle_upload`, `play_apk_upload`,
  `play_deobfuscation_file_upload`. Plus `play_describe_capability`.

Through the gateway the served names are `<alias>-<tool>` (as with
`n8n-search_workflows`). The alias must be chosen at registration and used verbatim
in `mcp_tool_permissions`.

## 6. Safe test plan (no provider mutation)

Server-side, before any gateway work:
1. `play_review_reply` on a non-writable package → refused by
   `_write_pkg`/`require_writable_package` **before** credentials or network.
2. Any write on a package in `PLAY_UNIFIED_READ_PACKAGES` but absent from
   `PLAY_UNIFIED_WRITE_PACKAGES` → same refusal.
3. `play_edit_insert` always creates an **uncommitted** edit; the server cannot
   commit (`edits.commit` is in `DISABLED_METHODS`). Prefer not to run it at all; the
   read-back tools (`play_edit_get`) suffice.
4. `play_track_update/create` need `PLAY_UNIFIED_ENABLE_RELEASE_GATE`; uploads need
   `PLAY_UNIFIED_ENABLE_ARTIFACT_UPLOAD` — keep both off and assert the tools refuse.
5. `gsc_add_site`/`gsc_delete_site`/`gsc_submit_sitemap`/`gsc_delete_sitemap` on a
   property outside `GSC_WRITE_ALLOWED_SITES` → refused by allowlist before network.

Gateway-side, with dedicated test keys only:
1. Read key: `GET /mcp-rest/tools/list?server_id=<new id>` → exact read subset.
2. Read key: `POST /mcp-rest/tools/call` hard-coded write name → expect 403
   `not allowed for your key/team`.
3. Write key: allowed write tool against a **deliberately non-writable** package or a
   property outside the write allowlist → 200 with `isError: true`, no provider write.
4. Same three over the `/mcp` Streamable-HTTP path with the `x-litellm-api-key`
   header.
5. Inheritance test: a key with **no** `object_permission.mcp_servers` must get 403 on
   the new server id and see no new tool names in `mcp_tool_search`.

## 7. Where the admin credential lives (path only, value not read)

The LiteLLM app `litellm-upstream` (`qusrfaos4e03genftygy5i3m`, same project)
carries `LITELLM_MASTER_KEY` (uuid `vc4kbjalmgabkulan0onmfm9`, non-preview) plus
`DATABASE_URL`, `REDIS_HOST/PORT/PASSWORD/DB`, `LITELLM_ENABLE_MCP_STDIO`, and the
Logto/SSO generic OIDC vars (`AUTO_REDIRECT_UI_LOGIN_TO_SSO` is set — the UI login
path is SSO). So an admin path exists and is retrievable **only** through the Coolify
API for that application; this inspection did not read or use it. Using it would
also be a credential disclosure to this agent, so it needs explicit operator
consent, not a default.

## 8. Open items before cutover

- Admin credential for `proxy.xsama.org` (LiteLLM): the app `litellm-upstream` holds
  `LITELLM_MASTER_KEY` (see §7), but it was deliberately neither read nor used. **It
  blocks registration and grant inspection** until the operator supplies an admin key
  or approves reading that one value for this purpose only.
- Play/GSC upstream bearer tokens exist only as mounted `file:` secrets on the VM
  (env vars hold paths, values not exposed by the Coolify API). The unified servers
  need **new distinct** upstream tokens and their own aliases; do not reuse the
  predecessor tokens unless deliberately, and never the same token for read and write.
- Confirm the live gateway registration names (if any) for the four current aliases
  once an admin can read `key/info`/`/v1/mcp/server` fully; the migration must not
  delete a predecessor it cannot first recreate.
