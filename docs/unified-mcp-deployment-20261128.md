# Unified Google MCP deployment — 2026-11-28

**State:** the two unified servers are deployed and registered, and the Hermes
key can use their read tools. The four predecessor servers are still running
and still registered; nothing has been retired.

## Deployed

Coolify application `custom-mcp-unified-google`, UUID
`qcxdmhbzs8norexymtebw7xi`, project *Vlobel* → *production*, server
`Production-Server-VM`, compose `deploy/docker-compose.unified.yml` at commit
`8699eb22f0fcc795600e06d1311ac3fe7123c9aa` on `feat/unified-mcp-gateway`.
Deployment `f59ujiovhahpx50ivqjwwh7q` finished; both containers healthy.

| Service | Alias on `coolify` | Image | Tools | Endpoint |
|---|---|---|---|---|
| `gsc-unified-mcp` | `gsc-unified-mcp` | `custom-mcp/gsc-unified:sha-64237895…` | 8 | `http://gsc-unified-mcp:8080/mcp` |
| `play-unified-mcp` | `play-unified-mcp` | `custom-mcp/play-unified:sha-64237895…` | 40 | `http://play-unified-mcp:8080/mcp` |

Both: uid 10001, read-only rootfs, `cap_drop: ALL`, no published host ports,
bearer required (anonymous `POST /mcp` → 401), Host allowlist = alias +
`127.0.0.1`. Fresh 64-byte bearer tokens were minted per service into
`/var/lib/custom-mcp-unified-secrets/{gsc,play}.token` (mode 0400, uid 10001);
the predecessor tokens were **not** reused. Provider service accounts are the
existing host files, mounted read-only:

- read: `/var/lib/custom-mcp-platform-secrets/gsc-service-account.json`
- write: `/var/lib/custom-mcp-writer-secrets/search-service-account.json`
- Play: `/var/lib/custom-mcp-platform-secrets/play-service-account.json`

Allowlists were copied from the **running** predecessors, not guessed:

- Search: the same five properties for read and write —
  `advistaltd.com, afnosh.com, exim.community, goaimex.com, vlobel.com`
  (`sc-domain:` form). Identical in both direction, as before.
- Play: read `studio.dhanda.pos`; **write list empty**, so every Play write is
  refused at the server. Release and artifact-upload gates are `false`.

## Gateway

| Server | server_name / alias | UUID | Tools granted to `latfi` |
|---|---|---|---|
| `gsc-unified-mcp` | `gsc_unified_mcp` | `2b3d5ec8-5444-4258-8276-754c1ee0e3d4` | 4 read tools only |
| `play-unified-mcp` | `play_unified_mcp` | `bb9885de-c835-479a-92d1-06105f86108a` | 18 read tools only |

Verified with the real `latfi` key after the proxy restart:

- `gsc_unified_mcp`: `tools/list` 200 with 4 tools; `gsc_list_sites` 200
  returning live property data; hard-coded `gsc_add_site` → **403** "not allowed
  for your key/team".
- `play_unified_mcp`: `tools/list` 200 with 18 tools; `list_reviews` 200;
  hard-coded `play_listing_update` → **403**.
- Pre-existing grants intact: coolify 83, cloudflare 4, n8n 50, figma 50,
  hugging_face 6, Graphify 17 tools.
- `/mcp` streamable-HTTP `initialize` with the key → 200.

Registration notes that cost time and will cost it again:

- `server_name` and `alias` may not contain `-`; both are `*_mcp`.
- With the bearer configured for an HTTP upstream, the API expects
  `credentials: {auth_value: …}`; `auth_value` at the top level is ignored and
  discovery fails with "misconfigured: MCPBearerTokenAuth requires a usable
  upstream credential".
- The grant column stores older servers by **name** in this deployment, but
  authorisation matches on **UUID**. The `latfi` row was rewritten to UUIDs for
  all eight servers and the proxy restarted, because grants are cached in memory.
- Certificates/UA: the public host returns Cloudflare `error code: 1010` to
  non-browser clients, so admin calls were made to `127.0.0.1:4000` inside the
  container.

## Not done

- Predecessors (`custom-mcp-private` `adlnps…`, `custom-mcp-writers` `catxsb…`)
  and their four registrations are untouched and still running. Their grant to
  `latfi` was already ineffective before this work (`google_*` servers were not
  in the row), so they are idle rather than load-bearing. Retirement is the next
  step and needs its own verification.
- No write tool has been called against a real provider. Only read tools were
  exercised, deliberately.
- ZITADEL not deployed.
