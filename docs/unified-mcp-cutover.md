# Unified MCP deployment and cutover checklist

Status: **candidate images only**. This is not a report of a deployed or registered service. Do not remove the four existing Google MCP containers while performing these checks.

## Target layout

- One `gsc-unified` server: four Search Console read and four write tools. Preserve separate `GSC_ALLOWED_SITES` and `GSC_WRITE_ALLOWED_SITES`; mount read and write provider credential files and a private endpoint bearer token.
- One `play-unified` server: reads and selected non-financial writes. Preserve separate `PLAY_UNIFIED_READ_PACKAGES` and `PLAY_UNIFIED_WRITE_PACKAGES`. Keep `PLAY_UNIFIED_ENABLE_RELEASE_GATE` and `PLAY_UNIFIED_ENABLE_ARTIFACT_UPLOAD` disabled unless explicitly authorized. `edits.commit` and financial methods remain absent.
- One `zitadel-ops` server, initially read-only. It needs its own ZITADEL service-user RSA key JSON and numeric user ID; the existing login-client PAT or admin password is not the management credential. Before writes, provide the operator's *public* approval key and a persistent nonce store shared across all replicas. Keep the corresponding signing key outside the calling agent's reach.

For each endpoint explicitly configure `MCP_HTTP_ALLOWED_HOSTS` with the exact Docker network alias the gateway uses plus `127.0.0.1` for local diagnostics; set the bearer using `MCP_HTTP_AUTH_TOKEN_FILE`. Do not publish host ports. Provider credentials and bearer tokens are delivered as mounted files, not in source/image. Match file owner/mode to container uid 10001 and the server's file permission checks.

## Promotion steps

1. Finalize and independently review the source; build images from that exact tree. Candidate images tagged `review-20261127` are test artifacts, not release tags.
2. Record existing MCP server IDs, key/team tool permissions, target allowlists and health. Store sensitive values only in the operator's secret store, not in logs.
3. Start each unified candidate **alongside** its predecessor(s), on the private network, under a new alias. Verify authentication, MCP initialize, tool list, correct target allowlists and read-only provider queries. The ZITADEL read test needs an approved dedicated service-user credential, currently absent.
4. Register the new server in LiteLLM with a distinct upstream credential. Configure explicit per-key tool permissions using server UUIDs. Gateway authorization is distinct from upstream endpoint authentication and from human write approval.
5. With dedicated test keys, prove read discovery, hard-coded denied write, allowed write reaching a **fake or non-mutating refusal**, missing key, and no unexpected grants via team/group inheritance. Recheck tool names as served through the gateway. Never mutate production Google properties solely as a smoke test.
6. Switch the intended caller keys to the replacement, verify actual intended read flows, and only then retire predecessor registrations. Keep predecessor images, credentials and registrations recoverable through the observation window; do not delete shared resources.

## Rollback

Restore the previous key/server grants and point clients back to the original endpoints. Confirm their expected read/write catalogs, authorized reads and key permissions. Restore traffic to predecessor containers before stopping any replacement. Do not recreate provider credentials or modify identity settings as part of rollback unless specifically authorized.

## Evidence available

- Unit and fake-provider suites, final run on Python 3.11: GSC 138, Play 506, ZITADEL 329 passed.
- Platform suite: 171 passed; predecessor integrity manifest OK (53 files).
- Review images built with Python 3.11.15 and started offline with synthetic settings; GSC and Play returned 8 and 40 tools, ZITADEL read mode returned 10.
- Isolated v1.111.0 LiteLLM with disposable PostgreSQL and a synthetic GSC server: over REST a read key saw one read tool and got 403 for a hard-coded write; over the Streamable HTTP MCP path the same key listed one tool and was refused the write. A write key reached the tool and was stopped by the server's target allowlist. No production proxy configuration was changed.

## Remaining before cutover

- A dedicated ZITADEL service-account key (with `user.write` / `project.app.write` / `user.grant.read` as needed) and an operator approval key pair; neither exists yet.
- Test the gateway policies against the **real** registered servers and the intended keys, including inherited team/group access. The isolated test covers explicit per-key grants only.
- No live provider write has been exercised. ZITADEL reads against the real instance are unverified.
- Tool-level authorization in LiteLLM does not constitute human approval; high-authority ZITADEL writes remain separately approval-gated via the operator's signing key.
