# Candidate verification notes

## Independently re-run on 2026-11-27

All three worktrees are uncommitted and pinned to `61f719d404904d7665fabd1839ce56afc0dea0ca`; production is unchanged.

- GSC candidate: `PYTHONPATH=src:../../packages/mcp_http_transport/src /home/prod/repos/custom-mcp-platform/.venv/bin/python -m pytest tests -q -p no:cacheprovider` — exit 0, 71 passed.
- Play candidate: same command — exit 0, 301 passed.
- ZITADEL candidate: `PYTHONPATH=src:tests:../../packages/mcp_http_transport/src /home/prod/repos/custom-mcp-platform/.venv/bin/python -m pytest tests -q -p no:cacheprovider -W error` — exit 0, 137 passed.

The results prove their tests pass, not acceptance or production readiness.

## Initial review findings (historical; remediation applied)

1. The Play candidate uses a single package allowlist for reads and writes. This can widen writes to packages previously read-only; retain independent target scopes or prove equivalent configuration before cutover.
2. Zitadel candidate has only a narrow user-oriented tool surface; it does not create service users, API applications or credentials. It is not comprehensive as requested.
3. Unauthenticated, empty-body POST routing probes against the actual instance: `/v2/projects/_search` returned 404 JSON and `/v2/users/123/grants/_search` returned 404 JSON, whereas `/v2/users` and `/v2/organizations/_search` returned 401 auth header missing. This indicates two proposed routes are likely unsupported; authenticated verification is still needed.
4. Zitadel approval replay protection is process-local. A restart can permit reuse before token expiry. Human identity and signer-key separation are not established by the fake-API tests.
5. None of the candidates is integrated into the shared deployment, configured with gateway per-key rules, or tested through deployed LiteLLM. No production registrations have been changed.
6. The direct-upstream bypass and compromised bearer risks are not yet resolved, and read vs write gateway enforcement has not been proven on the exact installed LiteLLM version.
7. The GSC candidate's README alleges `/blog/` permits `/blog-evil` but a direct validator probe showed it rejects that exact pair; the unnormalized `/blog` form can accept it. Actual call-site exposure depends on normalization and must be tested before treating it as a vulnerability.
8. The existing Logto PR's HMAC plan token can be minted by the agent itself and is not an independent human approval. It is out of this branch, but must not be called production-ready or silently reused for high-authority writes.

## Isolated gateway acceptance, v1.111.0

On the production Docker host, an **isolated** internal Docker network hosted a disposable PostgreSQL database, exact `ghcr.io/berriai/litellm:v1.111.0` image, GSC-unified candidate, and test client. No real provider credentials, production proxy or production database were used. A bearer-configured GSC server registered using `credentials: {auth_value: ...}`; two virtual keys had explicit `mcp_servers` and `mcp_tool_permissions`. Both access paths were exercised (see `docs/litellm-per-tool-evidence.md`):

- REST (`/mcp-rest/tools/list`, `/mcp-rest/tools/call`): reader 200 with one read tool; reader hard-coded write **403**; writer reached the tool and the server's target allowlist refused it.
- Streamable HTTP MCP (`/mcp`, real MCP SDK client): reader listed only the read tool; reader hard-coded write returned the "not allowed for your key/team" error.

Test containers and network were removed; the production proxy and the four existing Google MCP containers were read back as running. This verifies basic per-key behaviour for this version on these entry points only; it does not establish inherited team/group policy, deployed key grants, or other endpoints.

## Final suite state

`make test-unified` (Python 3.11, repo interpreter): GSC **138**, Play **506**, ZITADEL **329** passed. Platform **171** passed; predecessor integrity manifest OK (53 files). Review images for all three were built on the Docker host; each completed an MCP handshake offline (GSC 8 tools, Play 40, ZITADEL 10 in read mode). No production deployment, registration, credential or provider write has occurred.

Independent security/correctness reviews of the original candidates identified blocking defects (scope widening, a non-existent Play-mode HTTP configuration, broken ZITADEL routes, and agent-mintable approvals). All were fixed and each fix was re-reviewed; the remaining findings were robustness issues, which are fixed and pinned by regression tests (`servers/zitadel-ops/tests/test_review_regressions.py`, `servers/play-unified/tests/test_track_selection.py`). Do not deploy or replace existing services until the cutover steps in `docs/unified-mcp-cutover.md` have been performed.

## Version-specific LiteLLM v1.111.0 source review

The running image was independently observed as `ghcr.io/berriai/litellm:v1.111.0`. In the tagged upstream `litellm/proxy/mcp_server/auth/user_api_key_auth_mcp.py`, `get_allowed_tools_for_server` (lines 3225–3284) explicitly returns `None` meaning unrestricted on some unexpected permission-resolution errors for key/JWT authentication; known unreadable entitlement and several other flows deny with `[]`. In lines 3000–3018, a granting access group without a tool list can grant every tool. In `mcp_server_manager.py` lines 6188–6227 and 6376–6399, the call path invokes the per-key/team permission check; this establishes code intent, not effective production policy or correct behaviour on every gateway route. These properties make sole reliance on virtual-key ACLs unsafe without independent enforcement or a verified fail-closed policy covering the failure modes. Source: https://github.com/BerriAI/litellm/blob/v1.111.0/litellm/proxy/mcp_server/auth/user_api_key_auth_mcp.py#L3225-L3284 and https://github.com/BerriAI/litellm/blob/v1.111.0/litellm/proxy/mcp_server/mcp_server_manager.py#L6376-L6399. No production policy has been changed.
