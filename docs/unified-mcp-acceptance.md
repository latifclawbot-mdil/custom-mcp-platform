# Unified MCP acceptance criteria (work in progress)

Base: `feature/write-integration` commit `61f719d404904d7665fabd1839ce56afc0dea0ca`. Preserve existing production services until the replacement and gateway controls are independently verified. This file describes intended controls, not proof of deployment.

## Goal

For each provider, one MCP server combines read and write tool catalogs. LiteLLM should enforce per-principal tool permissions both at discovery and invocation. A reader must be denied a hard-coded write tool name, not merely have it hidden. An authorized writer may call only individually granted tools. MCP metadata and tool discovery filtering are not authorization on their own.

## Non-negotiable security boundaries

- No change to existing financial exclusions or the disabled Google Play edit commit/publishing capability.
- Writes that require a human decision must not execute based on an agent-generated confirmation alone. An independently authorized approval must be enforced at an effect boundary; until verified, those effects remain blocked.
- MCP upstream bearer credentials must not be exposed to read-only agents. Private network placement alone is not a per-caller authorization boundary: a direct client holding the upstream bearer can invoke the upstream tool without passing through LiteLLM. The selected architecture uses gateway per-tool ACLs plus private placement and credential handling; verify these for the actual deployed topology.
- Preserve existing target allowlists, provider credentials, and running services while testing. Do not use production writes as smoke tests; fake providers must demonstrate mutations.
- Never use ZITADEL's login-client PAT as an administrative credential. New administrative credentials and grants need explicit controlled provisioning.
- No secrets or private topology in public source/commits.

## Acceptance evidence

1. One read/write catalog per provider; no duplicate tool names or regressions in schemas, annotations, target allowlists and existing provider exclusions.
2. Actual MCP initialize/list/call against isolated fake providers, including read success, write success for permitted caller, wrong/missing token rejection, hard-coded forbidden write rejection through LiteLLM, and cross-key session isolation.
3. Exact running LiteLLM version and deployed configuration verified. Model tool permission composition, inherited access, admin bypass, and all unlisted/default behavior measured on that version before cutover.
4. Tests cover bypass attempts against upstream server directly. If network isolation or identity delegation cannot be proven, explicitly retain that as a deployment blocker.
5. Document unsupported provider actions and any no-delete or irreversible-action restrictions. Verify secret redaction and no automatic retries on ambiguous mutation outcomes.
6. Independent review and a cutover/rollback plan are required before modifying live registrations, credentials, network or containers.

## Baseline on 61f719d

- Platform `make test PY=/home/prod/repos/custom-mcp-platform/.venv/bin/python`: 164 passed.
- Vendored Play and Search read suites run individually using the same interpreter: 150 and 254 passed.
- Play and Search writer suites run individually using the same interpreter: 414 and 215 passed.
- `scripts/gen_integrity_manifest.py --check`: passed.
- `make test-upstream` with an absolute `PY` override failed due to its `../../$(PY)` expansion; the two underlying suites were rerun individually and passed. This is a baseline invocation limitation, not a test failure in the suites.
