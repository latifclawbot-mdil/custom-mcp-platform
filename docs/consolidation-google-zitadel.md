# Consolidated Google + ZITADEL MCP deployment — reversible cutover

**Status: candidate. Nothing here has been deployed, committed or pushed.**
The live applications, their containers, volumes, credentials and gateway
registrations are unchanged.

**Base:** `2b79b1ddbbb08e585c6b2b710c728a30be3ceb88` · **Worktree:**
`/home/prod/repos/mcp-fleet-consolidation` · **Branch:**
`feat/consolidate-google-zitadel-deploy` (not pushed).

## What changes

| Today | After |
|---|---|
| Two applications: one running `deploy/docker-compose.unified.yml`, one running `deploy/docker-compose.zitadel.yml` | One application running `deploy/docker-compose.consolidation.yml` |
| 3 containers, 2 deployment units, 2 deploys per change | 3 containers, 1 deployment unit, 1 deploy per change |
| Each container answers to the alias its gateway registration resolves | Each container answers to a **new** alias; the three registrations are re-pointed in place |

Unchanged, deliberately:

- **Three separate processes.** `gsc-unified-mcp`, `play-unified-mcp` and
  `zitadel-ops-mcp` keep their own images, UID 10001, read-only rootfs,
  `cap_drop: ALL`, tokens, provider credentials and (ZITADEL) two volumes. No
  code is merged and no tool, allowlist or write posture changes value.
- **Registration ids and grants.** The gateway is edited by changing the
  upstream URL of each existing registration; `server_name`, `alias`, the
  bearer credential and the per-key grants stay as they are, so no grant has to
  be re-derived.
- **Tokens** — the consolidated application reuses the existing host token
  files, so any registration that holds one keeps working.
- **ZITADEL write posture** `ZITADEL_MCP_MODE=apply` +
  `ZITADEL_MCP_APPROVAL=agent`, written as literals so a stray variable cannot
  flip them mid-move.
- **Play financial exclusions** — enforced in `servers/play-unified` policy
  (`FINANCIAL_METHODS` is neither readable nor writable), plus
  `PLAY_UNIFIED_WRITE_PACKAGES` carried over verbatim and the publishing gates
  pinned to `false`.
- **Persistent state** — the same two Docker volumes, attached by name.

## The three new aliases, and why nothing is deleted first

The new stack publishes **only** these names, one per container:

| Service | Alias published by the consolidated stack |
|---|---|
| `gsc-unified-mcp` | `gsc-unified-cutover` |
| `play-unified-mcp` | `play-unified-cutover` |
| `zitadel-ops-mcp` | `zitadel-ops-cutover` |

None of them is a name any registration resolves today, and each container's
`MCP_HTTP_ALLOWED_HOSTS` is that one alias plus `127.0.0.1` — no old alias, no
wildcard. Play gets a new name like the other two: its registration also points
at a container in the application being replaced.

That is what makes the cutover reversible in both directions. Docker DNS on a
user-defined bridge keeps every alias of every container, so two applications
publishing the same alias resolve unpredictably (round-robin). With disjoint
name sets, at every moment each name has exactly one owner:

```
old app:  gsc-unified-mcp, play-unified-mcp          (unchanged)
old app:  zitadel-ops-mcp                            (unchanged)
new app:  gsc-unified-cutover, play-unified-cutover, zitadel-ops-cutover
```

So the old applications keep serving every registration until the gateway is
re-pointed, and no step requires deleting a running application first. The
aliases are **temporary** in that they are introduced for this move, and
**stable** in that they are literals in the compose file and the gateway keeps
resolving them; renaming one later is another gateway edit, not a redeploy.

## Where it is deployed: the existing Google application, in place

The consolidated stack is deployed by **converting the existing Google
application**, not by creating a fourth one. Feasibility, from the live
application record:

- Its compose location, base directory and branch are per-application settings;
  `docker_compose_location` and `git_commit_sha` are writable through the API and
  the panel. Deploying re-reads the compose file from git at the pinned commit,
  so the file does not have to be the one the app ran before.
- It has **no persistent storage rows**. That matters: Coolify's parser keeps a
  legacy `<uuid>_<source>` name when the resource already has a storage row under
  it, and records a warning, instead of using the external volume as written. A
  resource with no rows takes the external name directly. (Converting the
  ZITADEL application instead would hit exactly that path: its two rows exist, so
  Coolify would keep the old names and keep owning the volumes.)
- It already holds every Google-side variable the consolidated file reads.

The cost is a **Google outage window**: deploying stops the application's
current containers before the new ones start, so `gsc-unified-mcp` and
`play-unified-mcp` stop answering while the three new containers build and come
up, and stay dark until the gateway URLs are re-pointed (step 6). That window is
accepted for Google. The **ZITADEL application is not touched** until the new
ZITADEL container is verified, so ZITADEL keeps serving its registration
throughout the Google phase.

If the in-place conversion turns out to be blocked (for example the panel refuses
the compose-location change on a running application), create a **new**
application with the same settings and the new compose file, and treat the old
Google application as one more predecessor to delete in step 8. A new
application has no storage rows either, so the volume behaviour is the same; the
only difference is one more application to retire, and a new UUID whose only
consequence is that any external reference to the old application's UUID (none
is known) would need updating.

## Volume names: three independent fail-closed checks

The two ZITADEL volumes are declared `external` with names from application
variables, because Coolify renames any non-external named volume to
`<application-uuid>_<source>` and records it as storage it may later remove. A
consolidated deploy runs under a different UUID, so the rename would strand the
live audit log and secret sink on empty look-alikes.

The names cannot be `${VAR:?…}` in the `name:` line: Coolify validates the raw
text of the file before interpolation and accepts only a Docker volume name or a
`${VAR}` / `${VAR:-default}` form. The three checks close that gap:

1. **In the compose file, on each mount.** Every ZITADEL volume entry carries an
   `x-volume-guard.name` in the `${VAR:?message}` form. Coolify's parser puts a
   volume entry back *exactly as written* when its source is a top-level
   `external` volume, and Compose interpolates `x-` keys in a long-syntax entry,
   so the guard survives the trip through Coolify and fails `docker compose`
   with `required variable ZITADEL_AUDIT_VOLUME is missing a value: …` when a name
   is unset **or empty**. The guard must not be a *top-level* `x-` section:
   Coolify builds its generated compose from services, volumes, networks,
   configs and secrets only, so a top-level extension key is dropped before
   Compose sees it, and a local `docker compose config` would pass while
   protecting nothing. This was checked by running the v4.7.10 parser
   (`docs/coolify-external-volume-verification.md`) on this file: top-level keys
   in its output are `services volumes networks secrets` with the guard present
   inside the volume entries; Compose on that output exits 1 with the two
   required variables unset or empty, and renders `name: <value>`,
   `external: true` when they are set. Removing the guard from the same output
   reproduces the silent failure — an empty audit name renders as
   `external: true` with no name, i.e. a look-alike volume.
2. **`deploy/check_volumes.sh`** renders the deployment file with Compose against
   the application's env file and compares the *rendered* volume names with the
   values in that file, then requires both volumes to exist, the names to differ,
   and the audit volume to hold a non-empty `audit.jsonl`. A name that renders as
   `<project>_zitadel-audit` — the shape an empty `name:` produces — is refused.
3. **`deploy/preflight-volume-names.compose.yml`** is the bounded preflight: a
   single throwaway container from the deployment's own ZITADEL image, root,
   read-only rootfs, no capability, no network of its own, mounting the two
   volumes `:ro` and printing owner/mode. `external: true` means Docker never
   creates them, so a wrong name fails with `no such volume`, and a secrets
   volume that is not `10001:10001 0700` fails the check.

Checks 2 and 3 are operator-run on the host **before** the deploy. Coolify's own
`pre_deployment_command` is not a substitute: it runs `docker exec` inside an
already-running container of the same application, which on a first deploy does
not exist and which has no Docker socket.

## Environment variables for the consolidated application

Add to the converted application's production variables. Every value is copied
from the two live applications' variable *lists*; nothing is retyped from a
document. Keys only:

| Key | Source |
|---|---|
| `GSC_ALLOWED_SITES`, `GSC_WRITE_ALLOWED_SITES` | Google app (unchanged; read and write lists stay separate) |
| `PLAY_UNIFIED_READ_PACKAGES`, `PLAY_UNIFIED_WRITE_PACKAGES` | Google app (the write list is empty today and must stay required-but-empty) |
| `GSC_UNIFIED_MCP_TOKEN_FILE`, `PLAY_UNIFIED_MCP_TOKEN_FILE`, `ZITADEL_MCP_TOKEN_FILE` | respective apps |
| `GSC_READ_SERVICE_ACCOUNT_FILE`, `PLAY_SERVICE_ACCOUNT_FILE` | respective apps |
| `GSC_WRITE_SERVICE_ACCOUNT_FILE` | Google app, **only if present there** |
| `ZITADEL_CLIENT_CREDENTIALS_HOST_FILE` | ZITADEL app |
| `ZITADEL_BASE_URL`, `ZITADEL_SERVICE_USER_ID` | ZITADEL app |
| `ZITADEL_SECRETS_VOLUME`, `ZITADEL_AUDIT_VOLUME` | **new**: the two names the live ZITADEL container mounts |

All of them must be `is_literal: true`, `is_runtime: true`, **`is_buildtime:
false`**. The live applications currently mark their keys buildtime as well;
copying that would hand host credential paths to `docker compose build`, which
interpolates the file. Preview values are not used (no preview deployments).

Do not copy Coolify's own keys (`COOLIFY_*`, `SERVICE_NAME_*`, `SOURCE_COMMIT`,
`HOST`): Coolify injects them per application and they would be stale or wrong.

### The read/write credential split is a pass-through, not an assumption

An earlier draft of this candidate asserted that the live deployment runs two
distinct Google principals and made a second service-account file a hard
requirement. That was not established. What the server does
(`servers/gsc-unified/src/gsc_unified/auth.py`):

- reads resolve Application Default Credentials from
  `GOOGLE_APPLICATION_CREDENTIALS` with the `webmasters.readonly` scope;
- writes use `GSC_WRITE_SERVICE_ACCOUNT_FILE` **when it names a readable file**,
  otherwise ADC, with the `webmasters` scope.

So one file for both halves is a valid live configuration, and the compose file
now models that: `GSC_WRITE_SERVICE_ACCOUNT_FILE` is an optional variable, empty
means "same credential as the read half", and the write secret falls back to the
read file path so the mount is never a file nothing declared. Whether the live
deployment has a second principal is read from its variable list at cutover
time, not assumed. The two *allowlists* stay separate either way: that is what
keeps a readable property from becoming writable.

## Cutover order

Nothing is deleted before the replacement is verified. Steps 1–4 are read-only
or additive.

1. **Pre-flight (read-only).**
   - Record `docker inspect` of the three live containers: aliases, mounts,
     image, user. This is the rollback reference.
   - Snapshot `audit.jsonl` off-host (`docker cp` from the live ZITADEL
     container) and note its line count.
   - Read the two live applications' variable **keys** and confirm the table
     above; note whether `GSC_WRITE_SERVICE_ACCOUNT_FILE` is present.
   - Assemble an env file with exactly the application's variables and run
     `sh deploy/check_volumes.sh <that file>`; expect exit 0 and
     `audit.jsonl` reported non-empty. Optionally also run the bounded preflight
     (`deploy/preflight-volume-names.compose.yml`) with the same file.
   - Confirm the gateway registrations resolve the three old aliases (they do
     today) and record each registration's id and upstream URL.

2. **Pin the reviewed commit.** The deploy reads the compose file from git at
   the application's `git_commit_sha`, so the commit that contains
   `deploy/docker-compose.consolidation.yml` must be on the branch and pushed
   first. This workstream does not commit or push; the cutover operator does.
   Verify with `git cat-file -e <commit>:deploy/docker-compose.consolidation.yml`.

3. **Add the variables** from the table to the application's production set,
   including the two volume names. Read the key list back; a missing
   `ZITADEL_*_VOLUME` stops the deploy at step 5 instead of creating an empty
   volume.

4. **Point the application at the new file, without deploying yet.** Update
   `docker_compose_location` to `/docker-compose.consolidation.yml`,
   `base_directory` to `/deploy`, `git_commit_sha` to the reviewed commit, and
   `ports_exposes` to `8080` (the compose services expose 8080; with no domains
   this only keeps the record consistent). Keep `instant_deploy: false`. Do not
   set `docker_compose_domains`: this deployment has no domain and no proxy
   route.

5. **Deploy.** Expect three containers healthy. If the ZITADEL container
   crash-loops with a mode/ownership refusal, the volume attached is the wrong
   one: stop and roll back (below) rather than letting it initialise anything.
   The Google outage window starts here.

6. **Verify the new containers before any registration changes.**
   - `docker inspect` each new container: `Mounts[].Name` for the ZITADEL
     container must equal the two volume names from the env file; `docker volume
     ls` must show no volume created in this deploy.
   - Anonymous `POST /mcp` → 401 on all three aliases.
   - `initialize` + `tools/list` with each existing bearer, **addressed to the
     new alias** (`gsc-unified-cutover`, `play-unified-cutover`,
     `zitadel-ops-cutover`).
   - A `Host` header outside the allowlist → 421, including each old alias.
   - `audit.jsonl` line count in the new container continues from the snapshot
     rather than starting at 0.
   - A read tool per server, called with the same bearer.

7. **Re-point the three gateway registrations in place.** Change only each
   registration's upstream URL to `http://<new-alias>:8080/mcp`, keeping the
   registration id, `server_name`, `alias`, credential and grants. Restart or
   reload the gateway if it caches upstreams, then verify through the gateway:
   `tools/list` and one read call per server with the caller key, and a
   hard-coded write tool → 403 at the gateway as before. Google is back; ZITADEL
   now answers from the new container.

8. **Stop, verify, then delete the old ZITADEL application.** Stop its
   containers and confirm the gateway still serves ZITADEL from the new one.
   Then delete the old application with *volume*, *network* and *cleanup*
   deletion **disabled**, and confirm both volumes still exist and that
   `audit.jsonl` continues. If the Google application was converted in place
   there is nothing else to delete; if a new application was created instead,
   delete the old Google application the same way, after the same check.

9. **Final state.** One application, three containers, three registrations
   pointing at the three cutover aliases. The old aliases are published by
   nothing; they are free, and restoring one later would be a second gateway
   edit, not part of this cutover.

## Rollback

Because nothing is deleted before step 8, rollback is cheap at every point.

- **Before step 5 (deploy):** revert the application record
  (`docker_compose_location` back to `/docker-compose.unified.yml`,
  `git_commit_sha` back to the commit it ran, `ports_exposes` back to `80`) and
  remove the added variables. Nothing ran.
- **After step 5, before step 7:** point the record back and redeploy. The old
  compose file publishes the old aliases again, so the gateway needs no change;
  the Google containers come back under the names the registrations already
  resolve. The new containers are gone after that deploy. ZITADEL never moved.
- **After step 7:** the registrations point at the new aliases, so a rollback
  also re-points them back to the old aliases — the same edit as step 7, in
  reverse, with the ids unchanged. Then revert and redeploy the application
  record, and stop the consolidated containers **before** the old ones start so
  no alias is ever doubled.
- **After step 8:** the old ZITADEL application no longer exists, so rollback
  means re-creating it from `deploy/docker-compose.zitadel.yml` at the commit it
  ran. Its compose declares non-external volumes, so Coolify attaches
  `<new-uuid>_zitadel-audit`-style names — check `docker inspect` against the
  volume names before declaring the rollback good, and point the volume names at
  the originals if the re-created application would otherwise start empty.
- **Audit records written during the window are kept.** Copy `audit.jsonl` out
  of the volume before any operation that could initialise it, and append the
  interval to the restored file rather than discarding it.

Nothing in rollback touches credential files, the gateway's grants, or the
volumes' contents.

## Risks and limits of this candidate

- **Not deployed.** Everything above is a plan plus offline checks; no container
  was created from this compose file. `docker compose config` was run for real
  (Docker Compose v5.8.1) with synthetic values, including the fail-closed cases,
  but no image built from this tree has been started.
- **The Google outage window is real.** Steps 5–7 are the outage; its length is
  build time plus the verification in step 6.
- **Gateway unreachable from here.** The registration URLs were not re-read
  from the running gateway. If any registration points at a container name
  rather than one of the three old aliases, that registration needs the same
  edit; check before step 5.
- **Volume names cannot be proven by the compose file alone.** The guard proves
  a name is set, not that it is the right volume. Step 1's gate and step 6's
  mount comparison are what prove it.
- **One Coolify application owns three services.** A future edit that drops
  `external:` from a volume would make Coolify own and prefix it. The test suite
  pins `external` and the variable form, but a panel-side change would not be
  caught until the next deploy.
- **`docker_compose_raw` is stale until the first deploy.** The update endpoint
  does not re-read the compose file; the deploy does. Do not edit
  `docker_compose_domains` (or anything that reads the stored copy) between
  step 4 and step 5.
- **The build interpolates the file.** A build-time variable set to a host path
  would leak it into build metadata; that is why every key here is runtime-only.
- **Other worktrees were not modified.** This candidate lives only in
  `/home/prod/repos/mcp-fleet-consolidation` (branch
  `feat/consolidate-google-zitadel-deploy`).

## Files

| File | Role |
|---|---|
| `deploy/docker-compose.consolidation.yml` | the single-application deployment |
| `deploy/consolidation.env.example` | placeholder variables, one per host file |
| `deploy/check_volumes.sh` | pre-deploy gate: renders with Compose, then checks existence and audit content |
| `deploy/preflight-volume-names.compose.yml` | bounded preflight: mounts both volumes read-only in a throwaway container |
| `tests/test_consolidation_compose.py` | invariants, plus real `docker compose config` runs with synthetic values |
| `docs/coolify-external-volume-verification.md` | independent run of Coolify's parser against these files: why the guard is per-mount, not top-level, and what an empty name renders as |
