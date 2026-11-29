# zitadel-ops — read/write MCP server for a self-hosted ZITADEL, with an explicit write policy

One MCP server that reads and writes a single self-hosted ZITADEL instance
(target deployment: ZITADEL 4.20.5 behind `https://<instance>`), authenticated as
a ZITADEL **service account** (private-key JWT, or client credentials). Write
policy is explicit: `signed` (default with `apply`) gates every write behind a
token this server cannot produce, or `agent` (opt-in) lets the calling agent
decide and executes a write on the first call.

Status: **new, unreleased, never deployed by this repository.** The API shapes come
from the **v4.20.5** protobufs, the route liveness from unauthenticated status
probes (the two old REST routes return 404; the Connect routes return 401), and
behaviour from a fake that serves real HTTPS and verifies real RS256 assertions
and real HTTP Basic client-credential exchanges (`tests/fake_zitadel.py`). No
real write has been sent by this server. A real-credential read-only check of
the *credential exchange and the read endpoints* was performed out of band; the
write paths, the field-level request bodies and the approval flow remain
verified only against the fake. See [`docs/limitations.md`](docs/limitations.md)
for what that does and does not prove.

## What it can do

Reads (advertised in both modes):

| Tool | Effect | Calls |
| --- | --- | --- |
| `zitadel_whoami` | read | `GET /v2/users/{service_user_id}` when a user id is configured — prints credential fingerprints, never the key, client id or secret |
| `zitadel_health` | read | `GET /.well-known/openid-configuration` — no auth; compares issuer to the configured origin |
| `zitadel_list_capabilities` | read | none — the implemented/not-implemented list, generated from the registry |
| `zitadel_list_users` | read | `POST /v2/users` with optional email / username / org / state filters |
| `zitadel_get_user` | read | `GET /v2/users/{id}` |
| `zitadel_list_user_authorizations` | read | `POST /zitadel.authorization.v2.AuthorizationService/ListAuthorizations` (Connect) |
| `zitadel_list_applications` | read | `POST /zitadel.application.v2.ApplicationService/ListApplications` (Connect); `clientId` projected for API **and** OIDC applications, never a secret |
| `zitadel_list_machine_keys` | read | `POST /v2/users/keys/search` (`ListKeys`) — key **metadata** only, never key material |
| `zitadel_list_personal_access_tokens` | read | `POST /v2/users/pats/search` (`ListPersonalAccessTokens`) — token metadata only |
| `zitadel_list_organizations` | read | `POST /v2/organizations/_search` |
| `zitadel_get_default_organization` | read | `GET /v2/settings` (needs `policy.read`) |
| `zitadel_list_projects` | read | `POST /zitadel.project.v2.ProjectService/ListProjects` (Connect) |
| `zitadel_list_project_roles` | read | `POST /zitadel.project.v2.ProjectService/ListProjectRoles` (Connect) — optional `role_key` or `display_name` filter (oneof) |

Writes (advertised only when `ZITADEL_MCP_MODE=apply`). Each is gated by the
configured policy — a signed approval, or the calling agent's own decision in
`agent` mode:

| Tool | Reversible? | Calls | Advertised |
| --- | --- | --- | --- |
| `zitadel_create_human_user` | yes (deactivate/delete) | `POST /v2/users/new`, then `GET /v2/users/{id}` read-back | always in apply |
| `zitadel_update_human_profile` | yes | `PATCH /v2/users/{id}` (names only), read-back | always in apply |
| `zitadel_deactivate_user` | yes | `GET`, `POST /v2/users/{id}/deactivate`, `GET` | always in apply |
| `zitadel_reactivate_user` | yes | `GET`, `POST /v2/users/{id}/reactivate`, `GET` | always in apply |
| `zitadel_delete_user` | **no** | `GET`, `DELETE /v2/users/{id}`, `GET` (verified: 404 or `USER_STATE_DELETED`) | always in apply |
| `zitadel_create_organization` | yes (delete not offered) | `POST /v2/organizations` (`AddOrganization`), read-back | always in apply |
| `zitadel_update_organization_name` | yes | `POST /v2/organizations/{id}` (`UpdateOrganization`), read-back | always in apply |
| `zitadel_create_machine_user` | yes | `POST /v2/users/new` (`machine`), read-back | always in apply |
| `zitadel_add_machine_secret` | yes (rotate/remove) | `GET`, `POST /v2/users/{id}/secret` — secret written **once** to a sink or named destination | with a sink or `ZITADEL_MCP_SECRET_DESTINATIONS` |
| `zitadel_create_machine_key` | yes (revocation not offered) | `POST /v2/users/{id}/keys` (`AddKey`) — key document written **once**; none with `public_key` | with a sink or a destination |
| `zitadel_create_personal_access_token` | yes (revocation not offered) | `POST /v2/users/{id}/pats` (`AddPersonalAccessToken`) — token written **once** | with a sink or a destination |
| `zitadel_create_api_application` | yes | `ApplicationService/CreateApplication` (Connect) — client secret (with `BASIC`) written once to a sink or named destination | with a sink or a destination |
| `zitadel_generate_application_secret` | yes (rotates) | `ApplicationService/GenerateClientSecret` (Connect) — written to a sink or named destination | with a sink or a destination |
| `zitadel_create_authorization` | yes | `AuthorizationService/CreateAuthorization` (Connect) | always in apply |
| `zitadel_create_project` | yes (delete not offered) | `ProjectService/CreateProject`, then `GetProject` read-back | always in apply |
| `zitadel_update_project` | yes | `ProjectService/UpdateProject` (only the settings supplied), `GetProject` read-back | always in apply |
| `zitadel_add_project_role` | yes (remove not offered) | `ProjectService/AddProjectRole`, then `ListProjectRoles` read-back | always in apply |
| `zitadel_create_oidc_application` | yes | `ApplicationService/CreateApplication` (`oidcConfiguration`) — client secret (with `BASIC`/`POST`) written once to a sink or named destination, then `GetApplication` read-back | with a sink or a destination |

The M2M flow is `create_machine_user` → `add_machine_secret` (or
`create_personal_access_token` / `create_machine_key`) → (optional)
`create_api_application` → `create_authorization`. The web-client flow is
`create_project` → `add_project_role` (once per role) → `create_oidc_application`
→ `create_authorization` for the users or service accounts that need the roles.
The organization flow is `create_organization` → (optionally)
`update_organization_name`. In `signed` mode each step is its own plan and its own
approval; in `agent` mode each step executes when called. The six
secret-returning tools — `add_machine_secret`, `create_machine_key`,
`create_personal_access_token`, `create_api_application`,
`generate_application_secret` and `create_oidc_application` — need a sink or a
named destination, see [Secrets](#secrets), because their response would
otherwise be the only place the one-time credential could go. (An OIDC create with
`auth_method_type` `OIDC_AUTH_METHOD_TYPE_NONE` or `_PRIVATE_KEY_JWT`, an API
create with `_PRIVATE_KEY_JWT`, and a key create with `public_key` issue no
secret — but the tool stays destination-gated because the other forms do.)

`create_project` and `update_project` never send a field the caller did not
supply, which is what makes `update_project` an update: in v4.20.5 every field
of `UpdateProjectRequest` is `optional` and an omitted one means "unchanged".
Both verify with a `GetProject` read-back and report `verified: false` with a
`verification` line — never an error inviting a retry — when the read-back
fails after the write succeeded. `add_project_role` has no id in its response, so
its only evidence is a `ListProjectRoles` read-back filtered on the key.

`zitadel_delete_user` is the only delete implemented, because it is the one the
user permitted. Every other ZITADEL delete (organizations, domains, authorizations,
project grants, machine keys/secrets, pats, IdP links, MFA factors, …) is listed
in `gate.DENIED_OPERATIONS` and has no tool. There is no generic request tool, so
"not a tool" means "not reachable".

## What it cannot do

Enumerated in full in `zitadel_list_capabilities` and
[`docs/limitations.md`](docs/limitations.md). In short: no project/grant
deletions or project-grant writes, no application updates or deletions, no
key/PAT revocation, no organization deactivation or domain/metadata/settings
writes, no passwords, no email or phone changes, no MFA/IdP/passkey management,
no instance settings writes, no audit-log or session reads. It is a narrow
user/M2M/web-client operations server, not a ZITADEL admin console.

## Authentication to ZITADEL

Two documented service-account methods, selected by the credential file present.
Each keeps the other's guarantees: the token is cached in memory until 60 s
before expiry, redirects are never followed, and no proxy from the environment
is honoured.

**Private key JWT (default, `private_key_jwt`)** — RFC 7523:

1. `POST /oauth/v2/token` with
   `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`,
   `assertion=<RS256 JWT signed with the service account's key>`,
   `scope=openid urn:zitadel:iam:org:project:id:zitadel:aud`.
   The second scope is required: ZITADEL's v2 APIs reject an access token that
   does not carry the ZITADEL API project in its audience
   ([docs](https://zitadel.com/docs/guides/integrate/zitadel-apis/access-zitadel-apis)).
2. The assertion's `iss`/`sub` are the service user id, `aud` is the instance
   origin and nothing else (no path, no project id), lifetime 300 s, `kid` is
   the key id. A project is not an assertion audience; project audiences are
   requested through the `:aud` scope on the token request.

**Client credentials (`client_credentials`)** — for a service user whose
credential is a client id and secret
([docs](https://zitadel.com/docs/guides/integrate/service-accounts/client-credentials)):

1. `POST /oauth/v2/token` with `grant_type=client_credentials` and
   `scope=openid urn:zitadel:iam:org:project:id:zitadel:aud`.
2. The client authenticates with `client_secret_basic`: the `Authorization`
   header is `Basic base64(formUrlEncode(client_id) + ":" +
   formUrlEncode(client_secret))`. Both values are form-urlencoded *before*
   base64; base64ing the raw pair is the common mistake and ZITADEL rejects it
   for any id containing `@`. The pair is **never** sent in the body.
3. The client id is treated as **opaque**. It is not a user id, and this server
   never uses it as one, so `zitadel_whoami` reports
   `serviceUserId: null` / `serviceUserLookup: "not_configured"` unless
   `ZITADEL_SERVICE_USER_ID` is set. Setting it adds the user's own projection
   to whoami; it does not change how the credential is exchanged.

No password path exists. Both credential files must be mode 0600 or stricter,
are read once at startup, are never returned or logged, and are redacted (by
exact value, as well as by shape) from provider error text. Errors carry the
HTTP status and the OAuth `error` code only; a token-endpoint failure is
reported as a structured `authentication_failed` result, never as an opaque
tool error.

## Configuration

| Variable | Required | Meaning |
| --- | --- | --- |
| `ZITADEL_BASE_URL` | yes | `https://` origin of the instance only; no path, query or credentials. `http://` is refused at startup. |
| `ZITADEL_PRIVATE_KEY_FILE` | for `private_key_jwt` | the Console-downloaded service-account JSON key (`{"type","keyId","key","userId"}`) |
| `ZITADEL_CLIENT_CREDENTIALS_FILE` | for `client_credentials` | protected JSON file `{"client_id": "...", "client_secret": "..."}` (`clientId`/`clientSecret` also accepted) |
| `ZITADEL_AUTH_METHOD` | no | `private_key_jwt` or `client_credentials`. Optional: the credential file selects the method. Set it only when it agrees with the file present; a contradiction, or both files, is a startup error. |
| `ZITADEL_SERVICE_USER_ID` | for `private_key_jwt`; optional for `client_credentials` | numeric service-account user id. Required as the assertion's `iss`/`sub` for `private_key_jwt`; optional in `client_credentials`, where it only adds the user's own projection to `zitadel_whoami` (the client id is never used as a user id) |
| `ZITADEL_KEY_ID` | no | override the `kid` from the key file |
| `ZITADEL_USER_AGENT` | no | outbound `User-Agent` (default `zitadel-ops-mcp`). Configurable for deployments whose edge refuses non-browser agents; this server does not need one. CR/LF are refused. |
| `ZITADEL_PROJECT_ID` | **removed** | setting it is a startup error; a project id in the assertion `aud` is not a documented ZITADEL audience |
| `ZITADEL_CA_BUNDLE` | for private CAs | PEM bundle to verify the instance's TLS certificate |
| `ZITADEL_HTTP_TIMEOUT`, `ZITADEL_MAX_PAGE_SIZE` | no | 20 s, 100 |
| `ZITADEL_MCP_MODE` | no | `read` (default) or `apply` |
| `ZITADEL_MCP_APPROVAL` | no | `signed` (default with `apply`), `agent` (explicit opt-in: writes execute on the first call), `none` (read only). `apply` + `none` refuses to start; `agent` + `read` refuses to start; `hmac` is refused. |
| `ZITADEL_MCP_APPROVER_ISSUER` | with `signed` | the approver identity this server trusts |
| `ZITADEL_MCP_APPROVER_PUBLIC_KEY_FILE` | with `signed` | Ed25519 or RSA **public** key of the approver |
| `ZITADEL_MCP_APPROVAL_STORE_DIR` | with `signed` | directory for durable single-use nonce records; shared by replicas, persistent |
| `ZITADEL_MCP_SECRET_SINK_DIR` | for the secret-returning tools | directory (exists, `0700`, not a symlink) that one-time provider secrets are written to; without it (and no destination) those tools are not advertised |
| `ZITADEL_MCP_SECRET_DESTINATIONS` | optional | `name=/absolute/file`, comma/newline separated; each parent must exist, be `0700` and owned by the server uid. A tool names one with `destination`; replacing an existing file needs `replace: true`. See [`docs/secret-delivery.md`](docs/secret-delivery.md) |
| `ZITADEL_MCP_SECRET_DEFAULT_DESTINATION` | optional | which named destination a call that omits `destination` uses (must be configured) |
| `ZITADEL_MCP_APPROVER_SHARED_KEY_FILE` | **removed** | setting it is a startup error (a shared HMAC key lets the server sign what it verifies) |
| `ZITADEL_MCP_APPROVAL_TTL_SECONDS` | no | maximum accepted approval lifetime, 30–3600 s, default 600 |
| `ZITADEL_MCP_AUDIT_LOG` | recommended | JSON-lines audit file for write attempts |
| `ZITADEL_MCP_LOG_LEVEL` | no | `INFO` |
| `MCP_HTTP_AUTH_TOKEN` / `MCP_HTTP_AUTH_TOKEN_FILE` | for HTTP | this endpoint's own bearer token (shared transport) |
| `MCP_HTTP_ALLOWED_HOSTS`, `MCP_HTTP_HOST`, `MCP_HTTP_PORT` | for HTTP | transport allowlist and bind |

Every startup failure exits `2` with one line on stderr that names variables,
never values.

## Write policy — how a write actually works

`ZITADEL_MCP_APPROVAL` selects one of two write policies. `apply` without it
stays on `signed`, so no deployment starts executing unsigned writes because a
variable is missing.

### `signed` (default)

1. The model calls a write **without** `approval`. Nothing is sent to ZITADEL.
   The answer is a plan:

   ```json
   {"executed": false, "operation": "zitadel_deactivate_user",
    "digest": "<sha256 of operation + canonical arguments>",
    "origin": "https://idp.example.org", "irreversible": false,
    "approvalPolicy": "signed",
    "arguments": {...redacted...}, "approvalIssuer": "approver@example.org",
    "note": "Nothing was sent to ZITADEL. This server cannot mint the approval itself."}
   ```

2. A human reviews that plan. The approver — a separate process holding an
   Ed25519 private key the server does **not** have — signs the **operation and
   arguments**, not an opaque digest:

   ```bash
   zitadel-ops-approve keygen --private approver.key --public approver.pub   # once, offline
   zitadel-ops-approve sign --private approver.key --issuer approver@example.org \
       --origin https://idp.example.org --operation zitadel_deactivate_user \
       --arguments-file plan.arguments.json --out approval.json
   ```

   The CLI recomputes the digest from what it was shown and prints the operation,
   origin, digest and redacted arguments. It refuses to sign if an optional
   `--digest` does not match the arguments.

3. The call is repeated with the same arguments plus `approval: <that object>`.
   The server checks issuer, origin, digest, signature and `iat`/`exp`, then
   **consumes the nonce in the durable store** (single use across threads,
   processes and restarts) and only then executes, read-back included.

A write without a valid approval is refused with a structured error and never
reaches ZITADEL. The server cannot manufacture one: it holds only the public
key, and a shared-secret mode no longer exists. A signature proves the key
holder signed these arguments; it does **not** by itself prove a human reviewed
them — keep the private key out of the agent's reach.

`approve_cli.py` is **not** part of the server image. It is the operator's tool;
deploying it next to the server would collapse the separation.

### `agent` (explicit opt-in)

Set `ZITADEL_MCP_APPROVAL=agent` to let the calling agent decide:

- a write **executes on the first call**, with no approval argument and no
  approver key or replay store configured;
- `dry_run: true` still returns the plan above (`"approvalPolicy": "agent"`,
  nothing sent) for an agent that wants to show its intention first, and for
  operators who want a dry run; `dry_run` must be a JSON boolean — `"true"`,
  `1` and an explicit `null` are refused rather than read as "execute", and only
  an absent `dry_run` executes;
- supplying `approval` is refused (`not_applicable`) rather than silently
  ignored;
- every attempt is audited with `approvalPolicy: "agent"`;
- argument validation is unchanged: an invalid id, boolean, role key or unknown
  argument is refused before ZITADEL is contacted;
- the canonical arguments and read-backs that make a result trustworthy are
  unchanged.

The server applies no gate in this mode. The remaining controls are the
gateway's per-tool allow-list, the service account's ZITADEL permissions, and
the audit log. `zitadel_list_capabilities` reports the active policy. `agent`
with `mode=read`, or `agent` with an approver verifier configured, is a startup
error.

## Secrets

Six tools make ZITADEL issue a credential that is shown once and never again:
`zitadel_add_machine_secret`, `zitadel_create_machine_key` (without a
`public_key`), `zitadel_create_personal_access_token`,
`zitadel_create_api_application` (with `BASIC`),
`zitadel_generate_application_secret`, and `zitadel_create_oidc_application`
(with `OIDC_AUTH_METHOD_TYPE_BASIC` or `_POST`). That value must not enter an MCP
response — from there it reaches the gateway, the model's context, and every
transcript that keeps either — so it never does:

- with `ZITADEL_MCP_SECRET_SINK_DIR` set, the server writes the value to a new
  file there (mode `0600`, `O_EXCL`, `O_NOFOLLOW`, fsynced) and the tool result
  carries `secretFile`, `secretBytes` and `secretSha256Prefix` only;
- with `ZITADEL_MCP_SECRET_DESTINATIONS` configured, the value is copied
  atomically into the named destination file (same `secretFile`/fingerprint
  result), not replaced unless the call sets `replace: true`, and the result
  says `consumerAcknowledged: false` — the server never claims the consumer has
  read it. Details and failure codes: [`docs/secret-delivery.md`](docs/secret-delivery.md);
- with no sink and no destination configured, those tools are **not
  advertised**;
  `zitadel_list_capabilities` lists them under `disabledTools` with the reason,
  and calling one by name is "unknown tool";
- a `provider_error` on these tools never includes the provider's body:
  a secret issued moments earlier is not a known value, so no scrubber could
  remove it from an error page that happens to echo it. Status and a bounded
  `providerCode` survive; the text does not (`providerTextWithheld: true`);
- the value never appears in a plan, an error message, the audit log or the
  server log — including the `secret_delivery_failed` error path. That error
  says the provider write happened (`providerWriteMayHaveOccurred: true`) and
  distinguishes the two honest outcomes: `destinationHoldsSecret: true` — the
  file holds the new credential and only its durability is unconfirmed, so no
  further credential is needed — or `false`, where the destination must be
  inspected before re-issuing. Neither advises a blind retry or an extra
  rotation;
- a crash between the atomic put and the temp unlink loses nothing: the
  destination holds the secret, and the stale temporary name is reaped at the
  next start (or delivery) without following any link. That leftover link is
  evidence, not permission: an occupied destination is refused **before** the
  provider is asked whether or not it is present, and a destination inside the
  legacy sink directory is a startup configuration error;
- an unresolvable, unconfigured, occupied or unsafe destination is refused
  **before** the provider is called (`providerCallMade: false`), so no credential
  is issued and none is lost. This server cannot know whether re-issuing would
  repeat the value or rotate — and invalidate — the credential in use, so it
  never assumes either: an occupied destination needs an explicit
  `replace: true`. A `dry_run` plan says which case it is: its `delivery` block
  carries `writesAnything: false` for a call whose execution would be refused
  before ZITADEL is asked (occupied without `replace`, an interrupted delivery,
  unsafe, unconfigured), and `true` only when executing it would store a value;
- the legacy sink directory is opened with `O_DIRECTORY|O_NOFOLLOW`, checked with
  `fstat` on that descriptor, and the file is created relative to it (`dir_fd`),
  so a directory swapped after startup is refused. A named destination gets the
  same treatment for its parent directory and its target file on every write.

Everything else is created without a credential: `create_human_user` never
sends a password, `create_machine_user` creates an identity with no secret, and
`create_authorization` grants roles.

## Running

```bash
# stdio (local MCP clients)
python -m zitadel_ops

# authenticated Streamable HTTP
python -m zitadel_ops.http_main
```

## Tests

```bash
# from the server directory
PYTHONPATH="src:tests" python -m pytest tests -q

# from the repo root
PYTHONPATH="servers/zitadel-ops/src:servers/zitadel-ops/tests:packages/mcp_http_transport/src" \
  python -m pytest servers/zitadel-ops/tests -q
```

The suite is hermetic: an in-process fake serves real HTTPS with a throwaway
certificate and verifies the real RS256 assertion; no network, no real
credential, no Docker. It covers the gate and both write policies,
`agent`-mode first-call execution (`tests/test_agent_mode.py`), signed approval
verification (including forgery, replay, expiry, wrong instance, wrong
arguments), MCP `tools/list` and `tools/call` in read, signed and agent modes,
the end-to-end HTTP stack for all three, secret-sink delivery and the
no-secret-in-response/audit/log rule (`tests/test_secret_sink.py`), named
destinations (`tests/test_secret_delivery.py`, `tests/test_secret_delivery_http.py`),
projects and OIDC (`tests/test_projects_oidc.py`, `tests/test_projects_oidc_http.py`),
organizations and machine credentials (`tests/test_org_machine_expansion.py`),
fail-closed startup, and the read shapes sent upstream.

## Layout

```
servers/zitadel-ops/
  pyproject.toml
  src/zitadel_ops/
    settings.py     configuration, key-file parsing, fail-closed rules
    auth.py         RS256 assertion / client-credentials Basic auth + token cache
    client.py       fixed-origin HTTPS client, redirect/proxy refusal, sanitized errors
    gate.py         effect classification, write policy, advertised tool set, denied operations
    approval.py     signed-approval verification (public key only; no HMAC mode)
    approval_store.py  durable, atomic single-use nonce records
    secret_sink.py  write-once delivery of provider-created secrets (legacy sink)
    secret_delivery.py  named, operator-declared destination files (atomic, no-replace)
    delivery.py     resolves a call's destination: named file, default, or legacy sink
    errors.py       the shared OperationError / DeliveryConfigError / SecretDeliveryError
    approve_cli.py  the approver's separate CLI
    operations.py   typed tools: validation, request bodies, projections
    server.py       MCP wiring, gate-first dispatch, plan, audit
    http_main.py    authenticated Streamable HTTP entry point
    __main__.py     stdio entry point
  tests/
  docs/contract-sources.md
  docs/limitations.md
  docs/deployment.md
  docs/secret-delivery.md
```