# Limitations — what this server does not do, and what it does not prove

Written to be read by whoever deploys it. Each item is either a deliberate
boundary or a gap with a stated reason.

## Implemented operations

Reads (10): `zitadel_whoami`, `zitadel_health`, `zitadel_list_capabilities`,
`zitadel_list_users`, `zitadel_get_user`, `zitadel_list_user_authorizations`,
`zitadel_list_applications`, `zitadel_list_organizations`,
`zitadel_get_default_organization`, `zitadel_list_projects`.

Writes (10; every one is gated by the deployment's write policy — a signed
approval or, with the explicit `agent` opt-in, the calling agent's decision):

| Operation | ZITADEL call | Notes | Advertised |
| --- | --- | --- | --- |
| `zitadel_create_human_user` | `POST /v2/users/new` (`human`) | sends `sendCode` or `isVerified`; never a password | apply |
| `zitadel_update_human_profile` | `PATCH /v2/users/{id}` | given/family/display name only | apply |
| `zitadel_deactivate_user` | `POST /v2/users/{id}/deactivate` | reads before and after | apply |
| `zitadel_reactivate_user` | `POST /v2/users/{id}/reactivate` | reads before and after | apply |
| `zitadel_delete_user` | `DELETE /v2/users/{id}` | irreversible; verified by read-back (see below) | apply |
| `zitadel_create_machine_user` | `POST /v2/users/new` (`machine`) | identity only; no credential | apply |
| `zitadel_add_machine_secret` | `POST /v2/users/{id}/secret` | client secret written **once** to the secret sink; machine users only | apply **with a sink** |
| `zitadel_create_api_application` | `zitadel.application.v2.ApplicationService/CreateApplication` (Connect) | API app only; client secret (with `BASIC`) written once to the sink | apply **with a sink** |
| `zitadel_generate_application_secret` | `…/GenerateClientSecret` (Connect) | rotation; invalidates the previous secret; written to the sink | apply **with a sink** |
| `zitadel_create_authorization` | `zitadel.authorization.v2.AuthorizationService/CreateAuthorization` (Connect) | role assignment for a user/project | apply |

`create_api_application` writes the returned client secret to the sink **before**
its read-back verification. The read-back is a second provider call that can
fail in ways nobody enumerated; losing the only copy of a once-only credential to
it would be unrecoverable, so a failed or unexpectedly raising read-back yields
a normal result with `verified: false` and a `verification` line saying so —
never an error that invites a retry creating a second application.

The M2M provisioning flow is therefore: `create_machine_user` →
`add_machine_secret` (or manage a key/PAT in the Console) → optional
`create_api_application` for a client that authenticates to an API →
`create_authorization` to grant the roles that client/user needs.

**Why the three secret-returning tools disappear without a sink.** Their only
possible success response is a credential ZITADEL issues once. There is no
in-band place to put it that is not the MCP response, so with no
`ZITADEL_MCP_SECRET_SINK_DIR` the honest state is "not offered": the tools are
not advertised, `zitadel_list_capabilities` lists them in `disabledTools` with
the reason and `secretSink.configured: false`, and a name call is refused as an
unknown tool. Nothing is fabricated and nothing is written.

## Not implemented — no tool exists, and there is no generic passthrough

- **Organizations**: create, update, deactivate, delete; domains; metadata;
  organization settings.
- **Projects / project grants**: any write (reads only).
- **Applications**: update, delete, activate, deactivate, application keys,
  OIDC and SAML application creation. Only API application creation and secret
  rotation are implemented.
- **Authorizations**: update, deactivate, activate, delete.
- **Machine users**: keys (`AddKey`/`RemoveKey`/`ListKeys`) and personal access
  tokens (`AddPersonalAccessToken`/`Remove*`/`List*`). The server never creates
  or reads a machine key or PAT.
- **Human authentication material**: set/reset password, email change, phone,
  MFA (TOTP/U2F/OTP), passkeys, recovery codes, invite codes, IdP links,
  locking/unlocking, MFA-init-skip.
- **Instance and policy settings**: any write.
- **Reads not offered**: audit events, sessions, user metadata, IdP
  configuration, project grants, authentication factors.
- **Every delete other than `zitadel_delete_user`** (see `gate.DENIED_OPERATIONS`).

`zitadel_list_capabilities` derives this list from the live registry, so the
model's answer and this document cannot drift apart silently. It also reports
the active write policy (`approvalMechanism`, `approvalPolicy`), whether a secret
sink is configured, and `disabledTools` — each implemented tool this deployment
does not advertise, with the reason (read mode, or a secret-returning write with
no sink).

## Endpoint correctness (verified against the target release)

The pinned release is ZITADEL **v4.20.5**. Two REST routes the earlier version of
this server used do **not exist**: `POST /v2/projects/_search` and
`POST /v2/users/{id}/grants/_search` return **404** from the instance even
unauthenticated, while the Connect paths below return **401** (i.e. they exist
and want a token):

```
404  POST /v2/projects/_search
404  POST /v2/users/1/grants/_search
401  POST /zitadel.project.v2.ProjectService/ListProjects
401  POST /zitadel.application.v2.ApplicationService/CreateApplication
401  POST /zitadel.authorization.v2.AuthorizationService/CreateAuthorization
401  POST /v2/users/1/secret
401  POST /v2/users/new
```

Project, application and authorization management are **Connect** services in
v4: the path is `/<package>.<Service>/<Method>`, JSON bodies use the declared
field names, and the request must carry `Connect-Protocol-Version: 1`. The
bodies were taken from the `v4.20.5` protos (see `docs/contract-sources.md`).
User, organization and settings management remain REST-transcoded under
`/v2/...`.

What is *not* verified: the request bodies have not been exercised against a
real instance with a real service account (no credential was available). The
paths and their existence were verified unauthenticated; the field names come
from the release's protos.

## Delete verification

`zitadel_delete_user` reports `deleted: true` **only** when both hold:

1. the `DELETE` itself returned a success status (a 403/404/5xx from the delete
   is reported as `provider_error` with `httpStatus`, and `denied: true` for
   401/403), and
2. the follow-up `GET` shows the user gone — either a **404** (`stateAfter:
   "not_found"`) or `USER_STATE_DELETED`.

A read-back that still shows the user (any other state) raises
`invalid_request` saying deletion is **not verified**. A read-back error other
than 404 is reported as that error. The result carries `providerResponse` (the
DELETE's `details.sequence`, or `{body: "empty"}`) so the caller can see what
the provider actually answered.

## Provider-returned identifiers

Any id the instance returns that the server would then put into a URL path
(created user id, application id, authorization id) is validated as a numeric
ZITADEL id first. A response carrying `"../oauth/v2/token"` is refused as an
`invalid_request` and no follow-up request is made. The HTTP client also
allowlists routes: `/v2/…`, `/.well-known/…` and the three
`zitadel.*.v2.*Service/…` Connect services, with no `.`/`..` segments and no
query string in the path. There is no `/admin/…` allowlist: no operation uses
the Admin API, so the prefix was removed rather than left reachable.

## Secrets: written to a sink, never to a response

`zitadel_add_machine_secret`, `zitadel_create_api_application` (with `BASIC`)
and `zitadel_generate_application_secret` make ZITADEL issue a credential it
will never show again. That value is **never** part of a tool result:

- it is written to a new file in `ZITADEL_MCP_SECRET_SINK_DIR` (`0600`,
  `O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW`, fsynced) and the result carries
  `secretFile`, `secretBytes`, `secretSha256Prefix` and
  `secretReturnedInResponse: false`;
- with no sink configured those three tools are not advertised at all (see
  above); there is no fallback that returns the value;
- the value is not written to the audit log (the line records
  `resultNote: "response contained a secret; value not logged"`), not logged,
  not in a plan, and not in any error message;
- if the sink write fails after ZITADEL issued the secret, the result is
  `secret_delivery_failed` with `providerWriteMayHaveOccurred: true` (carried
  through each operation's own error wrapper, not reset to the default): it says
  the provider write happened, that delivery failed, and what must be rotated.
  It does not claim success and does not retry by itself. Two cases are
  distinguished truthfully:
  - bytes may be on disk (`secretMayReachStorage: true`) — the write or fsync
    failed after part of the buffer was accepted. The sink file name is removed,
    but the value may have reached the storage device and cannot be confirmed
    gone;
  - no bytes were written (`secretMayReachStorage: false`) — the file could not
    be created, or the first write failed. The provider secret still exists
    (ZITADEL issued it), but nothing of it was written to the sink;
- `_run`'s catch-all converts any unexpected handler failure into
  `internal_error` without reproducing provider text, so a traceback cannot
  carry the value either;
- a **provider** error (`provider_error`) on one of the three secret-returning
  operations never carries the response body. Scrubbing known credentials is
  not enough: a secret issued moments earlier is by definition unknown to the
  scrubber, and a provider error body can echo it (or the request). Those
  operations therefore render a fixed sentence, keep `httpStatus` and a
  bounded identifier-style `providerCode`, set `providerTextWithheld: true`, and
  log only the status. Other operations select no secret and keep their
  (sanitised) provider text.

The sink is a filesystem location, not a secret manager: it is not encrypted at
rest, the file is owned by the server's uid, and the operator must treat the
directory (and the files in it) as sensitive. A consumer running as a different
uid cannot read it.

The directory is opened with `O_DIRECTORY|O_NOFOLLOW` and the type, mode and
ownership are checked with `fstat` on that descriptor; the secret file is
created relative to it with `dir_fd`. There is therefore no window in which a
path is checked and a different path is written, and a directory swapped for a
symlink after startup is refused. The platform must provide `O_DIRECTORY` and
`dir_fd`; without them the sink refuses to load rather than fall back to a
path-based open.

`dry_run` must be a JSON boolean. A string `"true"`, `1`, an explicit `null`
or any other value is refused (`invalid_request`, field `dry_run`) before
validation, canonicalisation and any provider call, rather than being coerced or
treated as absent — either reading would execute a write the caller asked to
plan. Only an **absent** `dry_run` means "execute". The check runs in the
`tools/call` middleware, which sees the raw JSON; the SDK otherwise fills an
omitted parameter with `null`, erasing the difference.

A caller that loses the file must rotate (`generate_application_secret`) or
regenerate (`add_machine_secret`) — there is no read-back of a secret.

`AddSecret` has no "keep any existing secret" option in the pinned protos
(`AddSecretRequest.user_id` only), so calling `zitadel_add_machine_secret` on a
service account that already has a client secret **overwrites** it and the old
one stops working. The plan therefore always carries that warning, and the
result reports `replacedExistingSecret`.

## Write policy: what each one proves and what it does not

`ZITADEL_MCP_APPROVAL` must be set to a write policy for `apply`:
`apply` + `none` is a startup error, and `apply` alone defaults to `signed`.

### `agent` — the agent decides (explicit opt-in)

What holds, and is tested (`tests/test_agent_mode.py`,
`tests/test_server_http.py`):

- an ordinary create executes on the **first** call, with no approval argument,
  no approver key and no replay store;
- `dry_run: true` returns the plan and sends nothing;
- a supplied `approval` is refused (`not_applicable`), not ignored;
- argument canonicalisation and validation still run first, so a malformed call
  never reaches ZITADEL;
- read-backs and verification rules (e.g. delete "verified") are unchanged;
- every attempt is audited with `approvalPolicy: "agent"`;
- `agent` with `mode=read`, or with a verifier configured, refuses to start.

What it does **not** prove: anything about whether the write was a good idea.
There is no server-side gate; a write the agent calls happens. The decision is
delegated, deliberately, to the calling agent. The token identity of the caller
is still one shared bearer at the HTTP transport; per-agent limits remain the
gateway's job.

### `signed` — an external approver signs the call

What holds, and is tested:

- The server has **no code path that creates an approval**. It holds only the
  approver's **public** key. The shared-HMAC mode is removed and refused at
  startup (`ZITADEL_MCP_APPROVAL=hmac` → refusing to start;
  `ZITADEL_MCP_APPROVER_SHARED_KEY_FILE` → refused), because with a shared key
  the server could compute the very signature it verifies.
- The signer (`zitadel-ops-approve sign`) does **not** accept an opaque digest.
  It takes `--operation` plus the plan's `arguments` (a file or inline JSON) and
  recomputes the digest exactly as the server does. If `--digest` is supplied it
  must match, or nothing is signed. So the signed content is the reviewed plan,
  not a hash a caller chose.
- An approval is bound to the operation, the exact argument values (including
  nested fields and secrets), the instance origin, and a nonce, and expires
  within a 30–3600 s window.
- **The approved arguments are the executed arguments.** Dispatch canonicalises
  arguments once, *before* the digest is taken (`zitadel_ops.arguments`):
  surrounding **ASCII** whitespace is trimmed at every depth, and a list argument given
  as `"a, b"` becomes `["a", "b"]`. The plan prints that canonical form, the
  digest binds it, and the handler receives that same mapping. Two inputs that
  would execute identically therefore share one digest; the signer canonicalises
  the same way before hashing. Shapes that cannot be canonicalised
  unambiguously (empty, repeated or non-string list items, control characters)
  are refused as `invalid_request` **before** the nonce is consumed and with
  zero provider calls. Canonicalisation never changes meaning (no case folding).
  - Unicode whitespace (`U+00A0`, `U+2007`, `U+3000`, …) is **not** trimmed: it
    is content in a name, and silently deleting it would plan and execute a
    different name from the one written. A value that is empty after ASCII
    trimming (`"   "`) is refused, never dropped — including a *required* one,
    which can therefore never reach a plan as blank.
  - Newlines, carriage returns, an inner tab, `U+0085 U+2028 U+2029`, other C0
    controls, DEL/C1 and U+FEFF are refused everywhere: they can make the
    line-oriented plan render as lines that are not the argument.
- **A call the handler would refuse is refused before it is approved.** After
  canonicalisation, dispatch applies the handler's own value rules
  (`operations.validate_arguments` / `arguments.validate`: numeric ids, real
  booleans, role-key charset, required values non-empty) and refuses
  `invalid_request` — the error names the offending `field`, never its value.
  This happens before the plan, the digest and the nonce, so a typo **spends
  no approval**: the same approval still runs the corrected call. The signer
  (`zitadel-ops-approve sign`) applies the same rules, so an approval is never
  minted for a call the server would refuse; the handler still revalidates
  what it sends.
- **Single use is durable.** The nonce is consumed in
  `ZITADEL_MCP_APPROVAL_STORE_DIR` under an exclusive `flock`, written and
  fsynced before the write executes. Tested: 8 concurrent threads → 1 success;
  4 concurrent processes → 1 success; replay after a **server restart** in the
  same store → refused; two concurrent calls with one approval → one executes.
  If the store cannot record the nonce, the write is refused
  (`approval_store_unavailable`) — fail closed. In `apply` mode the server
  refuses to start without a store.
- Any of: missing approval, wrong digest, changed argument, wrong instance,
  untrusted issuer, forged signature, a field edited after signing, expired,
  future-dated, over-long window, replayed nonce, or a non-ASCII field →
  refused and **audited**, with **zero** requests sent to ZITADEL.

What it does **not** prove:

- **That a human decided.** The signature proves the holder of the approver
  private key signed these arguments for this origin. Whether a person reviewed
  the plan before running `sign` is the approver workflow's responsibility — a
  ticket, a two-person rule, a terminal prompt. If the same agent that proposes
  a write can also run `zitadel-ops-approve sign`, the gate is still only
  two-step. Deployment must keep the private key off the MCP host **and** out of
  whatever process the calling agent can drive.
- **That the pressure is on the right key.** Nothing here enforces that the
  human approval happened; it enforces that a signature exists for the exact
  call. Do not describe this as "human approval established" unless the signer
  key is isolated from the agent's reach.
- **Caller identity.** Every HTTP caller shares one bearer token. Per-tool
  permissions (which tool a gateway exposes to which caller) are the gateway's
  job; the server treats every authenticated caller alike. In `signed` mode the
  approval decides *whether* a write executes; in `agent` mode the gateway's
  per-agent MCP tool allow-list is the only limit on *which* writes an agent can
  perform.
- **Durable store scope.** The replay store is single-use only if every replica
  and every restart sees the same directory. A container-local temp directory
  gives per-process protection again; `docs/deployment.md` makes the shared
  volume a deployment requirement, and the server logs the directory it used.
- **`dry_run` is not required.** A caller holding a valid approval may submit it
  directly; the plan is a convenience and the approval's input, not server state.
- **The replay store is a `signed`-mode mechanism.** `agent` mode does not use
  approvals at all, so it has nothing to make single-use: calling the same write
  twice calls ZITADEL twice. That is the semantics of an agent-directed policy.
- **Both policies are exercised only against the fake.** No `agent`-mode write
  was sent to a real instance by this repository; see "Testing and evidence
  limits" below.

## Transport and credential posture

- The HTTP endpoint uses the shared platform transport: one bearer token, no
  OAuth, no per-caller identity, TLS terminated by the platform proxy. Its token
  must come from `MCP_HTTP_AUTH_TOKEN_FILE` in containers.
- **Two credential methods, one at a time.** `private_key_jwt` (RSA key file) or
  `client_credentials` (client id + secret file). Both files must be mode 0600
  or stricter and are read once at startup; configuring both is a startup
  refusal, not a precedence rule.
- **Client credentials go in the header only**, as `client_secret_basic`
  (`base64(formUrlEncode(id) + ":" + formUrlEncode(secret))`). ZITADEL also
  accepts the pair in the body; this server never sends it there. The header is
  not logged by this server. Note that an upstream reverse proxy that logs
  *request headers* would still see it — terminate or scrub at the proxy, and
  never enable header-level debug logging on the instance's edge.
- **The client id is opaque.** It is never used as a user id. With
  `client_credentials` and no `ZITADEL_SERVICE_USER_ID`, `zitadel_whoami`
  reports `serviceUserId: null`, `serviceUserLookup: "not_configured"` and
  `user: null`; it does not guess. Set the variable to have whoami read the
  service user as a final proof that the credential can read that user.
- A token-endpoint failure is a structured `authentication_failed` tool result
  carrying the HTTP status and OAuth `error` code, never a raw exception
  (which the MCP transport would report as an opaque `UnexpectedToolError`).
  It is never a `transport_error`, because nothing was sent with a bearer.
- The outbound client ignores `HTTP(S)_PROXY`/`NO_PROXY` deliberately, so no
  environment-configured proxy can see the assertion, the Basic header or the
  token.
- Redirects are never followed (a 3xx is an error), responses are size-bounded
  (4 MiB), and error text is sanitized: credential values (by exact match),
  JWT-shaped strings, PEM blocks, emails and control characters are removed
  before text reaches a model.
- TLS trust is the system store, or exactly the bundle in `ZITADEL_CA_BUNDLE`.
- `initialize` and `tools/list` contact no upstream; the token is fetched on the
  first tool call.
- `ZITADEL_USER_AGENT` exists because one deployment's edge refused the default
  agent. It is configuration, not evidence that ZITADEL requires a browser: this
  server authenticated successfully without one, and nothing here depends on a
  browser-like string.

## Testing and evidence limits

- Everything was verified against a **fake** instance that serves real HTTPS,
  verifies the real RS256 assertion, verifies the real `client_secret_basic`
  exchange (form-urlencoding before base64; body credentials refused), serves
  the Connect paths with the `Connect-Protocol-Version` check, and returns 404
  for the two removed REST routes. It is not ZITADEL: request-shape correctness
  rests on `docs/contract-sources.md`.
  - The client-credentials Basic header is checked against ZITADEL's published
    formula. The rendered example header on
    `zitadel.com/docs/apis/openidoauth/authn-methods` decodes to
    `78366401571920522%40amce` — `@amce` rather than `@acme` — which is a typo
    in the doc; the same formula with the documented pair was computed
    independently and is what the test pins.
- **Read-only client-credentials contact with a real instance was made out of
  band**, using a dedicated service user: the token exchange and
  `GET /v2/users`, organizations and the Connect project/application listings
  answered 200. What that does *not* establish: any write path, the field-level
  request bodies of creates/updates, the approval flow, or token caching under a
  real expiry. Those remain verified only against the fake.
- **The agent-directed policy and the secret sink are new and fake-tested only.**
  `tests/test_agent_mode.py` (in-process, recording fake) and the two
  `agent`-mode cases in `tests/test_server_http.py` (subprocess server, fake
  HTTPS ZITADEL) establish: first-call execution, read-mode refusal, `dry_run`
  plans and strict `dry_run` typing, `approval` rejection, audit records, that
  a machine-user secret reaches only the sink file and never the MCP response,
  the audit log or the server log, and that an `OSError` from the sink after the
  provider issued a secret is reported truthfully (`secret_delivery_failed`,
  `providerWriteMayHaveOccurred`, `secretMayReachStorage`) with no secret in any
  surface. The sink's check/open race is covered by unit tests that swap the
  directory for a symlink and that record the `O_DIRECTORY|O_NOFOLLOW` and
  `dir_fd` calls. No write was sent to a real ZITADEL instance, no credential was
  accessed, and no container was deployed with this branch.
- The service-user identity was confirmed to work with a **numeric, opaque
  client id** (`200000000000000001`) that must not be confused with a user id;
  the tests pin that no user lookup is derived from it.
- A review Docker image was built on a remote Docker host and its MCP handshake
  and read-only catalog were exercised offline with a synthetic key. Production
  deployment and real-credential operation of the full tool set remain
  unverified.
- Not exercised at scale: huge pages, or a long-running process across token
  expiry races.
