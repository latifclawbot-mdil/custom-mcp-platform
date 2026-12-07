# Deployment notes

This file describes an intended production deployment. Review images have been
built on an available Docker host and tested offline with synthetic credentials;
no production container or LiteLLM registration has been created for this
server. Treat the deployment instructions below as a recipe, not proof of a
live integration.

## Topology

```
LiteLLM gateway ──bearer──> [private network] ──> zitadel-ops (HTTP, :8080)
                                                     │  service-account key (file, 0600)
                                                     │  approver public key (file, 0644)  [signed mode only]
                                                     │  approval replay store (volume, rw) [signed mode only]
                                                     │  secret sink (volume, 0700)        [optional]
                                                     ▼
                                          https://<instance>  (ZITADEL 4.20.5)
```

The endpoint is not published to the host (`expose`, never `ports`) and is
reached only by the gateway on a shared bridge network, exactly like the
platform's other writers.

## Host and organization separation to preserve

- **Choose the write policy deliberately.** `ZITADEL_MCP_APPROVAL=signed` keeps
  a separate approver in the loop; `ZITADEL_MCP_APPROVAL=agent` lets the calling
  agent decide and executes a write on the first call. `apply` alone defaults to
  `signed`, so nothing starts executing writes unsigned unless the policy is
  named. See "Write policy" below before choosing.
- **In signed mode, the approver private key must never be mounted here.** Only
  `approver.pub` goes into the container. The private half lives with the
  operator (a laptop, an ops workflow) and is used by `zitadel-ops-approve`.
  It must also be out of reach of whatever process the calling agent can run —
  if the agent can execute `zitadel-ops-approve sign`, the approval is only a
  second step, not an independent check of a human.
- **Keep a break-glass path.** Do not revoke the operator's own Console access
  when creating the service account. The intended split is: humans keep Console
  + MFA for emergencies; the model acts through this server with a single,
  revocable service-account key.
- **Provision the least privilege you can.** For the M2M tools the service
  account needs `user.write` (create users/secrets), `project.app.write`
  (create applications) and `user.grant.write` (role assignments) in the
  organizations the operator names; reads want `user.read`, `project.read`,
  `project.app.read` and `user.grant.read`. Nothing here needs `IAM_OWNER`.
- **Limit which tools a gateway exposes.** The server has one bearer token and
  cannot tell callers apart; per-agent limits (for example LiteLLM per-tool
  permissions / per-agent MCP tool allow-lists) are the place to say "this agent
  may read users but not create service accounts". Register the MCP server with
  per-tool permissions rather than one unrestricted grant.

## Environment (values, not secrets)

Private-key JWT (the original deployment shape):

```
ZITADEL_BASE_URL=https://<instance>
ZITADEL_SERVICE_USER_ID=<numeric id>
ZITADEL_PRIVATE_KEY_FILE=/run/secrets/zitadel-sa-key.json
ZITADEL_MCP_MODE=apply
```

Client credentials (when the dedicated service user was issued a client id and
secret instead of a key — the file is the only credential source):

```
ZITADEL_BASE_URL=https://<instance>
ZITADEL_CLIENT_CREDENTIALS_FILE=/run/secrets/zitadel-provisioner-client.json
# Optional. A client id is opaque and is never used as a user id; setting this
# only makes zitadel_whoami read that user as a final proof of access.
ZITADEL_SERVICE_USER_ID=<numeric id of the service user>
ZITADEL_MCP_MODE=read
```

The credentials file is `{"client_id": "...", "client_secret": "..."}`, owned by
`10001:10001`, mode `0400` (the server refuses anything group/other-accessible).

Shared, in both shapes:

```
ZITADEL_MCP_APPROVAL=agent              # or signed (see "Write policy")
# signed only:
# ZITADEL_MCP_APPROVER_ISSUER=approver@<org>
# ZITADEL_MCP_APPROVER_PUBLIC_KEY_FILE=/etc/zitadel-ops/approver.pub
# ZITADEL_MCP_APPROVAL_STORE_DIR=/var/lib/zitadel-ops/approvals
# optional; without a sink (or a named destination) the secret-returning
# tools are not advertised:
ZITADEL_MCP_SECRET_SINK_DIR=/var/lib/zitadel-ops/secrets
# optional: named destinations for consumers that read a fixed path. Each
# name=/absolute/file; the tool names one with `destination`. See
# docs/secret-delivery.md.
# ZITADEL_MCP_SECRET_DESTINATIONS=m2m-billing=/var/lib/zitadel-ops/secrets/m2m-billing
# ZITADEL_MCP_SECRET_DEFAULT_DESTINATION=m2m-billing
ZITADEL_MCP_AUDIT_LOG=/var/log/zitadel-ops/audit.jsonl
MCP_HTTP_AUTH_TOKEN_FILE=/run/secrets/mcp-http-token
MCP_HTTP_ALLOWED_HOSTS=zitadel-ops,127.0.0.1
ZITADEL_CA_BUNDLE=/etc/zitadel-ops/ca.pem   # only if the instance uses a private CA
```

Only one credential file may be set. Setting both, or setting
`ZITADEL_AUTH_METHOD` to a method that contradicts the file present, is a
startup refusal. `ZITADEL_USER_AGENT` is optional and only needed if the edge
refuses the default agent.

Start in `ZITADEL_MCP_MODE=read` first; switch to `apply` after the read tools
are verified against the real instance, with the write policy that deployment
is meant to have.

`ZITADEL_MCP_APPROVAL_SECRET_FILE` and `ZITADEL_MCP_APPROVER_SHARED_KEY_FILE`
are **gone**. Setting the shared key file is a startup error, and
`ZITADEL_MCP_APPROVAL=hmac` refuses to start: a shared key would let the server
compute the signature it checks.

## Write policy

`ZITADEL_MCP_MODE=apply` serves writes. `ZITADEL_MCP_APPROVAL` says what has to
happen before one executes:

| Value | With `apply` | Needs |
| --- | --- | --- |
| `signed` (**default**) | a write without a valid approval returns a plan and executes nothing; an approval is a token signed outside this server for the exact operation, arguments and origin | approver issuer, approver **public** key, replay store |
| `agent` (explicit opt-in) | a write **executes on the first call**; the calling agent decides whether to plan first with `dry_run: true` | nothing extra |
| `none` | refused at startup (`apply` with no stated policy) | — |

`ZITADEL_MCP_APPROVAL=agent` is the policy where the server does not gate
writes: the agent is trusted to judge, and the controls that remain are the
tool allow-list at the gateway, the service account's ZITADEL permissions, the
audit log (every attempt is recorded with `approvalPolicy: "agent"`), and the
still-validated arguments. It does **not** make a destructive write safe; it
moves the decision to the caller. `zitadel_list_capabilities` reports the active
policy. `agent` with `mode=read` is a startup error, and `agent` with a verifier
configured is refused rather than silently ignoring the key.

## Secret delivery (required for the secret-returning tools)

A provider-created secret goes to one of two operator-configured places, never
into a response: the **legacy sink** (`ZITADEL_MCP_SECRET_SINK_DIR`, a new file
per issuance) or a **named destination** (`ZITADEL_MCP_SECRET_DESTINATIONS`, a
fixed operator-declared file the consumer already reads). ZITADEL returns six
credentials once and never again — `AddSecret`, `AddKey`, a personal access
token, an API application's client secret from `CreateApplication`, an OIDC
application's client secret, and a rotated `GenerateClientSecret`. Returning
those through the MCP response would put a live credential in a model's context
and in every transcript, so:

- with **neither** a sink nor a destination configured, `zitadel_add_machine_secret`,
  `zitadel_create_machine_key`, `zitadel_create_personal_access_token`,
  `zitadel_create_api_application`, `zitadel_create_oidc_application` and
  `zitadel_generate_application_secret` are **not advertised**, and
  `zitadel_list_capabilities` says why (`secretDelivery.deliveryMechanism:
  "none-disabled"`). Those six are `disabledTools` and nothing else is;
- with a sink, the tool writes the value to a new file in that directory (mode
  `0600`, `O_EXCL`, `O_NOFOLLOW`, fsynced) and returns `secretFile`,
  `secretBytes` and `secretSha256Prefix` — never the value. A failed write is
  reported as `secret_delivery_failed` and the value is discarded;
- with a named destination, the tool copies the value atomically into that file
  (no replacement unless the call sets `replace: true`), returns the destination
  name, the path and a fingerprint, and always reports
  `consumerAcknowledged: false`. A destination that is not configured, already
  occupied, or unsafe is refused **before** ZITADEL is asked to issue anything
  (`providerCallMade: false`), so no credential is lost. A destination inside
  `ZITADEL_MCP_SECRET_SINK_DIR` is a configuration error: keep the private spool
  and the consumer's file in different directories. Full contract:
  [`secret-delivery.md`](secret-delivery.md).

The directory must already exist, be a real directory (not a symlink), be mode
`0700` or stricter and owned by uid `10001` (or root). It is opened with
`O_DIRECTORY|O_NOFOLLOW` and re-checked with `fstat` on that descriptor on every
delivery, and the secret file is created relative to it (`dir_fd`), so a
directory swapped after startup is refused rather than written into. It is a
filesystem location, not encryption: put it on a volume your secret handling
already treats as sensitive, and move files out promptly.

A failed delivery is reported as `secret_delivery_failed` with
`providerWriteMayHaveOccurred: true` and `secretMayReachStorage` saying whether
bytes could have reached the disk. The provider write (and, for a rotation, the
old credential's revocation) has already happened at that point: rotate or
re-issue once the sink is healthy.

## The approval replay store (required in signed mode)

`ZITADEL_MCP_APPROVAL_STORE_DIR` is where consumed approval nonces are recorded.
It is **required** when `ZITADEL_MCP_APPROVAL=signed` (the `apply` default):
without it the server refuses to start, because a process-local set allows a
replay after a restart or from a second replica. `agent` mode neither needs nor
consults it.

Requirements:

- **Shared by every replica** that serves this instance, and **persistent**
  across restarts (a named volume, not a container temp dir).
- Writable by uid `10001`; the store uses an exclusive `flock` on
  `.consume.lock` in this directory, so the filesystem must support `flock`
  (local ext4/xfs or a volume that passes `flock` through — verify an NFS mount
  before using one).
- At startup the server probes the directory (create, write, fsync, lock) and
  refuses to start if the probe fails. It logs the directory it used.

```yaml
# compose fragment
services:
  zitadel-ops:
    volumes:
      - zitadel-approvals:/var/lib/zitadel-ops/approvals
volumes:
  zitadel-approvals: {}
```

If the store becomes unavailable at runtime (permissions change, disk full), the
write is refused with `approval_store_unavailable` — the server does not execute
a write it cannot record as used.

## Secret file ownership

Compose file secrets can keep host ownership, and the container runs as uid/gid
`10001`. A root-owned `0600` key file fails inside the container. The secret
files must be owned by `10001:10001` with mode `0400` (key, token) and the
approver public key `0644` (the server refuses a group/other-*writable* verifier
key, but a readable one is required for uid 10001 to load it).

## Image

The maintained build file is `deploy/Dockerfile.zitadel-ops`, built from the
repository root. It pins Python 3.11.15 and the project's runtime constraints,
installs this package and the shared HTTP transport, and runs as uid 10001.

```bash
docker build -f deploy/Dockerfile.zitadel-ops -t custom-mcp/zitadel-ops:local .
```

A review image was built and its HTTP initialization and read-only tool list
exercised using a generated synthetic key on an isolated Docker network. No real
ZITADEL service-account credential was used for that test.

## Approval workflow for an operator

In `agent` mode there is no approval step: the model calls the write and it
executes. A model that wants to show its plan first, or an operator who wants a
dry run, passes `dry_run: true` and gets the plan (operation, redacted
arguments, origin, digest) with nothing sent.

In `signed` mode:

1. The model calls a write without `approval`; the response is a plan with the
   operation, the (redacted) arguments, the instance origin and the digest.
2. Save the plan's `arguments` object to a file (or pass it inline).
3. Read the plan. Then sign **exactly** that:

   ```
   zitadel-ops-approve sign \
       --private approver.key \
       --issuer approver@<org> \
       --origin https://<instance> \
       --operation zitadel_create_machine_user \
       --arguments-file plan.arguments.json \
       --out approval.json
   ```

   The command recomputes the digest from the operation and arguments it was
   shown and prints `operation`, `origin`, `digest` and the redacted arguments
   for the record. Passing `--digest` as a cross-check is allowed and makes the
   command fail if the two disagree.
4. Hand `approval.json` back for the same call with the same arguments.

If the plan changed after review, the approval no longer matches and the server
refuses it (`approval_mismatch`). Every approval works once.

## Audit log

`ZITADEL_MCP_AUDIT_LOG` receives one JSON line per write **attempt**:

```json
{"ts": 1795779000.1, "operation": "zitadel_deactivate_user",
 "instance": "https://<instance>", "digest": "…", "actor": "<service user>",
 "approvalPolicy": "agent", "approvalIssuer": null, "approvalNonce": null,
 "outcome": "ok", "httpStatus": null, "durationMs": 84}
```

Outcomes: `ok`, `refused` (signed mode: no/bad/replayed approval),
`provider_error` (includes `httpStatus`), `transport_error`, `invalid_request`,
`ambiguous`, `secret_delivery_failed` (the provider issued a secret and the sink
could not store it; the tool error also carries `secretMayReachStorage` and
`providerWriteMayHaveOccurred`), `unexpected_error`.

For the secret-returning operations a `provider_error` response carries
`httpStatus`, `providerCode` and `providerTextWithheld: true` — never the
provider's message, which can echo a credential issued in the same call. The
audit line for those outcomes records the status only. In `agent` mode `approvalIssuer` and
`approvalNonce` are `null`; `approvalPolicy` always names the active policy.
`dry_run` plans are not logged — they contact nothing. Argument values are never
logged (the digest binds them); operations that make the provider issue a secret
add `resultNote: "response contained a secret; value not logged"`, and the value
is never in the line. Give the file a writable volume; a write failure is logged
to stderr and does not fail an already-executed write.

## Gateway registration

Register the server in LiteLLM's MCP list with the bearer token and URL
`http://zitadel-ops:8080/mcp`, and grant **per tool** what each agent needs:
the read tools are harmless, the M2M provisioning tools (service accounts,
secrets, applications, role assignments) and `zitadel_delete_user` are not.

In `agent` mode the gateway's per-tool allow-list is the main remaining control
on *which* writes an agent can perform at all — the server will execute an
allowed tool on the first call. In `signed` mode an unapproved write returns the
plan rather than executing, and the approval is what stops execution.
