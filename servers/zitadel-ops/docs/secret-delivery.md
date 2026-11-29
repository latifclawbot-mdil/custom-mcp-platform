# Secret delivery to a consumer's protected storage

This document describes the delivery seam that puts a ZITADEL-issued credential
into a file an **intended service** already reads. It is provider-neutral: it
copies bytes it is handed and knows nothing about ZITADEL, so the same seam can
carry a future provider's one-shot credential.

The value never enters an MCP response, an audit line, a log line, a plan or an
error message. The agent chooses a **destination name** from a table the
operator declared; it can never choose a path.

## Two mechanisms, one resolver

| Mechanism | Configured by | Filename | Use it when |
| --- | --- | --- | --- |
| **Named destination** | `ZITADEL_MCP_SECRET_DESTINATIONS` | fixed, operator-chosen | a consumer reads one fixed path (`/run/secrets/x`, a sidecar's watch file) |
| **Legacy sink** | `ZITADEL_MCP_SECRET_SINK_DIR` | new unique name per issuance | the operator moves files out of a private spool directory by hand or with tooling |

Both are resolved by `zitadel_ops.delivery.resolve_target`, in this order, for a
call that omits `destination`:

1. `ZITADEL_MCP_SECRET_DEFAULT_DESTINATION`, if set;
2. the only configured named destination, if there is exactly one;
3. the legacy sink, if it is configured and there are no named destinations.

Anything else is refused. Several destinations with no default means every call
must name one (`destination_required`): guessing would write a live credential
into the wrong consumer's file.

## Configuring a named destination

```
ZITADEL_MCP_SECRET_DESTINATIONS="m2m-billing=/var/lib/zitadel-ops/secrets/m2m-billing.secret"
```

* one `name=/absolute/file` per entry, separated by commas and/or newlines;
* `name` is `[A-Za-z0-9._-]{1,64}`; the path must be absolute and name a file;
* the **parent directory must already exist**, be a real directory (a symlink is
  refused), mode `0700` or stricter, and owned by the server's uid (or root);
* the destination file may be absent, or a regular file with `nlink == 1`,
  mode `0600` or stricter, owned by the server's uid (or root). A symlink, hard
  link, FIFO, directory or oversized file at that path is refused — at startup
  when it is already there, and again before every write;
* up to 32 destinations. A duplicate name or duplicate path is a startup error.

The whole table is validated at startup, so a bad destination stops the server
instead of failing the first secret-issuing call — after ZITADEL has already
issued a credential that cannot be re-read.

`ZITADEL_MCP_SECRET_DEFAULT_DESTINATION` names which one a call without
`destination` uses. It must be one of the configured names.

## Calling it

Every secret-returning tool (`zitadel_add_machine_secret`,
`zitadel_create_machine_key`, `zitadel_create_personal_access_token`,
`zitadel_create_api_application`, `zitadel_create_oidc_application`,
`zitadel_generate_application_secret`) accepts two optional arguments:

```json
{"user_id": "200000000000000001", "destination": "m2m-billing", "replace": false}
```

* `destination` — a configured name. An unknown name, or anything path-shaped,
  is refused with `destination_not_configured`, `providerCallMade: false`:
  **no credential is issued**.
* `replace` — a JSON boolean, default `false`. An occupied destination is
  refused with `destination_exists` **before** the provider is asked, and that
  rule has no exception: not for a file that already holds the same bytes, and
  not for a **witnessed interrupted delivery** (see *A crash never loses or
  exposes the secret*). This server cannot know whether re-issuing returns the
  same value or rotates — and thereby invalidates — the credential the consumer
  is using, so it does not ask. `replace: true` is the explicit, deliberate
  rotation; it is the only way this server issues into an occupied file.

A destination file name may be at most 190 bytes, so the temporary name built
from it (`.<name>-<32 hex>.secret.tmp`, 47 bytes more) stays under the
filesystem's 255-byte `NAME_MAX`. A longer name is refused at startup, not on
the first delivery after a credential was issued. The temporary name carries no
pid: after a restart a pid is meaningless (and reusable), so nothing classifies
a file by pid. Two destinations in one directory whose file names could be each
other's temporary name (one name containing the other, or a name shaped like a
temporary name) are refused at startup as well, so no delivery and no cleanup
can ever create or remove another configured destination's file.

## Guarantees

* **Atomic.** The value is written to a private temp file in the destination's
  parent directory (`O_CREAT|O_EXCL|O_NOFOLLOW`, mode `0600`), fsynced, then put
  at the target name with `os.link` (create, atomic and exclusive) or
  `os.replace` (replace), then the directory is fsynced. A reader sees the old
  file or the new file, never a partial one. A failure before the commit removes
  the temp file and leaves the destination untouched.
* **No replacement without the option.** Even a concurrent writer cannot cause
  a silent overwrite: the create is an exclusive hard link, so a file that
  appears between the preflight and the commit makes the delivery fail rather
  than clobber it. An occupied destination is refused **before the provider is
  called**. Whether asking again would repeat the value or invalidate it is a
  property of the provider that this server does not know and cannot test
  without risking the credential in use, so it assumes neither.
* **A crash never loses or exposes the secret.** A `SIGKILL` between the atomic
  put and the temp unlink leaves the destination holding the secret and a stale
  `.<name>-<token>.secret.tmp` **hard-linked to it** — the crash witness.
  Startup (`Seam.load`) and every delivery reap such names **without following
  them**: each name is opened `O_NOFOLLOW`, `fstat`ed, and skipped unless it is a
  regular file owned by this uid (or root) whose extra link is the destination
  itself. A symlink, a directory, a device, a foreign-owned file or a hard link
  to anything else is ignored, never removed. A temporary name that a live
  delivery still holds (an exclusive `flock`) is left alone, so cleanup cannot
  pull a file out from under a writer.
  The witness is *proof*, not name shape: the destination must carry a second
  link and a temporary name must stat to **that same inode** (`nlink >= 2`). A
  temporary name that merely exists — left by a crash *before* the put, by a
  failed cleanup of a temp that was never linked, or planted by anyone — is a
  different inode and proves nothing.
* **A witness is evidence, not permission.** Recognising the witness does not
  authorise an issuance. An occupied destination is refused with
  `destination_exists` whether or not a witness is present; the witness only
  lets the refusal say that the file very likely already holds the credential
  the interrupted delivery wrote, and lets the next reap (or an explicit
  `replace: true`) clean the stale link. There is no "replay" and no
  "idempotent retry": this server never claims the provider would return the
  same value, because it cannot know that.
  A crash **after** the temp unlink (at the directory fsync) leaves a plain,
  complete destination file; that state is indistinguishable from a consumer's
  own credential, so it is treated as an ordinary occupied destination — refused
  before the provider is called. The secret is not lost (it is in the file).
* **Same bytes are not a retry licence.** A write is only attempted when
  `replace: true` (or the destination is empty), so there is no
  "already-current" success path: an occupied file is a refusal, and the
  refusal is the same whatever its bytes are. Reading the file is how a caller
  learns what it holds.
* **Collision-safe.** Two concurrent deliveries to one destination cannot
  interleave: distinct random temp names, `O_EXCL`, and an atomic commit.
* **Ownership and permissions preserved.** A created file is `0600`; an existing
  file keeps its mode (which must already be `0600` or stricter). The file is
  owned by the server's uid.
* **Honest failure reporting.** A failure before the commit reports
  `secret_delivery_failed` with `secretMayReachStorage: false` and
  `destinationHoldsSecret: false`. A failure after the commit — the closing
  directory fsync, or the removal of the now-redundant temp name — reports
  `secretMayReachStorage: true`, `destinationHoldsSecret: true`,
  `durabilityUnconfirmed: true`, and says in words that the file **holds the new
  secret** and that no further credential is needed. It does not advise a retry
  or a rotation: either would replace the credential that is already in place.
  An exception whose step is not known (an unexpected error inside the seam)
  reports `secretMayReachStorage: true`, `destinationHoldsSecret: false` and
  names the destination path to inspect.
* **No false consumer claim.** Results carry `consumerAcknowledged: false` and
  say plainly that this server has not verified that the consumer read or
  loaded the file.

## Result shape

```json
{
  "secretFile": "/var/lib/zitadel-ops/secrets/m2m-billing.secret",
  "destination": "m2m-billing",
  "destinationPath": "/var/lib/zitadel-ops/secrets/m2m-billing.secret",
  "outcome": "delivered",
  "effect": "created",
  "secretBytes": 64,
  "secretSha256Prefix": "9f2c...",
  "alreadyCurrent": false,   // always false: an occupied file is refused, not reported current
  "replaced": false,
  "materialReturned": false,
  "consumerAcknowledged": false
}
```

`secretFile` is the same key the legacy sink returns, so a consumer-side operator
sees one shape regardless of mechanism. `secretSha256Prefix` lets an operator
confirm the file matches what the provider issued without reading it into a
terminal.

## Dry run

Every write accepts `dry_run: true`. For a secret-returning tool the plan then
carries a `delivery` block resolved from the same preflight the handler runs:

```json
"delivery": {
  "resolvable": true,
  "target": {"name": "m2m-billing", "kind": "named-file", "path": "...", "replaceRequiresOption": true},
  "wouldWrite": true,
  "existing": false,
  "writesAnything": true
}
```

A destination that is missing or unsafe shows `resolvable: false` with its
`code` and reason, so the agent can see the problem before executing. An
occupied one shows `writesAnything: false` with `destination_exists` — executing
would be refused before ZITADEL is asked. If the file is still hard-linked to a
temporary name from an interrupted delivery the block also carries
`interruptedDeliveryDetected: true`, and the note says the file very likely
already holds the credential that delivery wrote; it still refuses. A dry run
writes nothing and calls no provider.

## Failure codes

| Code | When | Provider called? | Credential issued? |
| --- | --- | --- | --- |
| `destination_not_configured` | unknown name, or no mechanism configured | no | no |
| `destination_required` | several destinations, no default, no name given | no | no |
| `destination_exists` | target exists and `replace` not set (witness or not) | no | no |
| `destination_inside_sink` | a destination is a file inside the legacy sink directory | no | no |
| `destination_unavailable` | parent/target unsafe, unreadable, wrong owner/mode | no | no |
| `replace_not_supported` | `replace` with the legacy sink | no | no |
| `secret_delivery_failed` | provider issued a secret, delivery failed | **yes** | **yes** |

The configuration codes are `DeliveryConfigError` (an `OperationError`): fix the
configuration and call again, nothing was issued. `secret_delivery_failed` is a
`SecretDeliveryError`: the provider write happened. Its flags say what is true of
the destination — `destinationHoldsSecret: true` means the new credential is
there and needs no replacement; `false` means inspect the destination before
re-issuing, because a re-issue would replace whatever it holds.

## What is *not* wired here

The downstream target is deliberately unspecified. This repository ships the
delivery mechanism and its tests; it does not know which service consumes the
credential, and it does not talk to a secret manager.

To finish a deployment for a specific consumer, an operator does one of:

1. **Fixed-path consumer.** Share the destination's parent volume with that
   container (read-only, that container's uid), set the destination path to the
   file the consumer reads, and restart the consumer after a delivery so it
   re-reads. If the consumer runs as a different uid than `10001`, run a
   small reader as `10001` that copies the file into the consumer's own secret
   store — the file is `0600` and cannot be read by another uid.
2. **Secret-manager sidecar.** Point a destination at the sidecar's watch
   directory (or spool file) and let the sidecar push the value into Vault,
   Infisical, SOPS, etc. The sidecar is the only component that talks to the
   manager; this server only writes a private file.
3. **Legacy spool.** Keep `ZITADEL_MCP_SECRET_SINK_DIR` and move the unique file
   out with existing tooling.

None of these is asserted by the server: `consumerAcknowledged` stays `false`
until the consumer itself reports otherwise, and no tool in this repository can
make that claim.