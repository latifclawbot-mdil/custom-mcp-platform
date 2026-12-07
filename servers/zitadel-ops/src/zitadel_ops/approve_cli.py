"""Approver CLI — a separate trust domain from the MCP server.

This is the other half of the approval gate. It is **not** imported by the
server and must not be deployed with it: it holds the Ed25519 signing key, and
the server holds only the public key. Run it on the operator's machine (or in
the operator's own workflow service), never inside the MCP container.

Typical use::

    # once, by the operator
    zitadel-ops-approve keygen --private approver.key --public approver.pub

    # per approval: save the plan's `arguments` object to a file, read the
    # plan, then sign *that* operation and those arguments for *that* origin
    zitadel-ops-approve sign \\
        --private approver.key \\
        --issuer approver@example.org \\
        --origin https://idp.example.org \\
        --operation zitadel_deactivate_user \\
        --arguments-file deactivate.arguments.json \\
        --out approval.json

Why the signer does not take a digest
-------------------------------------
An earlier version accepted ``--digest``. That signs an opaque 64-hex string:
whatever the model put in the digest is signed, and nothing in the approval is
tied to a plan a human actually saw. Here the digest is **computed** from the
operation and the exact arguments the operator supplies, using the same
canonical form the server verifies, and the origin is bound inside the signed
payload. A malicious caller who changes the plan after review gets an approval
for the reviewed arguments — which the server then refuses to apply to the
changed call (``approval_mismatch``).

``--digest`` is still accepted with ``--arguments-file`` as a *check*: if it does
not match the recomputed digest the command fails, which lets an operator paste
the digest they saw without trusting it.

A human decision is *not* enforced by this program: it signs what it is given.
Making the human part real is the job of whatever reviews the plan before
running ``sign`` (a ticket, a two-person rule, a prompt in a terminal). That
distinction is stated in the docs instead of being implied away.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import time
from typing import Any

from .approval import (
    DEFAULT_TTL_SECONDS,
    MAX_TTL_SECONDS,
    canonical_digest,
    new_nonce,
    redacted_arguments,
)
from .arguments import ArgumentError, normalize, validate

#: Same set :mod:`zitadel_ops.arguments` trims with; kept local so the CLI does
#: not import a private name across modules.
_ASCII_WHITESPACE = " \t\n\r\v\f"

__all__ = ["main"]

MAX_ARGUMENTS_BYTES = 1024 * 1024


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _write_private(path: str, data: bytes) -> None:
    """Create a file with 0600 from the first byte, never after the fact."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def _keygen(args: argparse.Namespace) -> int:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    if os.path.exists(args.private):
        print(f"refusing to overwrite existing key {args.private!r}", file=sys.stderr)
        return 2
    private = ed25519.Ed25519PrivateKey.generate()
    _write_private(
        args.private,
        private.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with open(args.public, "wb") as handle:
        handle.write(public)
    os.chmod(args.public, 0o644)
    print(f"private key: {args.private} (mode 0600, keep it off the MCP host)")
    print(f"public key:  {args.public} (mount this into the MCP server as "
          "ZITADEL_MCP_APPROVER_PUBLIC_KEY_FILE)")
    return 0


def _load_arguments(args: argparse.Namespace) -> dict[str, Any]:
    """Read the plan's arguments object from a file (or inline JSON)."""
    if args.arguments_file and args.arguments:
        raise ValueError("use either --arguments-file or --arguments, not both")
    if args.arguments_file:
        try:
            with open(args.arguments_file, "rb") as handle:
                raw = handle.read(MAX_ARGUMENTS_BYTES + 1)
        except OSError as exc:
            raise ValueError(f"cannot read {args.arguments_file!r}: {exc.strerror}") from exc
        if len(raw) > MAX_ARGUMENTS_BYTES:
            raise ValueError("arguments file is larger than 1 MiB")
    elif args.arguments:
        raw = args.arguments.encode("utf-8")
    else:
        raise ValueError("one of --arguments-file or --arguments is required")
    try:
        value = json.loads(raw)
    except ValueError as exc:
        raise ValueError(f"arguments are not JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError("arguments must be a JSON object (the plan's `arguments`)")
    # The server never includes `approval` in a digest; refuse it here so the
    # signed and verified payloads cannot be made to differ.
    if "approval" in value:
        raise ValueError("arguments must not contain 'approval' (it is not part of the plan)")
    if "dry_run" in value:
        raise ValueError("arguments must not contain 'dry_run' (it is not part of the approved call)")
    return value


def _normalized(operation: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Canonicalise exactly as the server does before it hashes anything.

    Without this, a plan copied by hand with stray whitespace or a list given
    as ``"a, b"`` would be signed over a different rendering than the server
    recomputes, and the approval would be refused as a mismatch — or worse, an
    operator would "fix" it by editing the server's input. The digest must be
    taken over the values that will execute.
    """
    try:
        return normalize(operation, arguments)
    except ArgumentError as exc:
        raise ValueError(
            f"arguments cannot be normalised: {exc}. The plan the server printed is already "
            "in canonical form; use it unedited."
        ) from exc


def _validated(operation: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Apply the same value rules the server applies before it will execute.

    Without this the signer would sign a call the server refuses at dispatch
    (a non-numeric id, a string where a boolean belongs, a role key outside the
    allowed charset). The refusal text names the argument, never its value.
    """
    try:
        validate(operation, arguments)
    except ArgumentError as exc:
        raise ValueError(
            f"arguments would be refused by the server: {exc}. Nothing was signed."
        ) from exc
    return arguments


def _sign(args: argparse.Namespace) -> int:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    if not 30 <= args.ttl <= MAX_TTL_SECONDS:
        print(f"--ttl must be 30..{MAX_TTL_SECONDS}", file=sys.stderr)
        return 2
    # ASCII trim only: ``str.strip`` would accept a leading U+00A0 and produce an
    # origin the server's comparison could then treat differently.
    origin = args.origin.strip(_ASCII_WHITESPACE).rstrip("/")
    if (
        not origin.startswith("https://")
        or not origin.split("://", 1)[1]
        or any(c.isspace() or not c.isascii() for c in origin)
    ):
        print("--origin must be the https origin from the plan", file=sys.stderr)
        return 2
    issuer = args.issuer.strip(_ASCII_WHITESPACE)
    if not issuer or not issuer.isascii() or any(c.isspace() for c in issuer):
        print("--issuer must be a single ASCII token, e.g. approver@example.org", file=sys.stderr)
        return 2
    operation = args.operation.strip()
    if not operation.startswith("zitadel_") or not operation.replace("_", "").isalnum():
        print("--operation must be the zitadel_* operation name from the plan", file=sys.stderr)
        return 2
    try:
        arguments = _load_arguments(args)
        # Canonical before hashing: the digest must bind the arguments as the
        # server will execute them, not as they were typed.
        arguments = _normalized(operation, arguments)
        # …and only arguments the server would accept may be signed.
        arguments = _validated(operation, arguments)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    digest = canonical_digest(operation, arguments)
    if args.digest:
        supplied = args.digest.strip().lower()
        if supplied != digest:
            print(
                "the --digest you supplied does not match the operation and arguments given "
                f"(recomputed {digest}); refusing to sign",
                file=sys.stderr,
            )
            return 2

    try:
        with open(args.private, "rb") as handle:
            key = serialization.load_pem_private_key(handle.read(), password=None)
    except (OSError, ValueError, TypeError) as exc:
        print(f"cannot load --private ({type(exc).__name__})", file=sys.stderr)
        return 2
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        print("--private must be an Ed25519 key created by `keygen`", file=sys.stderr)
        return 2

    issued = int(time.time())
    expires = issued + args.ttl
    nonce = new_nonce()
    body = {
        "typ": "zitadel-ops-approval/v1/ed25519",
        "iss": issuer,
        "origin": origin,
        "digest": digest,
        "nonce": nonce,
        "iat": issued,
        "exp": expires,
    }
    message = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    approval: dict[str, Any] = {**body, "signature": _b64(key.sign(message))}
    approval.pop("typ")

    text = json.dumps(approval, indent=2, sort_keys=True)
    # The review note is what the operator reads before signing: the operation,
    # the origin, the digest and the arguments with secrets redacted (the digest
    # still binds the real values, so the note and the approval cannot diverge).
    note = (
        f"operation:  {operation}\n"
        f"origin:     {origin}\n"
        f"digest:     {digest}\n"
        f"arguments:  {json.dumps(redacted_arguments(arguments), sort_keys=True)}\n"
    )
    if args.out:
        _write_private(args.out, text.encode("utf-8"))
        print(f"approval written to {args.out}\n{note}", file=sys.stderr, end="")
    else:
        print(text)
        print(note, file=sys.stderr, end="")
    sys.stdout.flush()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zitadel-ops-approve",
        description="Issue approvals for the ZITADEL ops MCP server. Keep this key off the server.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    keygen = sub.add_parser("keygen", help="create an Ed25519 approver key pair")
    keygen.add_argument("--private", required=True)
    keygen.add_argument("--public", required=True)
    keygen.set_defaults(func=_keygen)

    sign = sub.add_parser(
        "sign",
        help="sign the exact operation and arguments of a reviewed plan",
        description=(
            "Recomputes the plan digest from --operation and the arguments and signs that. "
            "There is no way to sign an opaque digest."
        ),
    )
    sign.add_argument("--private", required=True)
    sign.add_argument("--issuer", required=True, help="must equal ZITADEL_MCP_APPROVER_ISSUER")
    sign.add_argument("--origin", required=True, help="instance origin from the plan")
    sign.add_argument("--operation", required=True, help="operation name from the plan")
    sign.add_argument("--arguments-file", help="file holding the plan's `arguments` object")
    sign.add_argument("--arguments", help="the plan's `arguments` object as inline JSON")
    sign.add_argument(
        "--digest",
        help="optional: the digest you saw in the plan; signing fails if it does not match",
    )
    sign.add_argument("--ttl", type=int, default=DEFAULT_TTL_SECONDS)
    sign.add_argument("--out", help="write the approval here instead of stdout")
    sign.set_defaults(func=_sign)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
