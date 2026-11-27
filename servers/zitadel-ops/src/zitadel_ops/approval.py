"""Independent approval verification for sensitive ZITADEL writes.

Why this is not a confirmation token
------------------------------------
A confirmation token minted by the same server that performs the write is a
*two-step* interaction, not an approval: a model can produce both halves itself.
This module therefore verifies a token the server **cannot mint**:

* Only an asymmetric scheme is supported. The server holds an Ed25519 or RSA
  *public* key; the private key lives with the approver and is never loaded
  here. There is deliberately no shared-secret (HMAC) mode: with a shared key
  the server could compute the very signature it checks, which would reduce the
  gate to "the server does not currently implement minting".
* An approval names the operation, the exact arguments (by canonical digest),
  the instance origin, and a single-use nonce. The signer CLI recomputes the
  digest from the operation and arguments it is shown, so it cannot be asked to
  sign an opaque digest for a different plan.

What this does **not** prove
----------------------------
A valid signature proves that the holder of the approver private key signed
these exact arguments for this origin inside the validity window. It does not
prove that a human reviewed the plan: that depends on the approver process being
operated by a human workflow and on the private key being out of reach of
whatever produced the call. If the same agent can run the signer, the gate is
still only two-step. This is stated in ``docs/limitations.md`` rather than
implied away.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from dataclasses import dataclass
from typing import Any, Literal, Mapping

__all__ = [
    "ApprovalError",
    "ApprovalVerifier",
    "DEFAULT_TTL_SECONDS",
    "ENV_APPROVER_PUBLIC_KEY_FILE",
    "ENV_ISSUER",
    "MAX_TTL_SECONDS",
    "canonical_digest",
    "load_approval_verifier",
    "new_nonce",
    "redacted_arguments",
    "sensitive_paths",
]

ENV_APPROVER_PUBLIC_KEY_FILE = "ZITADEL_MCP_APPROVER_PUBLIC_KEY_FILE"
ENV_ISSUER = "ZITADEL_MCP_APPROVER_ISSUER"
#: Removed. Kept only so a deployment that still sets it fails loudly instead of
#: silently falling back to a scheme the server no longer supports.
ENV_APPROVER_SHARED_KEY_FILE = "ZITADEL_MCP_APPROVER_SHARED_KEY_FILE"

DEFAULT_TTL_SECONDS = 600
MAX_TTL_SECONDS = 3600

_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_NONCE = re.compile(r"^[0-9a-f]{32}$")

#: Argument names whose values are secrets. They are part of the digest (an
#: approval binds them) but never appear in a plan or an error.
SENSITIVE_ARGUMENT_NAMES: frozenset[str] = frozenset(
    {"password", "initial_password", "secret", "client_secret", "private_key"}
)


class ApprovalError(RuntimeError):
    """A write was attempted without a usable independent approval."""

    def __init__(self, message: str, *, code: str) -> None:
        super().__init__(message)
        self.code = code


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def canonical_digest(operation: str, arguments: Mapping[str, Any]) -> str:
    """SHA-256 of ``{operation, arguments}`` in canonical JSON.

    ``approval`` is excluded so a token can be verified against the arguments it
    was minted for. Everything else — including secrets — is bound, so an
    approval for one password does not authorise another.
    """
    payload = {
        "operation": operation,
        "arguments": {k: v for k, v in arguments.items() if k != "approval"},
    }
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


def sensitive_paths(arguments: Mapping[str, Any], prefix: str = "") -> list[str]:
    """Dotted paths of every sensitive key anywhere in ``arguments``."""

    found: list[str] = []
    for key, value in arguments.items():
        path = f"{prefix}{key}"
        if key in SENSITIVE_ARGUMENT_NAMES:
            found.append(path)
        elif isinstance(value, Mapping):
            found.extend(sensitive_paths(value, path + "."))
    return found


def redacted_arguments(arguments: Mapping[str, Any]) -> dict[str, Any]:
    """The arguments as they may appear in a plan shown to the caller."""

    def scrub(value: Any) -> Any:
        if isinstance(value, Mapping):
            return {
                key: ("<redacted>" if key in SENSITIVE_ARGUMENT_NAMES and item not in (None, "") else scrub(item))
                for key, item in value.items()
                if key != "approval"
            }
        if isinstance(value, list):
            return [scrub(item) for item in value]
        return value

    return scrub(dict(arguments))


def _read_verifier_file(path: str, *, label: str) -> bytes:
    try:
        st = os.stat(path)
    except OSError as exc:
        raise ApprovalError(
            f"{label} points at {path!r}, which cannot be read ({exc.strerror})",
            code="approval_key_unreadable",
        ) from exc
    if st.st_mode & 0o022:
        raise ApprovalError(
            f"{label} file {path!r} is writable by group or others "
            f"(mode {oct(st.st_mode & 0o777)}); the verifier key must not be replaceable "
            "by another account",
            code="approval_key_permissions",
        )
    with open(path, "rb") as handle:
        raw = handle.read()
    if not raw.strip():
        raise ApprovalError(f"{label} file {path!r} is empty", code="approval_key_empty")
    return raw


Scheme = Literal["ed25519", "rs256"]


@dataclass(frozen=True)
class ApprovalVerifier:
    """Verify approver tokens. Holds no key able to produce one."""

    scheme: Scheme
    issuer: str
    #: PEM-encoded public key for the asymmetric scheme.
    public_key_pem: bytes | None = None
    ttl_seconds: int = DEFAULT_TTL_SECONDS
    clock: Any = time.time

    def __post_init__(self) -> None:
        if self.scheme not in ("ed25519", "rs256"):
            raise ApprovalError(
                f"unsupported approval scheme {self.scheme!r}; only asymmetric ed25519/rs256 "
                "approvals are accepted",
                code="approval_scheme",
            )
        if not self.issuer:
            raise ApprovalError("approval issuer must be set", code="approval_issuer")
        if not self.issuer.isascii() or any(c.isspace() for c in self.issuer):
            raise ApprovalError(
                "approval issuer must be a single ASCII token (for example approver@example.org)",
                code="approval_issuer",
            )
        if not self.public_key_pem:
            raise ApprovalError(
                "an asymmetric approval scheme needs a public key",
                code="approval_key_missing",
            )
        if not (30 <= self.ttl_seconds <= MAX_TTL_SECONDS):
            raise ApprovalError(
                f"approval ttl must be 30..{MAX_TTL_SECONDS} seconds",
                code="approval_ttl",
            )

    @property
    def payload_type(self) -> str:
        return f"zitadel-ops-approval/v1/{self.scheme}"

    def _signed_message(self, digest: str, origin: str, nonce: str, issued_at: int, expires_at: int) -> bytes:
        body = {
            "typ": self.payload_type,
            "iss": self.issuer,
            "origin": origin,
            "digest": digest,
            "nonce": nonce,
            "iat": issued_at,
            "exp": expires_at,
        }
        return _canonical(body).encode("utf-8")

    def _verify_signature(self, message: bytes, signature: bytes) -> bool:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa

        assert self.public_key_pem is not None
        try:
            public = serialization.load_pem_public_key(self.public_key_pem)
        except (ValueError, TypeError):
            return False
        try:
            if self.scheme == "ed25519":
                if not isinstance(public, ed25519.Ed25519PublicKey):
                    return False
                public.verify(signature, message)
                return True
            if not isinstance(public, rsa.RSAPublicKey):
                return False
            public.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
            return True
        except InvalidSignature:
            return False

    def verify(
        self,
        operation: str,
        arguments: Mapping[str, Any],
        token: Any,
        *,
        origin: str,
        now: int | None = None,
    ) -> dict[str, Any]:
        """Raise :class:`ApprovalError` unless ``token`` approves this exact call.

        Returns the approval's claims on success (for the audit line).
        """
        if token in (None, ""):
            raise ApprovalError(
                "this operation is a write and requires an approval issued by the "
                "deployment's approver. This server cannot issue one; ask the operator's "
                "approval service for a token bound to this plan.",
                code="approval_required",
            )
        if not isinstance(token, Mapping):
            raise ApprovalError("approval must be an object of approval fields", code="approval_malformed")
        try:
            iss = token["iss"]
            token_origin = token["origin"]
            digest = token["digest"]
            nonce = token["nonce"]
            issued_at = token["iat"]
            expires_at = token["exp"]
            signature = token["signature"]
        except KeyError as exc:
            raise ApprovalError(
                f"approval is missing {exc.args[0]!r}", code="approval_malformed"
            ) from exc
        for name, value in (
            ("iss", iss),
            ("origin", token_origin),
            ("digest", digest),
            ("nonce", nonce),
            ("signature", signature),
        ):
            if not isinstance(value, str) or not value:
                raise ApprovalError(f"approval field {name!r} must be a non-empty string", code="approval_malformed")
            # compare_digest and the canonical JSON path both assume ASCII. A
            # non-ASCII field is a malformed approval, not a server error.
            if not value.isascii():
                raise ApprovalError(
                    f"approval field {name!r} must be ASCII", code="approval_malformed"
                )
        for name, value in (("iat", issued_at), ("exp", expires_at)):
            if not isinstance(value, int) or isinstance(value, bool):
                raise ApprovalError(f"approval field {name!r} must be an integer", code="approval_malformed")

        if not hmac.compare_digest(iss, self.issuer):
            raise ApprovalError(
                "approval was issued by a different approver than this server trusts",
                code="approval_wrong_issuer",
            )
        # Origin binding: an approval for one instance never authorises another.
        if token_origin.strip("/").lower() != origin.strip("/").lower():
            raise ApprovalError(
                "approval is bound to a different ZITADEL instance origin",
                code="approval_wrong_instance",
            )
        if not _NONCE.fullmatch(nonce):
            raise ApprovalError("approval nonce is not a 128-bit lowercase hex string", code="approval_malformed")
        if not _DIGEST.fullmatch(digest):
            raise ApprovalError("approval digest is not a 64-character lowercase hex SHA-256", code="approval_malformed")
        expected = canonical_digest(operation, arguments)
        if not hmac.compare_digest(digest, expected):
            raise ApprovalError(
                "approval does not match this call: the operation or an argument changed "
                "since the approval was issued",
                code="approval_mismatch",
            )
        try:
            raw_signature = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
        except (ValueError, binascii.Error) as exc:
            raise ApprovalError("approval signature is not base64url", code="approval_malformed") from exc
        message = self._signed_message(digest, token_origin, nonce, issued_at, expires_at)
        if not self._verify_signature(message, raw_signature):
            raise ApprovalError("approval signature is invalid", code="approval_invalid_signature")

        current = int(self.clock()) if now is None else int(now)
        if issued_at > current + 60:
            raise ApprovalError("approval was issued in the future; check clocks", code="approval_clock_skew")
        if current > expires_at:
            raise ApprovalError("approval has expired; request a fresh one", code="approval_expired")
        if expires_at - issued_at > self.ttl_seconds:
            raise ApprovalError(
                f"approval validity window exceeds the allowed {self.ttl_seconds}s",
                code="approval_ttl_exceeded",
            )
        return {"iss": iss, "origin": token_origin, "digest": digest, "nonce": nonce, "exp": expires_at}


def _valid_nonce(nonce: str) -> bool:
    return bool(_NONCE.fullmatch(nonce))


def new_nonce() -> str:
    """Mint a nonce for an approver process (not used by this server)."""
    return secrets.token_hex(16)


def _scheme_for_public_key(pem: bytes) -> "Scheme":
    """Decide the scheme from the key itself, not from its PEM label.

    ``SubjectPublicKeyInfo`` for Ed25519 is OID 1.3.101.112; its PEM header is
    the generic ``BEGIN PUBLIC KEY``, so text sniffing would silently classify
    an Ed25519 key as RSA and reject every valid approval.
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

    try:
        public = serialization.load_pem_public_key(pem)
    except (ValueError, TypeError) as exc:
        raise ApprovalError(
            f"{ENV_APPROVER_PUBLIC_KEY_FILE} does not contain a PEM public key",
            code="approval_key_malformed",
        ) from exc
    if isinstance(public, ed25519.Ed25519PublicKey):
        return "ed25519"
    if isinstance(public, rsa.RSAPublicKey):
        return "rs256"
    raise ApprovalError(
        f"{ENV_APPROVER_PUBLIC_KEY_FILE} must be an Ed25519 or RSA public key",
        code="approval_key_malformed",
    )


def load_approval_verifier(env: Mapping[str, str] | None = None) -> ApprovalVerifier:
    """Resolve the approver trust material, failing closed.

    Only a public key is accepted. A shared HMAC key is refused explicitly: the
    server must not hold material that lets it produce an approval it verifies.
    """
    source = os.environ if env is None else env
    issuer = (source.get(ENV_ISSUER) or "").strip()
    if not issuer:
        raise ApprovalError(
            f"{ENV_ISSUER} is required: name the approver this server trusts",
            code="approval_issuer",
        )
    if (source.get(ENV_APPROVER_SHARED_KEY_FILE) or "").strip():
        raise ApprovalError(
            f"{ENV_APPROVER_SHARED_KEY_FILE} is no longer supported: shared HMAC approvals "
            "let the server compute the signature it checks. Configure "
            f"{ENV_APPROVER_PUBLIC_KEY_FILE} with the approver's Ed25519 or RSA public key.",
            code="approval_source",
        )
    public_path = (source.get(ENV_APPROVER_PUBLIC_KEY_FILE) or "").strip()
    if not public_path:
        raise ApprovalError(
            f"{ENV_APPROVER_PUBLIC_KEY_FILE} is required: writes need an asymmetric verifier "
            "key the server cannot sign with",
            code="approval_source",
        )
    raw_ttl = (source.get("ZITADEL_MCP_APPROVAL_TTL_SECONDS") or "").strip()
    ttl = DEFAULT_TTL_SECONDS
    if raw_ttl:
        try:
            ttl = int(raw_ttl)
        except ValueError as exc:
            raise ApprovalError(
                "ZITADEL_MCP_APPROVAL_TTL_SECONDS must be an integer", code="approval_ttl"
            ) from exc
    pem = _read_verifier_file(public_path, label=ENV_APPROVER_PUBLIC_KEY_FILE)
    scheme = _scheme_for_public_key(pem)
    return ApprovalVerifier(scheme=scheme, issuer=issuer, public_key_pem=pem, ttl_seconds=ttl)
