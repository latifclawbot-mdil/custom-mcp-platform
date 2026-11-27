"""Approval verification: the property is that this server cannot mint a token.

Every negative case here is a way a model (or a confused operator) might try to
get a write through. The positive case is signed with a key the server never
loads — which is exactly the point.
"""

from __future__ import annotations

import base64
import json
import os
import time
from pathlib import Path

import pytest

from zitadel_ops.approval import (
    ApprovalError,
    ApprovalVerifier,
    canonical_digest,
    load_approval_verifier,
    new_nonce,
    redacted_arguments,
    sensitive_paths,
)

ORIGIN = "https://idp.example.org"
ISSUER = "approver@example.org"
OPERATION = "zitadel_deactivate_user"
ARGUMENTS = {"user_id": "200000000000000002"}


# -- helpers ---------------------------------------------------------------


def _keypair(tmp_path: Path) -> tuple[Path, Path]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    key = ed25519.Ed25519PrivateKey.generate()
    private = tmp_path / "approver.key"
    private.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    private.chmod(0o600)
    public = tmp_path / "approver.pub"
    public.write_bytes(
        key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    return private, public


def _sign(private: Path, *, digest: str, origin: str = ORIGIN, issuer: str = ISSUER, nonce: str | None = None, iat: int | None = None, exp: int | None = None) -> dict:
    from cryptography.hazmat.primitives import serialization

    key = serialization.load_pem_private_key(private.read_bytes(), password=None)
    from cryptography.hazmat.primitives.asymmetric import ed25519

    assert isinstance(key, ed25519.Ed25519PrivateKey)
    issued = int(time.time()) if iat is None else iat
    body = {
        "typ": "zitadel-ops-approval/v1/ed25519",
        "iss": issuer,
        "origin": origin,
        "digest": digest,
        "nonce": nonce or new_nonce(),
        "iat": issued,
        "exp": issued + 600 if exp is None else exp,
    }
    message = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    signature = base64.urlsafe_b64encode(key.sign(message)).rstrip(b"=").decode()
    body.pop("typ")
    return {**body, "signature": signature}


@pytest.fixture()
def approver(tmp_path):
    private, public = _keypair(tmp_path)
    verifier = ApprovalVerifier(scheme="ed25519", issuer=ISSUER, public_key_pem=public.read_bytes(), ttl_seconds=600)
    return private, public, verifier


def _digest(operation: str = OPERATION, arguments: dict | None = None) -> str:
    return canonical_digest(operation, arguments or ARGUMENTS)


# -- positive --------------------------------------------------------------


def test_a_validly_signed_approval_is_accepted(approver):
    private, _, verifier = approver
    claims = verifier.verify(OPERATION, ARGUMENTS, _sign(private, digest=_digest()), origin=ORIGIN)
    assert claims["iss"] == ISSUER
    assert len(claims["nonce"]) == 32


def test_shared_hmac_scheme_is_gone():
    """A verifier the server can sign with is not an independent approval."""
    with pytest.raises(ApprovalError) as caught:
        ApprovalVerifier(scheme="hmac-sha256", issuer=ISSUER)  # type: ignore[arg-type]
    assert caught.value.code == "approval_scheme"


# -- negatives -------------------------------------------------------------


def test_no_approval_is_refused(approver):
    _, _, verifier = approver
    with pytest.raises(ApprovalError) as caught:
        verifier.verify(OPERATION, ARGUMENTS, None, origin=ORIGIN)
    assert caught.value.code == "approval_required"
    assert "cannot issue" in str(caught.value)


def test_changed_arguments_invalidate_the_approval(approver):
    private, _, verifier = approver
    token = _sign(private, digest=_digest())
    with pytest.raises(ApprovalError) as caught:
        verifier.verify(OPERATION, {"user_id": "200000000000000003"}, token, origin=ORIGIN)
    assert caught.value.code == "approval_mismatch"


def test_a_different_operation_with_identical_arguments_is_refused(approver):
    private, _, verifier = approver
    token = _sign(private, digest=_digest(OPERATION))
    with pytest.raises(ApprovalError) as caught:
        verifier.verify("zitadel_delete_user", ARGUMENTS, token, origin=ORIGIN)
    assert caught.value.code == "approval_mismatch"


def test_approval_for_another_instance_is_refused(approver):
    private, _, verifier = approver
    token = _sign(private, digest=_digest(), origin="https://other.example.org")
    with pytest.raises(ApprovalError) as caught:
        verifier.verify(OPERATION, ARGUMENTS, token, origin=ORIGIN)
    assert caught.value.code == "approval_wrong_instance"


def test_approval_from_an_untrusted_issuer_is_refused(approver):
    private, _, verifier = approver
    token = _sign(private, digest=_digest(), issuer="attacker@example.org")
    with pytest.raises(ApprovalError) as caught:
        verifier.verify(OPERATION, ARGUMENTS, token, origin=ORIGIN)
    assert caught.value.code == "approval_wrong_issuer"


def test_a_forged_signature_is_refused(approver):
    private, _, verifier = approver
    token = _sign(private, digest=_digest())
    token["signature"] = base64.urlsafe_b64encode(os.urandom(64)).rstrip(b"=").decode()
    with pytest.raises(ApprovalError) as caught:
        verifier.verify(OPERATION, ARGUMENTS, token, origin=ORIGIN)
    assert caught.value.code == "approval_invalid_signature"


def test_a_token_signed_by_another_key_is_refused(approver, tmp_path):
    _, _, verifier = approver
    other_private, _ = _keypair(tmp_path / "other")
    token = _sign(other_private, digest=_digest())
    with pytest.raises(ApprovalError) as caught:
        verifier.verify(OPERATION, ARGUMENTS, token, origin=ORIGIN)
    assert caught.value.code == "approval_invalid_signature"


def test_editing_a_field_after_signing_is_refused(approver):
    private, _, verifier = approver
    token = _sign(private, digest=_digest())
    token["exp"] = token["exp"] + 3600  # extend the window after signing
    with pytest.raises(ApprovalError) as caught:
        verifier.verify(OPERATION, ARGUMENTS, token, origin=ORIGIN)
    assert caught.value.code == "approval_invalid_signature"


def test_expired_approval_is_refused(approver):
    private, _, verifier = approver
    now = int(time.time())
    token = _sign(private, digest=_digest(), iat=now - 1200, exp=now - 10)
    with pytest.raises(ApprovalError) as caught:
        verifier.verify(OPERATION, ARGUMENTS, token, origin=ORIGIN)
    assert caught.value.code == "approval_expired"


def test_approval_from_the_future_is_refused(approver):
    private, _, verifier = approver
    now = int(time.time())
    token = _sign(private, digest=_digest(), iat=now + 600, exp=now + 1200)
    with pytest.raises(ApprovalError) as caught:
        verifier.verify(OPERATION, ARGUMENTS, token, origin=ORIGIN)
    assert caught.value.code == "approval_clock_skew"


def test_overlong_validity_window_is_refused(approver):
    private, _, verifier = approver
    now = int(time.time())
    token = _sign(private, digest=_digest(), iat=now, exp=now + 4000)
    with pytest.raises(ApprovalError) as caught:
        verifier.verify(OPERATION, ARGUMENTS, token, origin=ORIGIN)
    assert caught.value.code == "approval_ttl_exceeded"


def test_a_replayed_nonce_is_refused_by_the_durable_store(approver, tmp_path):
    from zitadel_ops.approval_store import ApprovalReplayStore

    private, _, verifier = approver
    token = _sign(private, digest=_digest())
    claims = verifier.verify(OPERATION, ARGUMENTS, token, origin=ORIGIN)
    store = ApprovalReplayStore(tmp_path / "replay")
    first = store.consume(nonce=claims["nonce"], digest=claims["digest"], origin=claims["origin"], expires_at=claims["exp"])
    second = store.consume(nonce=claims["nonce"], digest=claims["digest"], origin=claims["origin"], expires_at=claims["exp"])
    assert first.ok and not second.ok and second.status == "replayed"
    # A second verifier object (a restarted process) shares the store.
    fresh = ApprovalReplayStore(tmp_path / "replay")
    again = fresh.consume(nonce=claims["nonce"], digest=claims["digest"], origin=claims["origin"], expires_at=claims["exp"])
    assert again.status == "replayed"


def test_non_ascii_approval_fields_are_refused_not_crashed(approver):
    private, _, verifier = approver
    token = _sign(private, digest=_digest())
    for field in ("iss", "origin", "digest", "nonce", "signature"):
        bad = {**token, field: "caf\u00e9"}
        with pytest.raises(ApprovalError) as caught:
            verifier.verify(OPERATION, ARGUMENTS, bad, origin=ORIGIN)
        assert caught.value.code == "approval_malformed", field
    # A malformed (non-hex) digest is rejected before compare_digest sees it.
    with pytest.raises(ApprovalError) as caught:
        verifier.verify(OPERATION, ARGUMENTS, {**token, "digest": "z" * 64}, origin=ORIGIN)
    assert caught.value.code == "approval_malformed"


@pytest.mark.parametrize(
    "mutate, code",
    [
        (lambda t: {k: v for k, v in t.items() if k != "signature"}, "approval_malformed"),
        (lambda t: {**t, "nonce": "nothex"}, "approval_malformed"),
        (lambda t: {**t, "iat": "soon"}, "approval_malformed"),
        (lambda t: "a-string-token", "approval_malformed"),
    ],
)
def test_malformed_approvals_are_refused(approver, mutate, code):
    private, _, verifier = approver
    token = _sign(private, digest=_digest())
    with pytest.raises(ApprovalError) as caught:
        verifier.verify(OPERATION, ARGUMENTS, mutate(token), origin=ORIGIN)
    assert caught.value.code == code


# -- trust material --------------------------------------------------------


def test_apply_requires_an_approver_issuer():
    with pytest.raises(ApprovalError):
        load_approval_verifier({})


def test_a_shared_hmac_key_file_is_refused_even_alongside_a_public_key(tmp_path):
    public = tmp_path / "p.pem"
    public.write_text("-----BEGIN PUBLIC KEY-----\nAA\n-----END PUBLIC KEY-----\n")
    shared = tmp_path / "s"
    shared.write_text("x" * 40)
    with pytest.raises(ApprovalError) as caught:
        load_approval_verifier(
            {
                "ZITADEL_MCP_APPROVER_ISSUER": ISSUER,
                "ZITADEL_MCP_APPROVER_PUBLIC_KEY_FILE": str(public),
                "ZITADEL_MCP_APPROVER_SHARED_KEY_FILE": str(shared),
            }
        )
    assert caught.value.code == "approval_source"
    assert "HMAC" in str(caught.value)


def test_a_shared_hmac_key_alone_is_refused(tmp_path):
    shared = tmp_path / "s"
    shared.write_text("k" * 40)
    shared.chmod(0o600)
    with pytest.raises(ApprovalError) as caught:
        load_approval_verifier({"ZITADEL_MCP_APPROVER_ISSUER": ISSUER, "ZITADEL_MCP_APPROVER_SHARED_KEY_FILE": str(shared)})
    assert caught.value.code == "approval_source"
    assert "public key" in str(caught.value)


def test_group_writable_verifier_key_is_refused(tmp_path):
    public = tmp_path / "p.pem"
    public.write_text("-----BEGIN PUBLIC KEY-----\nAA\n-----END PUBLIC KEY-----\n")
    public.chmod(0o666)
    with pytest.raises(ApprovalError) as caught:
        load_approval_verifier({"ZITADEL_MCP_APPROVER_ISSUER": ISSUER, "ZITADEL_MCP_APPROVER_PUBLIC_KEY_FILE": str(public)})
    assert caught.value.code == "approval_key_permissions"


def test_a_missing_public_key_is_refused():
    with pytest.raises(ApprovalError) as caught:
        load_approval_verifier({"ZITADEL_MCP_APPROVER_ISSUER": ISSUER})
    assert caught.value.code == "approval_source"


def test_verifier_holds_no_private_key_in_ed25519_mode(approver):
    _, _, verifier = approver
    assert not hasattr(verifier, "hmac_key")
    assert b"PRIVATE" not in (verifier.public_key_pem or b"")
    assert not hasattr(verifier, "private_key")


# -- plan hygiene ----------------------------------------------------------


def test_sensitive_arguments_are_bound_but_redacted():
    arguments = {"user_id": "1", "password": "hunter2-long-enough", "profile": {"given_name": "A"}}
    assert sensitive_paths(arguments) == ["password"]
    assert redacted_arguments(arguments)["password"] == "<redacted>"
    assert "hunter2" not in json.dumps(redacted_arguments(arguments))
    # Still part of the digest: changing it changes what was approved.
    assert canonical_digest("op", arguments) != canonical_digest("op", {**arguments, "password": "other-long-enough"})


def test_approval_field_is_not_part_of_the_digest():
    arguments = {"user_id": "1"}
    assert canonical_digest("op", arguments) == canonical_digest("op", {**arguments, "approval": {"x": 1}})
