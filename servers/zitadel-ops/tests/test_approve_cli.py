"""The approver CLI: a separate program with the signing key.

The property under test is that the signer signs *what a human was shown*: the
operation and arguments it is given, canonicalised the same way the server
verifies them. It must not be possible to hand it an opaque digest and have it
bless a different call.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from zitadel_ops.approval import ApprovalVerifier, canonical_digest
from zitadel_ops.approve_cli import main


def _keygen(tmp_path: Path) -> None:
    assert main(["keygen", "--private", str(tmp_path / "a.key"), "--public", str(tmp_path / "a.pub")]) == 0


def _verifier(tmp_path: Path) -> ApprovalVerifier:
    return ApprovalVerifier(
        scheme="ed25519", issuer="approver@example.org", public_key_pem=(tmp_path / "a.pub").read_bytes()
    )


def test_keygen_writes_a_private_key_with_mode_0600(tmp_path):
    _keygen(tmp_path)
    assert (tmp_path / "a.key").stat().st_mode & 0o777 == 0o600
    assert b"PRIVATE KEY" in (tmp_path / "a.key").read_bytes()
    assert b"PUBLIC KEY" in (tmp_path / "a.pub").read_bytes()


def test_keygen_refuses_to_overwrite(tmp_path):
    _keygen(tmp_path)
    assert main(["keygen", "--private", str(tmp_path / "a.key"), "--public", str(tmp_path / "b.pub")]) == 2


def test_sign_recomputes_the_digest_from_the_plan_and_the_server_accepts_it(tmp_path, capsys):
    _keygen(tmp_path)
    arguments = {"user_id": "200000000000000002"}
    (tmp_path / "args.json").write_text(json.dumps(arguments))
    assert (
        main(
            [
                "sign",
                "--private", str(tmp_path / "a.key"),
                "--issuer", "approver@example.org",
                "--origin", "https://idp.example.org",
                "--operation", "zitadel_deactivate_user",
                "--arguments-file", str(tmp_path / "args.json"),
                "--out", str(tmp_path / "approval.json"),
            ]
        )
        == 0
    )
    approval = json.loads((tmp_path / "approval.json").read_text())
    assert (tmp_path / "approval.json").stat().st_mode & 0o777 == 0o600
    assert approval["digest"] == canonical_digest("zitadel_deactivate_user", arguments)
    claims = _verifier(tmp_path).verify(
        "zitadel_deactivate_user", arguments, approval, origin="https://idp.example.org"
    )
    assert claims["iss"] == "approver@example.org"
    # The review note names the operation and digest, and no secret.
    err = capsys.readouterr().err
    assert "zitadel_deactivate_user" in err
    assert approval["digest"] in err


def test_a_plan_whose_digest_does_not_match_its_arguments_is_refused(tmp_path, capsys):
    """The malicious changed plan: the digest says one thing, the args another."""
    _keygen(tmp_path)
    reviewed = {"user_id": "200000000000000002"}
    changed = {"user_id": "200000000000000001"}
    (tmp_path / "changed.json").write_text(json.dumps(changed))
    code = main(
        [
            "sign",
            "--private", str(tmp_path / "a.key"),
            "--issuer", "approver@example.org",
            "--origin", "https://idp.example.org",
            "--operation", "zitadel_delete_user",
            "--arguments-file", str(tmp_path / "changed.json"),
            "--digest", canonical_digest("zitadel_delete_user", reviewed),
        ]
    )
    assert code == 2
    assert "does not match" in capsys.readouterr().err
    assert not (tmp_path / "approval.json").exists()


def test_the_signed_approval_does_not_authorise_a_changed_call(tmp_path):
    _keygen(tmp_path)
    reviewed = {"user_id": "200000000000000002"}
    (tmp_path / "args.json").write_text(json.dumps(reviewed))
    assert main(
        [
            "sign", "--private", str(tmp_path / "a.key"), "--issuer", "approver@example.org",
            "--origin", "https://idp.example.org", "--operation", "zitadel_delete_user",
            "--arguments-file", str(tmp_path / "args.json"), "--out", str(tmp_path / "approval.json"),
        ]
    ) == 0
    approval = json.loads((tmp_path / "approval.json").read_text())
    from zitadel_ops.approval import ApprovalError

    with pytest.raises(ApprovalError) as caught:
        _verifier(tmp_path).verify(
            "zitadel_delete_user", {"user_id": "200000000000000001"}, approval, origin="https://idp.example.org"
        )
    assert caught.value.code == "approval_mismatch"


def test_the_review_output_redacts_secret_arguments(tmp_path, capsys):
    _keygen(tmp_path)
    arguments = {"user_id": "1", "password": "hunter2-hunter2"}
    assert main(
        [
            "sign", "--private", str(tmp_path / "a.key"), "--issuer", "approver@example.org",
            "--origin", "https://idp.example.org", "--operation", "zitadel_update_human_profile",
            "--arguments", json.dumps(arguments), "--out", str(tmp_path / "approval.json"),
        ]
    ) == 0
    captured = capsys.readouterr()
    assert "hunter2" not in captured.err
    assert "hunter2" not in captured.out
    # But the digest binds it: the same approval cannot authorise another value.
    approval = json.loads((tmp_path / "approval.json").read_text())
    assert approval["digest"] == canonical_digest("zitadel_update_human_profile", arguments)


@pytest.mark.parametrize(
    "extra, needle",
    [
        (["--operation", "not_a_zitadel_op", "--arguments", "{}"], "operation"),
        (["--operation", "zitadel_delete_user", "--arguments", "[]"], "JSON object"),
        (["--operation", "zitadel_delete_user", "--arguments", '{"approval": {}}'], "approval"),
        (["--operation", "zitadel_delete_user", "--arguments", '{"dry_run": true}'], "dry_run"),
        (["--operation", "zitadel_delete_user", "--arguments", "not-json"], "JSON"),
        (["--operation", "zitadel_delete_user"], "arguments"),
    ],
)
def test_sign_refuses_bad_input(tmp_path, extra, needle, capsys):
    _keygen(tmp_path)
    code = main(
        [
            "sign", "--private", str(tmp_path / "a.key"), "--issuer", "approver@example.org",
            "--origin", "https://idp.example.org", *extra,
        ]
    )
    assert code == 2
    assert needle in capsys.readouterr().err


def test_sign_refuses_a_plaintext_origin(tmp_path, capsys):
    _keygen(tmp_path)
    code = main(
        [
            "sign", "--private", str(tmp_path / "a.key"), "--issuer", "approver@example.org",
            "--origin", "http://idp.example.org", "--operation", "zitadel_delete_user",
            "--arguments", '{"user_id": "1"}',
        ]
    )
    assert code == 2
    assert "https origin" in capsys.readouterr().err


def test_sign_refuses_an_rsa_private_key(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    path = tmp_path / "rsa.key"
    path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    path.chmod(0o600)
    assert main(
        [
            "sign", "--private", str(path), "--issuer", "a@b", "--origin", "https://x.example",
            "--operation", "zitadel_delete_user", "--arguments", '{"user_id": "1"}',
        ]
    ) == 2
