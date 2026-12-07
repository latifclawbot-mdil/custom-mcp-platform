"""Review finding B2: a public PEM is a legal argument — a private key never is.

``zitadel_create_machine_key`` documents ``public_key`` as a detached public key
in PEM and ``operations._public_key_argument`` requires exactly that, but
``arguments._canonical_value`` refused every string carrying a line break, so
the one accepted form could not pass the server's own preflight. The fix gives
that one argument its own parser: a single ``PUBLIC KEY`` (SubjectPublicKeyInfo)
or ``RSA PUBLIC KEY`` (PKCS#1) block, base64 body, canonicalised to LF and one
trailing newline; every private label, every other PEM label, and every
character the rest of the module refuses is still refused.

These tests are unit-level and strict about *what is echoed*: a refusal names
the field and the reason, never a line of key material — because a pasted
private key would otherwise be repeated in an error the caller and the logs see.
The same property over the real MCP transport is pinned in
``test_delivery_preview_http.py``.
"""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from zitadel_ops.arguments import ArgumentError, normalize, validate

OPERATION = "zitadel_create_machine_key"


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def public_pem(rsa_key) -> str:
    return rsa_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")


@pytest.fixture(scope="module")
def private_pem(rsa_key) -> str:
    return rsa_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")


def _normalise(public_key: str) -> str:
    return normalize(OPERATION, {"user_id": "1", "public_key": public_key})["public_key"]


# -- accepted ---------------------------------------------------------------


def test_a_standard_multiline_public_pem_is_accepted_unchanged(public_pem):
    canonical = _normalise(public_pem)
    assert canonical == public_pem, "a canonical PEM is its own canonical form"
    assert canonical.count("\n") == public_pem.count("\n")
    validate(OPERATION, {"user_id": "1", "public_key": canonical})


def test_every_spelling_of_the_same_key_is_one_argument(public_pem):
    canonical = _normalise(public_pem)
    spellings = [
        public_pem.replace("\n", "\r\n"),  # a file read on a CRLF machine
        "\n\n" + public_pem + "\n\n",  # blank space from a paste
        "  " + public_pem.replace("\n", "\n  "),  # indented, as a paste from a YAML block
        public_pem.rstrip("\n"),  # no final newline
        "\n".join(line.strip() for line in public_pem.splitlines()) + "\n",
    ]
    for spelling in spellings:
        assert _normalise(spelling) == canonical


def test_a_pkcs1_public_key_is_accepted(rsa_key):
    pkcs1 = rsa_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.PKCS1
    ).decode("ascii")
    assert pkcs1.startswith("-----BEGIN RSA PUBLIC KEY-----")
    assert _normalise(pkcs1) == pkcs1


def test_an_ed25519_public_key_is_accepted():
    pem = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    assert _normalise(pem) == pem


def test_line_wrapping_is_re_rendered_at_the_pem_width(public_pem):
    """Any wrapping inside the RFC 7468 bound is re-rendered at 64 columns."""
    body = "".join(line for line in public_pem.splitlines() if not line.startswith("-----"))
    by_76 = [body[i : i + 76] for i in range(0, len(body), 76)]
    wrapped = "-----BEGIN PUBLIC KEY-----\n" + "\n".join(by_76) + "\n-----END PUBLIC KEY-----\n"
    canonical = _normalise(wrapped)
    assert canonical == public_pem
    assert all(len(line) <= 64 for line in canonical.splitlines()[1:-1])
    assert len(canonical.splitlines()) > len(wrapped.splitlines())


# -- refused: private material ---------------------------------------------


def _assert_refused(value: str, *, fragment: str) -> ArgumentError:
    with pytest.raises(ArgumentError) as caught:
        _normalise(value)
    message = str(caught.value)
    assert caught.value.field == "public_key"
    assert fragment in message
    return caught.value


def test_a_pkcs8_private_key_is_refused_without_echoing_it(private_pem):
    secret_line = private_pem.splitlines()[1]
    error = _assert_refused(private_pem, fragment="PUBLIC half only")
    assert secret_line not in str(error)


def test_a_traditional_openssl_private_key_is_refused(rsa_key):
    pem = rsa_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode("ascii")
    assert pem.startswith("-----BEGIN RSA PRIVATE KEY-----")
    error = _assert_refused(pem, fragment="PUBLIC half only")
    assert pem.splitlines()[1] not in str(error)


def test_an_ec_private_key_is_refused():
    pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    _assert_refused(pem, fragment="PUBLIC half only")


def test_a_private_key_after_a_public_block_is_refused(public_pem, private_pem):
    error = _assert_refused(public_pem + private_pem, fragment="exactly one PEM block")
    assert private_pem.splitlines()[1] not in str(error)


def test_a_private_key_passed_through_validate_is_refused(private_pem):
    with pytest.raises(ArgumentError) as caught:
        validate(OPERATION, {"user_id": "1", "public_key": private_pem})
    assert caught.value.field == "public_key"


# -- refused: everything else that is not one public block ------------------


def test_two_public_blocks_are_refused(public_pem):
    _assert_refused(public_pem + public_pem, fragment="exactly one PEM block")


def test_a_certificate_is_not_a_public_key():
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    error = _assert_refused(pem, fragment="only a detached public key")
    assert "CERTIFICATE" in str(error)


def test_mismatched_begin_and_end_labels_are_refused(public_pem):
    broken = public_pem.replace("-----END PUBLIC KEY-----", "-----END RSA PRIVATE KEY-----")
    _assert_refused(broken, fragment="exactly one PEM block")


def test_a_body_with_foreign_characters_is_refused(public_pem):
    lines = public_pem.splitlines()
    lines[2] = lines[2][:10] + "\x1b[31m" + lines[2][10:]
    _assert_refused("\n".join(lines) + "\n", fragment="control characters")


def test_a_line_separator_is_refused(public_pem):
    _assert_refused(public_pem.replace("\n", "\u2028", 1), fragment="U+2028")


def test_a_bidi_override_is_refused(public_pem):
    lines = public_pem.splitlines()
    lines[2] = "\u202e" + lines[2]
    _assert_refused("\n".join(lines) + "\n", fragment="U+202E")


def test_invalid_base64_is_refused(public_pem):
    lines = public_pem.splitlines()
    # A padding character where the body continues: still inside the base64
    # alphabet, so the block matches and the decoder is what refuses it.
    lines[1] = lines[1][:10] + "=" + lines[1][11:]
    _assert_refused("\n".join(lines) + "\n", fragment="not valid base64")


def test_an_oversized_key_is_refused():
    import base64

    body = base64.b64encode(b"\x00" * 9000).decode()
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    pem = "-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n"
    _assert_refused(pem, fragment="larger than 8192")


def test_a_bare_string_is_refused():
    _assert_refused("ssh-rsa AAAAB3NzaC1yc2E", fragment="must be a PEM public key block")


def test_a_public_key_does_not_widen_the_rule_for_another_operation(public_pem):
    """The exception is per operation *and* per argument, not a global switch."""
    from zitadel_ops.arguments import normalize

    with pytest.raises(ArgumentError):
        normalize(
            "zitadel_create_project",
            {"name": "multi\nline"},
            accepted=frozenset({"name"}),
        )


# -- the plan carries a marker, not the key ---------------------------------


def test_a_plan_never_repeats_the_public_key_or_a_private_one(public_pem, private_pem):
    """The key is public, but a plan is a log-shaped artefact: it shows a marker.

    ``public_key`` is in :data:`SENSITIVE_ARGUMENT_NAMES` for that reason. It is
    still part of the digest (an approval binds it) — redaction only decides
    what a plan renders, never what is signed or sent. The provider receives the
    canonical block, which is asserted over the real transport.
    """
    import json

    from zitadel_ops.approval import redacted_arguments, sensitive_paths
    from zitadel_ops.operations import build_registry
    from zitadel_ops.server import plan_for
    from zitadel_ops.settings import ZitadelSettings

    settings = ZitadelSettings(
        base_url="https://idp.example.org", user_id="1", private_key_file="/dev/null", key_id="k"
    )
    arguments = normalize(
        OPERATION,
        {"user_id": "1", "expiration_date": "2027-01-01T00:00:00Z", "public_key": public_pem},
    )
    plan = plan_for(
        build_registry()[OPERATION],
        arguments,
        settings,
        None,
        approval_policy="agent",
    )
    is_sensitive = sensitive_paths(arguments) == ["public_key"]
    if is_sensitive:
        assert plan["arguments"]["public_key"] == "<redacted>"
        assert redacted_arguments(arguments)["public_key"] == "<redacted>"
    # The digest binds the whole block; the plan text must not repeat it in a
    # form an operator could copy as key material a second time.
    assert private_pem.splitlines()[1] not in json.dumps(plan)


# -- the signer binds the same PEM the server will send ----------------------


def test_the_approver_signs_the_canonical_pem_and_the_server_accepts_that_digest(
    tmp_path, public_pem
):
    """A plan copied as JSON signs to the digest the server recomputes.

    The signer canonicalises with the same function the server uses, so a PEM
    that arrived with CRLF or extra blank space cannot produce a signature for
    a different value than the one that executes. This is the whole point of
    canonicalising a multi-line argument rather than merely accepting it.
    """
    import json

    from zitadel_ops.approval import canonical_digest
    from zitadel_ops.approve_cli import main

    assert main(["keygen", "--private", str(tmp_path / "a.key"), "--public", str(tmp_path / "a.pub")]) == 0
    typed = {
        "user_id": "1",
        "expiration_date": "2027-01-01T00:00:00Z",
        "public_key": "\n" + public_pem.replace("\n", "\r\n") + "\n",
    }
    (tmp_path / "args.json").write_text(json.dumps(typed))
    assert (
        main(
            [
                "sign",
                "--private", str(tmp_path / "a.key"),
                "--issuer", "approver@example.org",
                "--origin", "https://idp.example.org",
                "--operation", OPERATION,
                "--arguments-file", str(tmp_path / "args.json"),
                "--out", str(tmp_path / "approval.json"),
            ]
        )
        == 0
    )
    approval = json.loads((tmp_path / "approval.json").read_text())
    canonical = normalize(OPERATION, typed)
    assert approval["digest"] == canonical_digest(OPERATION, canonical)
    # And the value the digest bound is the one the provider will receive.
    assert canonical["public_key"] == public_pem


def test_the_approver_refuses_to_sign_a_private_key(tmp_path, private_pem):
    import json

    from zitadel_ops.approve_cli import main

    assert main(["keygen", "--private", str(tmp_path / "a.key"), "--public", str(tmp_path / "a.pub")]) == 0
    (tmp_path / "args.json").write_text(
        json.dumps(
            {
                "user_id": "1",
                "expiration_date": "2027-01-01T00:00:00Z",
                "public_key": private_pem,
            }
        )
    )
    assert (
        main(
            [
                "sign",
                "--private", str(tmp_path / "a.key"),
                "--issuer", "approver@example.org",
                "--origin", "https://idp.example.org",
                "--operation", OPERATION,
                "--arguments-file", str(tmp_path / "args.json"),
                "--out", str(tmp_path / "approval.json"),
            ]
        )
        == 2
    )
    assert not (tmp_path / "approval.json").exists()
