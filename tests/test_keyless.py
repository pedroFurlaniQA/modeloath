"""Sigstore keyless signing.

Real keyless signing needs an OIDC login and Sigstore's public services, so
these tests swap in a *fake* Sigstore: a local "certificate authority" key
signs (identity, issuer, payload), and the fake verifier enforces the same
two rules as the real one: the signature must be valid, and the identity in
the certificate must be the one the verifier expects. That exercises all of
modelseal's plumbing. The real Sigstore round trip runs in CI (keyless job), and
test_real_verifier_rejects_bogus_bundle talks to the real trust root when
MODELSEAL_NETWORK_TESTS=1.
"""

import base64
import json
import os
import sys

import pytest

from modelseal import cli, keyless
from modelseal.attest import append_to_ledger, verify_ledger
from modelseal.keyless import (
    GITHUB_ACTIONS_ISSUER,
    KeylessError,
    SigstoreSigner,
    SigstoreTrust,
    obtain_identity_token,
)
from modelseal.manifest import seal_directory
from modelseal.signing import generate_private_key
from modelseal.verify import verify_directory

WORKFLOW = "https://github.com/acme/models/.github/workflows/release.yml@refs/heads/main"
_CA = generate_private_key()


def _statement(identity: str, issuer: str, payload: bytes) -> bytes:
    return json.dumps([identity, issuer]).encode() + b"\n" + payload


def fake_sign(identity=WORKFLOW, issuer=GITHUB_ACTIONS_ISSUER):
    def sign(payload: bytes):
        signature = _CA.sign(_statement(identity, issuer, payload))
        bundle = {"cert": {"identity": identity, "issuer": issuer}, "signature": base64.b64encode(signature).decode()}
        return bundle, identity, issuer

    return sign


def fake_verify(payload: bytes, bundle: dict, identity: str, issuer: str) -> None:
    cert = bundle["cert"]
    _CA.public_key().verify(base64.b64decode(bundle["signature"]), _statement(cert["identity"], cert["issuer"], payload))
    if cert["issuer"] != issuer:
        raise ValueError(f"certificate issuer {cert['issuer']} is not {issuer}")
    if cert["identity"] != identity:
        raise ValueError(f"certificate identity {cert['identity']} is not {identity}")


def signer(**kw):
    return SigstoreSigner(sign_function=fake_sign(**kw))


def trust(identity=WORKFLOW, issuer=GITHUB_ACTIONS_ISSUER):
    return SigstoreTrust(identity, issuer, verify_function=fake_verify)


# -- library ------------------------------------------------------------------


def test_keyless_seal_then_verify(model_dir):
    envelope = seal_directory(model_dir, signer())
    block = envelope["signature"]
    assert block["algorithm"] == "sigstore" and block["identity"] == WORKFLOW
    report = verify_directory(model_dir, envelope, trust())
    assert report.ok
    assert report.signer_key_id == f"{WORKFLOW} via {GITHUB_ACTIONS_ISSUER}"


def test_other_identity_is_rejected(model_dir):
    envelope = seal_directory(model_dir, signer(identity="mallory@example.com"))
    report = verify_directory(model_dir, envelope, trust())
    assert not report.signature_valid
    assert "identity" in report.signature_error


def test_other_issuer_is_rejected(model_dir):
    envelope = seal_directory(model_dir, signer(issuer="https://evil.example"))
    assert not verify_directory(model_dir, envelope, trust()).signature_valid


def test_edited_manifest_breaks_keyless_signature(model_dir):
    envelope = seal_directory(model_dir, signer())
    envelope["manifest"]["exclude"] = ["*"]
    report = verify_directory(model_dir, envelope, trust())
    assert not report.signature_valid
    assert report.signature_error.startswith("Sigstore verification failed")


def test_tampered_file_fails_integrity_not_signature(model_dir):
    envelope = seal_directory(model_dir, signer())
    (model_dir / "model" / "config.json").write_text('{"tampered": true}')
    report = verify_directory(model_dir, envelope, trust())
    assert report.signature_valid and report.modified == ["model/config.json"]


def test_identity_claim_in_block_is_not_trusted(model_dir):
    """Rewriting the informational identity field gains nothing: the certificate decides."""
    envelope = seal_directory(model_dir, signer(identity="mallory@example.com"))
    envelope["signature"]["identity"] = WORKFLOW
    assert not verify_directory(model_dir, envelope, trust()).signature_valid


def test_ed25519_manifest_against_keyless_policy(model_dir, private_key):
    envelope = seal_directory(model_dir, private_key)
    report = verify_directory(model_dir, envelope, trust())
    assert not report.signature_valid
    assert "Sigstore signature" in report.signature_error


def test_keyless_manifest_against_public_key(model_dir, private_key):
    envelope = seal_directory(model_dir, signer())
    report = verify_directory(model_dir, envelope, private_key.public_key())
    assert not report.signature_valid
    assert "unsupported signature algorithm" in report.signature_error


def test_missing_bundle(model_dir):
    envelope = seal_directory(model_dir, signer())
    del envelope["signature"]["bundle"]
    assert verify_directory(model_dir, envelope, trust()).signature_error == "Sigstore bundle is missing"


def test_trust_needs_identity_and_issuer():
    with pytest.raises(KeylessError):
        SigstoreTrust("", GITHUB_ACTIONS_ISSUER)
    with pytest.raises(KeylessError):
        SigstoreTrust(WORKFLOW, "")


def test_ledger_signed_keylessly(tmp_path):
    ledger = tmp_path / "runs.jsonl"
    append_to_ledger(ledger, {"status": "completed"}, signer())
    append_to_ledger(ledger, {"status": "completed"}, signer())
    assert verify_ledger(ledger, trust()).ok
    assert not verify_ledger(ledger, trust(identity="someone@else.com")).ok


def test_missing_extra_gives_install_hint(monkeypatch):
    monkeypatch.setitem(sys.modules, "sigstore", None)
    with pytest.raises(KeylessError, match=r"modelseal\[sigstore\]"):
        obtain_identity_token()
    result = SigstoreTrust(WORKFLOW, GITHUB_ACTIONS_ISSUER).check({"algorithm": "sigstore", "bundle": {}}, {})
    assert "modelseal[sigstore]" in result


def test_no_token_without_browser(monkeypatch):
    pytest.importorskip("sigstore")
    monkeypatch.delenv(keyless.IDENTITY_TOKEN_ENV, raising=False)
    monkeypatch.setattr("sigstore.oidc.detect_credential", lambda *a, **k: None)
    with pytest.raises(KeylessError, match="no identity token"):
        obtain_identity_token(interactive=False)


@pytest.mark.skipif(os.environ.get("MODELSEAL_NETWORK_TESTS") != "1", reason="needs network (MODELSEAL_NETWORK_TESTS=1)")
def test_real_verifier_rejects_bogus_bundle():
    pytest.importorskip("sigstore")
    block = {"algorithm": "sigstore", "bundle": {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json"}}
    error = SigstoreTrust(WORKFLOW, GITHUB_ACTIONS_ISSUER).check(block, {"a": 1})
    assert error and error.startswith("Sigstore verification failed")


# -- CLI ----------------------------------------------------------------------


@pytest.fixture
def fake_sigstore(monkeypatch):
    """Route the CLI's Sigstore calls to the fake CA."""

    class Token:
        identity = WORKFLOW

    monkeypatch.setattr(cli, "obtain_identity_token", lambda **kw: Token())
    monkeypatch.setattr(cli, "SigstoreSigner", lambda token, staging=False: signer())
    monkeypatch.setattr(cli, "SigstoreTrust", lambda identity, issuer, staging=False, offline=False: trust(identity, issuer))


def test_cli_keyless_seal_and_verify(model_dir, fake_sigstore, capsys):
    assert cli.main(["seal", str(model_dir), "--sigstore"]) == cli.EXIT_OK
    out = capsys.readouterr()
    assert "Sigstore keyless" in out.out and "PUBLIC" in out.err
    args = ["verify", str(model_dir), "--cert-identity", WORKFLOW, "--cert-oidc-issuer", GITHUB_ACTIONS_ISSUER]
    assert cli.main(args) == cli.EXIT_OK
    assert cli.main(args[:3] + ["someone@else.com"] + args[4:]) == cli.EXIT_AUTHENTICITY
    (model_dir / "model" / "config.json").write_text("{}")
    assert cli.main(args) == cli.EXIT_INTEGRITY


@pytest.mark.parametrize(
    "argv",
    [
        ["seal", "{d}"],  # no signer
        ["seal", "{d}", "--key", "k.key", "--sigstore"],  # two signers
        ["verify", "{d}"],  # no trust
        ["verify", "{d}", "--cert-identity", WORKFLOW],  # issuer missing
        ["verify", "{d}", "--pubkey", "k.pub", "--cert-identity", WORKFLOW, "--cert-oidc-issuer", GITHUB_ACTIONS_ISSUER],  # both
    ],
)
def test_cli_signer_and_trust_are_exclusive(model_dir, argv, capsys):
    assert cli.main([a.format(d=model_dir) for a in argv]) == cli.EXIT_USAGE
    assert "error:" in capsys.readouterr().err


def test_cli_keyless_watch_refuses_untrusted_identity(model_dir, fake_sigstore):
    cli.main(["seal", str(model_dir), "--sigstore"])
    code = cli.main(
        ["watch", str(model_dir), "--cert-identity", "x@y.z", "--cert-oidc-issuer", GITHUB_ACTIONS_ISSUER, "--duration", "0.1"]
    )
    assert code == cli.EXIT_AUTHENTICITY


# -- pytest plugin ------------------------------------------------------------


def test_plugin_needs_both_identity_and_issuer(pytester, model_dir):
    pytester.makepyfile("def test_ok():\n    pass\n")
    result = pytester.runpytest("--modelseal-verify", str(model_dir), "--modelseal-cert-identity", WORKFLOW)
    assert result.ret != 0
    result.stderr.fnmatch_lines(["*--modelseal-cert-identity and --modelseal-cert-oidc-issuer*"])


def _cert_with_san(*names):
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(minutes=10))
    )
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(list(names)), critical=False)
    return builder.sign(key, hashes.SHA256())


def test_certificate_identity_is_the_workflow_url():
    from cryptography import x509

    from modelseal.keyless import certificate_identity

    assert certificate_identity(_cert_with_san(x509.UniformResourceIdentifier(WORKFLOW))) == WORKFLOW
    assert certificate_identity(_cert_with_san(x509.RFC822Name("ml-lead@example.com"))) == "ml-lead@example.com"
    assert certificate_identity(_cert_with_san()) is None
