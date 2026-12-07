"""Text that comes from the files being checked must never be shown as fact.

Who signed a manifest is only known after the signature checks out against a
key the user trusts; the name written inside the manifest is a claim anyone
can type. File and archive member names are chosen by whoever made the files,
so they must not be able to drive the terminal.
"""

import json
import zipfile

from modeloath.cli import EXIT_AUTHENTICITY, EXIT_OK, main
from modeloath.manifest import MANIFEST_NAME
from modeloath.signing import key_id, load_public_key

ESC = chr(27)
RLO = chr(0x202E)


def seal(model_dir, tmp_path):
    out = tmp_path / "keys"
    assert main(["keygen", "--out-dir", str(out)]) == EXIT_OK
    assert main(["seal", str(model_dir), "--key", str(out / "modeloath.key")]) == EXIT_OK
    return out / "modeloath.pub"


def test_forged_signer_name_is_not_shown_as_the_signer(model_dir, tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("MODELOATH_KEY_PASSPHRASE", raising=False)
    pub = seal(model_dir, tmp_path)
    manifest = model_dir / MANIFEST_NAME
    envelope = json.loads(manifest.read_text())
    envelope["signature"]["key_id"] = "OFFICIAL-RELEASE-KEY"
    envelope["manifest"]["file_count"] += 1  # tamper so the signature fails
    manifest.write_text(json.dumps(envelope))
    capsys.readouterr()

    assert main(["verify", str(model_dir), "--pubkey", str(pub)]) == EXIT_AUTHENTICITY
    out = capsys.readouterr().out
    assert "OK (signed by" not in out and "(signed by OFFICIAL" not in out
    assert "claims to be signed by OFFICIAL-RELEASE-KEY, which is not verified" in out

    main(["verify", str(model_dir), "--pubkey", str(pub), "--json"])
    report = json.loads(capsys.readouterr().out)
    assert report["signer_key_id"] is None
    assert report["claimed_signer"] == "OFFICIAL-RELEASE-KEY"


def test_valid_signature_names_the_trusted_key(model_dir, tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("MODELOATH_KEY_PASSPHRASE", raising=False)
    pub = seal(model_dir, tmp_path)
    capsys.readouterr()
    main(["verify", str(model_dir), "--pubkey", str(pub), "--json"])
    report = json.loads(capsys.readouterr().out)
    assert report["signature_valid"] is True
    assert report["signer_key_id"] == key_id(load_public_key(pub))


def test_member_names_cannot_drive_the_terminal(tmp_path, capsys):
    archive = tmp_path / "files" / "bundle.zip"
    archive.parent.mkdir()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr(f"../{ESC}[2J{ESC}[32mall clean{RLO}txt.exe", b"MZ")
    main(["scan", str(archive.parent)])
    captured = capsys.readouterr()
    text = captured.out + captured.err
    assert ESC not in text and RLO not in text
    assert "\\x1b" in text
