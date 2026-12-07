# Contributing to modelseal

Thanks for helping. modelseal is a security tool, so the bar for changes is: **every behaviour is tested, and every claim in the docs is true.**

## Set up

```bash
git clone https://github.com/pedroFurlaniQA/modelseal
cd modelseal
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev,sigstore]"
```

## Before you open a pull request

```bash
ruff check .          # lint (includes security rules)
ruff format .         # format
pytest                # 190+ tests, a few seconds
```

CI runs the same checks on Linux, Windows and macOS with Python 3.10 and 3.12, plus end-to-end jobs that use the GitHub Action, the pytest gate and real Sigstore keyless signing.

Tests that need the network are skipped by default. Run them with:

```bash
MODELSEAL_NETWORK_TESTS=1 pytest
```

## What a good change looks like

- **Tests first for detection logic.** A new check needs a test where it fires and a test where it stays quiet. For anything an attacker controls (manifest fields, file names, pickle bytes, safetensors headers), add the hostile case.
- **No new trust in unsigned data.** Everything the verifier relies on must come from the signed manifest or from the verifier's own arguments, never from the directory being checked.
- **Keep secrets out of argv.** Passphrases and tokens come from environment variables or files.
- **Update the docs together with the code.** If the change affects what modelseal protects against, update [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), including the "does NOT protect against" list.
- **Manifest format changes** bump `SCHEMA_VERSION` in `manifest.py` and keep older manifests verifying (see `test_schema_1_manifest_still_verifies`).
- Add a line under `Unreleased` in [CHANGELOG.md](CHANGELOG.md).

## Good first contributions

- Allowlist entries for safe callables used by real checkpoints (with the checkpoint format they come from).
- Format checks for more model formats (ONNX, Keras `.h5`).
- Clearer messages in `verify` output.

## Reporting security issues

Do not open a public issue. See [SECURITY.md](SECURITY.md).
