# Contributing to modeloath

Thanks for helping. modeloath is a security tool, so the bar for changes is: **every behaviour is tested, and every claim in the docs is true.**

## Set up

```bash
git clone https://github.com/pedroFurlaniQA/modeloath
cd modeloath
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev,sigstore]"
```

## Before you open a pull request

```bash
ruff check .          # lint (includes security rules)
ruff format .         # format
pytest                # 200+ tests, a few seconds
```

CI runs the same checks on Linux, Windows and macOS with Python 3.10 and 3.12, and on Linux with 3.14, plus end-to-end jobs that use the GitHub Action, the pytest gate and real Sigstore keyless signing.

Tests that need the network are skipped by default. Run them with:

```bash
MODELOATH_NETWORK_TESTS=1 pytest
```

## What a good change looks like

- **Tests first for detection logic.** A new check needs a test where it fires and a test where it stays quiet. For anything an attacker controls (manifest fields, file names, pickle bytes, safetensors headers), add the hostile case.
- **No new trust in unsigned data.** Everything the verifier relies on must come from the signed manifest or from the verifier's own arguments, never from the directory being checked.
- **Keep secrets out of argv.** Passphrases and tokens come from environment variables or files.
- **Update the docs together with the code.** If the change affects what modeloath protects against, update [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), including the "does NOT protect against" list.
- **Manifest format changes** bump `SCHEMA_VERSION` in `manifest.py` and keep older manifests verifying (see `test_schema_1_manifest_still_verifies`).
- Add a line under `Unreleased` in [CHANGELOG.md](CHANGELOG.md).

## README, translations and the demo

The README exists in eight languages (`README.md` and `README.<lang>.md`). The English one is authoritative. When you change it:

- Change commands, flags and terminal output in every translation too. [tests/test_readme.py](tests/test_readme.py) fails if any code block, heading count, in-page link or the logo and badges differ between languages.
- Can't write a language? Update English only and say so in the pull request; a native speaker can follow up.

The terminal recording in the README is not edited by hand. If the CLI output changes, record it again from live commands:

```bash
pip install -e ".[dev,demo]"
python scripts/record_demo.py     # writes docs/assets/demo.gif and demo.mp4
```

## Good first contributions

- Allowlist entries for safe callables used by real checkpoints (with the checkpoint format they come from).
- Content checks for more formats (for example OpenDocument macros, `.lnk` shortcuts, HTML smuggling), each with a test that builds the trick by hand.
- More secret patterns, with a test proving the value is never printed.
- Clearer messages in `check` and `verify` output.

A new check needs two tests: one where the trick is caught, and one where an ordinary file of the same kind stays quiet. False alarms on everyday files are bugs too.

## Reporting security issues

Do not open a public issue. See [SECURITY.md](SECURITY.md).
