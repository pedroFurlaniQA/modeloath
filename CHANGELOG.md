# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- **The project is now `modeloath`** (formerly `modelseal`): `pip install modeloath`, the `modeloath` command, `--modeloath-*` pytest options, `MODELOATH_KEY_PASSPHRASE` and `modeloath.manifest.json`. Nothing sealed before breaks: a directory that only has a `modelseal.manifest.json` is still found and verified, HMAC key fingerprints are unchanged, and `MODELSEAL_KEY_PASSPHRASE` is still read. A test checks a release sealed by the published modelseal 0.2.0.

### Added

- Project logo, and the README in seven more languages: Português, Español, Français, Deutsch, 简体中文, 日本語 and 한국어. Tests keep every translation's commands, links and headings in step with the English README.
- A terminal recording in the README, rendered from live commands by `scripts/record_demo.py` (optional extra: `pip install "modelseal[demo]"`).

### Fixed

- Keyless signatures record the certificate's identity (for GitHub Actions, the workflow URL users pass to `--cert-identity`) instead of the token's `sub` claim. Verification was already correct; only the displayed signer changes.

## [0.2.0] - 2026-12-06

### Added

- Keyless signing with Sigstore: `modelseal seal --sigstore` signs with an OIDC identity (a person, or a CI workflow) instead of a stored key; `verify`, `watch`, `ledger verify`, the pytest plugin and the GitHub Action accept `--cert-identity` / `--cert-oidc-issuer`. Optional extra: `pip install "modelseal[sigstore]"`.
- Per-tensor SHA-256 for safetensors files: `verify` names exactly the tensors that changed, including renamed, injected and removed tensors and edits to the header.
- Per-chunk SHA-256 for other large files, so `verify` reports which byte ranges changed.
- HMAC-SHA256 mode for sensitive files (`--sensitive`, `hmac-keygen`), so small, predictable files cannot be recovered from their digest.
- `modelseal watch`: verifies, then watches a directory while a command runs; a file changed and restored during the run still fails it. `--kill-on-change` stops the command.
- Pluggable signer and trust interfaces shared by manifests and the ledger.
- Lint (ruff, including security rules) and YAML validation of the CI workflow and the action in the test suite.

### Changed

- Renamed the project from `selo` to `modelseal`. The CLI, package, environment variables (`MODELSEAL_*`), pytest options (`--modelseal-*`) and manifest file name (`modelseal.manifest.json`) changed accordingly.
- Manifest schema 2. Schema 1 manifests still verify.

### Fixed

- The CI tampering job had invalid YAML and could never have run.

## [0.1.0]

### Added

- `seal`, `verify` and `scan`: SHA-256 per file, RFC 6962 Merkle root, Ed25519 signatures over canonical JSON.
- Static pickle scanner (PyTorch zip checkpoints and legacy pickles) and safetensors, GGUF and NumPy format checks.
- Signed exclusions, refusal of symlinks and junctions, path validation.
- pytest plugin that refuses to run tests on artifacts that fail verification and re-verifies after the run.
- Hash-chained ledger of signed run reports, with `--expect-head` to detect a removed tail.
- Composite GitHub Action.

[Unreleased]: https://github.com/pedroFurlaniQA/modelseal/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/pedroFurlaniQA/modelseal/releases/tag/v0.2.0
