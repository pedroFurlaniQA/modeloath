# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.4.0] - 2026-12-07

modeloath now answers two questions about files you did not make: is it safe, and is it the one that was approved? Anyone can use it, not only ML teams: developers, QA, vibe coders, and anyone receiving files from outside.

### Added

- `modeloath check PATH`: one plain-language verdict for a file or a folder: DANGER / CAREFUL / OK per file, the seal's status (verified, broken, present but not checked, or absent), and DO NOT USE / LOOK FIRST / NO KNOWN PROBLEMS. Plain ASCII output, `--json`, and `--strict` to fail on CAREFUL items too.
- Content checks for any file, all static: programs disguised as documents (validated magic numbers), double extensions, right-to-left override names; zip and tar entries that escape the folder, links, zip bombs, duplicate entries and hidden programs; Office macros; PDF JavaScript and launch actions; Keras `Lambda` layers and custom modules; ONNX external data outside the model folder.
- Secret detection (AWS, GitHub, OpenAI, Anthropic, Google, Hugging Face, Slack, Stripe, private keys) and personal data (payment cards with Luhn, CPFs with check digits). Values are never printed or written to the manifest.
- Compressed pickles (zlib, gzip, bz2, xz: joblib's formats) are decompressed in bounded pieces and scanned.
- Header-less protocol 0/1 pickles are found by parsing, whatever the file is called.

### Security

These close ways to get a payload past the scanner or to mislead a reader. Each has a regression test.

- The pickle scanner simulates the pickle stack, so `STACK_GLOBAL` can no longer be pointed at decoy strings; a callable whose name is computed while loading is dangerous; `__dunder__` attribute chains are dangerous.
- Imports found before a broken byte are reported (a loader runs them before it fails); a second, header-less pickle after the first is scanned.
- No more size cap that left large pickles unscanned: streams are walked with bounded memory, and a stream past the scan limits is reported as dangerous instead of skipped. Compressions modeloath cannot open are dangerous.
- The signer shown by `verify`, `check`, run reports and the pytest plugin is the trusted key or identity the signature was checked against, never the name written in the manifest.
- Only the manifest in use is excluded from hashing: a payload named `modelseal.manifest.json`, or `modeloath.manifest.json` when another manifest is used, is reported.
- File and archive entry names are printed with terminal control and right-to-left characters escaped.
- Windows junctions are detected on Python 3.10 and 3.11 too.
- A small file can no longer hold the scanner for minutes: decompression stops at 2 GiB, a pickle at 5 million opcodes or 10 seconds, and hitting a limit makes the file dangerous.
- Gadgets that load another pickle or run code indirectly (`pandas.read_pickle`, `joblib.load`, `numpy.load`, `logging.config`, `numpy.distutils`, `numpy.f2py`, `torch.utils.cpp_extension`, `yaml`, ...) are dangerous, so `seal` refuses them.
- `verify` and `check` name the files on disk that the seal's exclude patterns leave out.
- The GitHub Action passes inputs as `--opt=value` and the directory after `--`.

### Fixed

- A safetensors header nested thousands of levels deep, a tensor named `<header>`, a truncated `.npy` header or an unreadable file no longer crash `scan` or `verify`; one odd file never stops a scan of many.
- `.npy` object arrays are found in any header spelling and in nested structured dtypes.
- Ordinary numpy and joblib pickles no longer warn about `_frombuffer` and `NumpyArrayWrapper`; joblib files with embedded arrays say exactly what could not be checked.
- Executable magic numbers are only trusted when the header fields after them make sense, so tensor data that starts with the same four bytes is not called a program.

## [0.3.0] - 2026-12-07

### Changed

- **The project is now `modeloath`** (formerly `modelseal`): `pip install modeloath`, the `modeloath` command, `--modeloath-*` pytest options, `MODELOATH_KEY_PASSPHRASE` and `modeloath.manifest.json`. Nothing sealed before breaks: a directory that only has a `modelseal.manifest.json` is still found and verified, HMAC key fingerprints are unchanged, and `MODELSEAL_KEY_PASSPHRASE` is still read. A test checks a release sealed by the published modelseal 0.2.0.

### Added

- Project logo, and the README in seven more languages: Português, Español, Français, Deutsch, 简体中文, 日本語 and 한국어. Tests keep every translation's commands, links and headings in step with the English README.
- A terminal recording in the README, rendered from live commands by `scripts/record_demo.py` (optional extra: `pip install "modeloath[demo]"`).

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

[Unreleased]: https://github.com/pedroFurlaniQA/modeloath/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/pedroFurlaniQA/modeloath/releases/tag/v0.4.0
[0.3.0]: https://github.com/pedroFurlaniQA/modeloath/releases/tag/v0.3.0
[0.2.0]: https://github.com/pedroFurlaniQA/modeloath/releases/tag/v0.2.0
