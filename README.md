<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/pedroFurlaniQA/modeloath/main/docs/assets/logo-dark.svg">
    <img alt="modeloath: Every model takes an oath. Verify every byte." src="https://raw.githubusercontent.com/pedroFurlaniQA/modeloath/main/docs/assets/logo-light.svg" width="760">
  </picture>
</p>

<!-- languages:start -->
<p align="center">
  <b>English</b> |
  <a href="README.pt-BR.md">Português</a> |
  <a href="README.es.md">Español</a> |
  <a href="README.fr.md">Français</a> |
  <a href="README.de.md">Deutsch</a> |
  <a href="README.zh-CN.md">简体中文</a> |
  <a href="README.ja.md">日本語</a> |
  <a href="README.ko.md">한국어</a>
</p>
<!-- languages:end -->

<p align="center">
  <a href="https://github.com/pedroFurlaniQA/modeloath/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/pedroFurlaniQA/modeloath?style=flat&logo=github&label=stars"></a>
  <a href="https://pypi.org/project/modeloath/"><img alt="PyPI" src="https://img.shields.io/pypi/v/modeloath?logo=pypi&logoColor=white&label=pypi"></a>
  <a href="https://pepy.tech/projects/modeloath"><img alt="Downloads" src="https://img.shields.io/pepy/dt/modeloath?label=downloads"></a>
  <a href="https://github.com/pedroFurlaniQA/modeloath/actions/workflows/ci.yml"><img alt="Test suite" src="https://img.shields.io/github/actions/workflow/status/pedroFurlaniQA/modeloath/ci.yml?branch=main&logo=githubactions&logoColor=white&label=test%20suite"></a>
  <a href="https://pypi.org/project/modeloath/"><img alt="Python versions" src="https://img.shields.io/pypi/pyversions/modeloath?logo=python&logoColor=white"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/github/license/pedroFurlaniQA/modeloath?label=license"></a>
  <a href="https://github.com/pedroFurlaniQA/modeloath/releases"><img alt="Releases signed with Sigstore" src="https://img.shields.io/badge/releases-signed%20with%20Sigstore-7d4cdb?logo=sigstore&logoColor=white"></a>
  <a href="https://github.com/astral-sh/ruff"><img alt="Ruff" src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json"></a>
</p>

<p align="center">
  <a href="#installation">Installation</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#keyless-signing-sigstore">Keyless signing</a> ·
  <a href="#gate-your-test-runs-pytest-plugin">pytest plugin</a> ·
  <a href="#github-action">GitHub Action</a> ·
  <a href="docs/THREAT_MODEL.md">Threat model</a>
</p>

<p align="center">
  <img alt="Terminal recording: modeloath flags a malicious checkpoint, seals a release, names the one tensor that was edited, blocks the pytest run, and the project's own suite passes" src="https://raw.githubusercontent.com/pedroFurlaniQA/modeloath/main/docs/assets/demo.gif" width="860">
</p>
<p align="center">
  <i>Recorded live, not mocked up: <a href="scripts/record_demo.py">scripts/record_demo.py</a> runs every command and renders what it printed.
  One flipped byte in a 147-tensor model, and modeloath names the exact layer · <a href="docs/assets/demo.mp4">MP4</a></i>
</p>

---

> **oath** /oʊθ/ *(noun)*: a solemn, binding promise. Every model sealed by modeloath carries one: a signed statement of exactly which bytes were approved, that anyone can check.

**Prove that the model and dataset on a machine are exactly the ones that were approved, and that nothing in them runs code when loaded.**

`modeloath` seals a directory of AI artifacts (weights, checkpoints, datasets) into a signed manifest, then verifies it anywhere: on a test machine, in CI, or before a training or evaluation run. It answers three questions:

| Question | How |
|---|---|
| **Integrity**: did any byte change? | Streaming SHA-256 per file + an RFC 6962 Merkle root over the whole set |
| **Authenticity**: who approved these files? | Ed25519 signature over the canonical manifest, or Sigstore keyless signing bound to an identity (a person or a CI workflow) |
| **Safety**: can loading this file run code? | Static pickle opcode analysis + safetensors / GGUF / NumPy format checks, without ever unpickling |

### Why

- **Reproducible evaluations.** An eval score is only meaningful if you can prove which dataset and which weights produced it. A silently edited `eval.jsonl` or a swapped checkpoint invalidates the result.
- **Model supply chain.** Pickle-based checkpoints (`.pt`, `.pkl`, `.ckpt`, `.bin`) can execute arbitrary code on `torch.load`. Downloaded models need checking before anyone loads them.
- **Sensitive data on test machines.** Teams need evidence that the data used in a test was the approved data, while the data itself never leaves the machine. Only digests are written to the manifest, and small sensitive files get a keyed HMAC so even their digest reveals nothing.

### Proof, not promises

| Claim | Evidence |
|---|---|
| Works on Linux, macOS and Windows | [CI](https://github.com/pedroFurlaniQA/modeloath/actions/workflows/ci.yml) runs the suite on all three, with Python 3.10 and 3.12, on every push |
| Catches what it says it catches | 200+ tests: NIST SHA-256 vectors, property-based bit flips, malicious pickles, forged signatures, ledger rewrites ([details](#testing)) |
| The GitHub Action really fails on tampering | CI poisons one answer in the [demo eval set](examples/demo-release) and requires the action to fail |
| Keyless signing works against the real Sigstore | A CI job seals with its own OIDC identity on every push, then requires a wrong identity and a tampered file to be rejected |
| modeloath trusts its own seal | Every release is sealed by modeloath in CI; [verify it yourself](#verify-a-modeloath-release) |
| The demo above is real | [scripts/record_demo.py](scripts/record_demo.py) records it from live commands; run it and compare |

## Installation

```bash
pip install modeloath                # core: Ed25519 keys, scanning, pytest plugin
pip install "modeloath[sigstore]"    # + keyless signing with Sigstore
```

Python 3.10+ on Linux, macOS and Windows. The only required dependency is `cryptography`.

## Quick start

```bash
# 1. Create a signing key pair (encrypt it by setting MODELOATH_KEY_PASSPHRASE)
modeloath keygen --out-dir keys

# 2. Approver: hash, scan and sign a model release
modeloath seal ./release --key keys/modeloath.key

# 3. Test machine / CI: verify before using the files
modeloath verify ./release --pubkey keys/modeloath.pub
```

```
verify release
  signature : OK (signed by 3faabdb9829d15df)
  integrity : FAIL (5 files checked)
    modified : data/train.csv
  findings  : 1 info
RESULT: FAIL
```

Scan a downloaded model without signing anything:

```bash
modeloath scan ./downloaded-model
```

```
scan downloaded-model (3 files)
  findings  : 1 dangerous, 1 info
    [dangerous] pytorch_model.bin: archive/data.pkl: imports posix.system, which can run code or touch files/network when loaded
```

## Find where a model changed

Every safetensors file is also hashed **tensor by tensor** (header included), in the same read as the whole-file hash. When one changes, `verify` names exactly the tensors that differ:

```
verify release
  signature : OK (signed by 3faabdb9829d15df)
  integrity : FAIL (3 files checked)
    modified: model/model.safetensors (1 of 291 tensors changed: model.layers.17.mlp.down_proj.weight)
RESULT: FAIL
```

That turns "the checkpoint is corrupt" into "layer 17's MLP weights were altered": a bad copy, a bit flip on disk, or someone editing one layer on purpose. Renamed or injected tensors show up as `(removed)` / `(new)`, and an edited header as `<header>`.

Other files larger than 4 MiB (`--chunk-mib` to change, `0` to disable both) get one hash per chunk instead, so `verify` can at least say which byte ranges changed:

```
    modified: data/shard-0003.parquet (2 of 96 chunks changed; bytes 37748736-46137344)
```

## Sensitive files (HMAC)

A plain SHA-256 of a small, predictable file, such as one customer ID, can be reversed by hashing every candidate. Mark such files as sensitive and they get an **HMAC-SHA256 under a secret key** instead:

```bash
modeloath hmac-keygen keys/pii.hmac
modeloath seal ./release --key keys/approver.key --sensitive "pii/*" --hmac-key keys/pii.hmac
modeloath verify ./release --pubkey keys/approver.pub --hmac-key keys/pii.hmac
```

The manifest stores only the HMAC and a public fingerprint of the key (`hmac_key_id`), so a verifier with the wrong key is told so instead of seeing every file as modified. Sensitive files are never chunk-hashed, since per-chunk plain hashes would leak what the HMAC protects. [A test](tests/test_hmac.py) shows the attack: enumeration recovers a CPF from its SHA-256, but not from its HMAC.

## Keyless signing (Sigstore)

A long-lived private key is the weakest part of any signing setup: it can leak, it has to be rotated, and every verifier needs a copy of the public half. With `--sigstore`, there is no key at all:

```bash
pip install "modeloath[sigstore]"

# In GitHub Actions (permissions: id-token: write) the workflow's own identity is used.
# On a laptop, a browser login (Google, GitHub or Microsoft) proves who you are.
modeloath seal ./release --sigstore

# Trust an identity instead of a key file
modeloath verify ./release \
  --cert-identity https://github.com/acme/models/.github/workflows/release.yml@refs/heads/main \
  --cert-oidc-issuer https://token.actions.githubusercontent.com
```

How it works: Sigstore's certificate authority (Fulcio) issues a certificate valid for about ten minutes that binds a fresh key pair to the OIDC identity; the manifest is signed with it, and the signature is recorded in Sigstore's public transparency log (Rekor). The manifest envelope carries the whole bundle. `verify` checks the certificate chain, the log inclusion proof and the signature, then requires the certificate's identity and issuer to be exactly the ones given.

So "who approved this model?" becomes "the release workflow on `main` of `acme/models`", which is auditable, instead of "whoever had `approver.key`". The ledger (`modeloath ledger verify`) accepts the same `--cert-identity` options, and so do `watch` and the pytest plugin (`--modeloath-cert-identity`, `--modeloath-cert-oidc-issuer`).

> **Privacy:** the signer's identity (an email address, for a person) is written to a **public** log. Sign from a CI workflow or a team account if that matters.

## Watch long runs

`verify` checks one moment. A training run lasts hours, and a dataset swapped halfway and put back would pass a check before and after. `watch` verifies, then keeps watching while a command runs:

```bash
modeloath watch data/ --pubkey keys/approver.pub --kill-on-change \
    --ledger evidence/runs.jsonl --run-key keys/runner.key -- python train.py
```

```
watch data: 12 files verified; watching every 2.0s until python train.py
!! 14:02:31 modified data/train-00003.parquet
   14:02:45 restored data/train-00003.parquet
command was terminated because the artifacts changed
RESULT: FAIL (1 file(s) deviated during the run: data/train-00003.parquet)
```

A file that deviated even once keeps the run failed, even after it is restored. `--kill-on-change` stops the job at the first deviation; without it, the job finishes and modeloath returns `1`. Otherwise modeloath returns the command's own exit code. With `--ledger`, every event goes into a signed run report.

It polls size and modification time and re-hashes only what was touched: no extra dependencies, and it works on network filesystems where change notifications are unreliable. The limits are in the [threat model](docs/THREAT_MODEL.md).

### Exit codes (for CI gates)

| Code | Meaning |
|---|---|
| `0` | Signature valid and every file matches |
| `1` | Files modified, added or removed (`scan`: dangerous content found) |
| `2` | Signature invalid, or signed by an untrusted key |
| `3` | Usage error (missing key, malformed manifest, sealing refused) |

`--json` gives a machine-readable report; `--summary-file PATH` also appends a markdown summary (e.g. to `$GITHUB_STEP_SUMMARY`).

## Gate your test runs (pytest plugin)

Installing modeloath registers a pytest plugin. It does nothing until you point it at a sealed directory:

```bash
pytest --modeloath-verify release/ --modeloath-pubkey keys/approver.pub \
       --modeloath-ledger evidence/runs.jsonl --modeloath-run-key keys/runner.key
```

1. **Before any test runs**, every `--modeloath-verify` directory is checked. If one fails, pytest stops and no test runs.
2. **After the run**, the directories are verified again. A file that changed *while the tests were running* fails the session, even if every test passed.
3. **With `--modeloath-ledger`**, a signed run report is appended to an evidence ledger, including for refused runs.

```
modeloath: release verified (5 files, merkle 9f2c41d07a3b88e1..., signed by 3faabdb9829d15df)
...
==================================== modeloath ====================================
release: unchanged during the run
run report #12 (completed) appended to evidence/runs.jsonl
```

The same settings work from `pytest.ini` (`modeloath_verify`, `modeloath_pubkey`, `modeloath_ledger`, `modeloath_run_key`). A `modeloath_manifests` fixture gives tests the verified manifests, so results can cite exactly which artifacts they ran on.

## Evidence ledger

Each run report records the artifacts (manifest hash, Merkle root, signer), whether they verified before and after the run, the test counts, the machine and the time. It is signed with the **runner's key** (separate from the approver's) and stores the hash of the previous entry, so the ledger is a hash chain:

```bash
modeloath ledger verify evidence/runs.jsonl --pubkey keys/runner.pub
modeloath ledger verify evidence/runs.jsonl --pubkey keys/runner.pub --expect-head <hash>
```

Editing, deleting or reordering any past entry breaks the chain from that point on. Re-signing one edited entry does not help: the *next* entry still points to the original. Rewriting every later entry as well, or removing the newest ones, is only detectable against a head hash stored outside the runner's reach (`--expect-head`).

## GitHub Action

```yaml
- uses: pedroFurlaniQA/modeloath@v1
  with:
    directory: models/release
    pubkey: keys/approver.pub

# or, for a release sealed keylessly by a workflow:
- uses: pedroFurlaniQA/modeloath@v1
  with:
    directory: models/release
    cert-identity: https://github.com/acme/models/.github/workflows/release.yml@refs/heads/main
    cert-oidc-issuer: https://token.actions.githubusercontent.com
```

The job fails unless the directory matches its signed manifest, and the result appears in the job summary. Inputs reach the shell through environment variables, never through `${{ }}` expansion inside the script, so a crafted directory name cannot inject commands.

This repository dogfoods it: [CI](.github/workflows/ci.yml) verifies the sealed [demo release](examples/demo-release), **poisons one answer in its eval set and requires the action to fail**, and runs [an example eval](examples/test_demo_eval.py) behind the pytest gate. On every push, a **keyless** job seals the demo with the workflow's own OIDC identity, verifies it through the CLI and the action, and requires a different identity and a tampered file to be rejected. The demo was sealed by [a throwaway key](examples/make_demo.py) whose private half was discarded, so nobody can re-sign it.

## How it works

```
approver                          test machine / CI
--------                          -----------------
modeloath seal ./release               modeloath verify ./release --pubkey modeloath.pub
  for each file:                    1. check the signature: Ed25519 against the trusted
                                       key, or Sigstore bundle against the trusted identity
    sha256 (streamed) + tensor or   2. validate every path (no "..", no absolute paths)
      chunk hashes, or HMAC         3. recompute the Merkle root
    kind: model/dataset/other
    static safety scan              4. list files on disk: added / removed
  merkle root (RFC 6962)            5. size check, then digest: modified
  refuse if a file is dangerous        (exact tensors, or chunk byte ranges)
  sign canonical JSON (Ed25519      6. show findings recorded at seal time
    or Sigstore keyless)
  -> modeloath.manifest.json
```

Design decisions worth calling out:

- **Domain-separated Merkle tree.** Leaves and internal nodes use different prefixes (as in Certificate Transparency), so a leaf can never be passed off as an internal node. Each leaf binds the file *path* to its hash, so swapping two files' contents is detected.
- **Exclusions are signed.** `--exclude` patterns are stored inside the signed manifest. The verifier never accepts exclusions from the command line, so nobody can hide a planted file at verify time.
- **No symlinks, no traversal.** Symlinks and junctions are refused, and manifest paths are validated even when the signature is valid.
- **The pickle scanner never unpickles.** It walks opcodes with `pickletools`, resolving `GLOBAL`, `STACK_GLOBAL` and memoized strings, and handles PyTorch zip checkpoints and legacy back-to-back pickles. Known ML callables (`torch._utils._rebuild_tensor_v2`, `collections.OrderedDict`, ...) are allowed; `os`, `subprocess`, `builtins.eval`, etc. are flagged as dangerous; anything else is a warning.
- **Secrets stay out of argv.** The key passphrase comes from `MODELOATH_KEY_PASSPHRASE`, never a flag that would land in shell history.

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for what `modeloath` does and does not protect against.

## Testing

```bash
pip install -e ".[dev,sigstore]"
ruff check . && pytest
```

The suite (200+ tests) covers:

- **NIST FIPS 180-2 SHA-256 vectors**, including the one-million-`a` message, streamed with chunk sizes that cross block boundaries.
- **Tampering scenarios:** modified, same-size modified, added, removed and renamed files; an attacker who edits both a file and its manifest hash; untrusted keys; a forged key id; widened exclusions; path traversal inside a validly signed manifest.
- **Malicious checkpoints:** `os.system` payloads in pickle protocols 0, 2, 4 and 5, inside PyTorch zip archives and in concatenated legacy pickles; malformed and overlapping safetensors headers.
- **Property-based tests (Hypothesis):** for any file content, flipping any single bit is detected.
- **The pytest plugin, via inner pytest sessions (`pytester`):** tampered releases block every test, untrusted signers are refused, a test that edits a dataset mid-run fails the session, and refused and completed runs both land in the ledger.
- **Ledger attacks:** edited, re-signed, deleted, reordered and injected entries, a wrong key, and a truncated tail with and without `--expect-head`.
- **Chunk location:** adjacent and distant changed chunks, truncation, a corrupted safetensors header, the edited tensor named, and a Hypothesis property: for any file size and any flipped byte, the reported chunk and byte range contain that byte.
- **HMAC mode:** no plain hash of sensitive content anywhere in the manifest, missing and wrong keys, and a brute-force demonstration.
- **Tensor location:** every tensor of a model named when its bytes change, two tensors at once, an edited header, renamed and injected tensors, a file that is no longer safetensors, and a Hypothesis property: for any tensor layout and any flipped byte, exactly the tensor holding that byte is reported.
- **Keyless signing:** a fake Sigstore (a local CA that enforces the same identity rules) covers the whole plumbing: wrong identity, wrong issuer, forged identity claim, edited manifest, keyless manifests against key-based trust and back, a keyless ledger, and the CLI and plugin options. The real Sigstore round trip runs in CI with the workflow's own identity.
- **Repository files:** the CI workflow and the action must parse as YAML, the keyless job must be able to get an OIDC token, and no action input may be expanded inside a shell script.
- **Watch mode:** modified, same-size modified, added, removed, touched-but-unchanged, and changed-then-restored files; a real child process that edits a dataset mid-run, `--kill-on-change`, exit-code propagation, and a command that never starts because the seal is broken.

## Verify a modeloath release

modeloath seals its own releases. The [release workflow](.github/workflows/release.yml) builds the wheel and sdist, seals them keylessly with its own GitHub identity, verifies them, and attaches `modeloath-release.manifest.json` to the GitHub release. To check files you downloaded into `dist/`:

```bash
modeloath verify dist --manifest modeloath-release.manifest.json   --cert-identity https://github.com/pedroFurlaniQA/modeloath/.github/workflows/release.yml@refs/tags/v0.3.0   --cert-oidc-issuer https://token.actions.githubusercontent.com
```

## Roadmap

- [x] `pytest` plugin and GitHub Action that block a run when verification fails
- [x] Signed run report linking the manifest, test results, machine and time, hash-chained across runs
- [x] Re-verification after a test run (changes during the run fail the session)
- [x] `watch` mode: detect changes while long training or evaluation runs happen
- [x] Per-chunk hashes that locate which bytes of a large file changed
- [x] Per-tensor hashes that name exactly which safetensors tensors changed
- [x] HMAC mode for small, low-entropy sensitive files, whose plain hashes could be brute-forced
- [x] Keyless signing with Sigstore (OIDC identity, short-lived certificate, public transparency log)
- [ ] Anchor the ledger head in a transparency log, so a removed tail is detectable without `--expect-head`
- [ ] Freshness policy: reject manifests older than a given age, or older than the latest seen

## Contributing

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Found a way to get tampered files past `verify`? Please report it privately, as described in [SECURITY.md](SECURITY.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE)
