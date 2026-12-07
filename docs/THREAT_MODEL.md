# Threat model

## Assets

- AI artifacts in a sealed directory: model weights, checkpoints, tokenizers, configs, datasets.
- The machine of whoever opens, loads or extracts a file they did not make (`modeloath check`).
- The approver's Ed25519 private key.
- The trusted public key held by whoever verifies.
- With keyless signing instead: the signer's OIDC identity (an account, or a CI workflow on a branch) and the trusted identity/issuer pair held by whoever verifies.
- The runner's Ed25519 key, which signs run reports on the test machine.
- The evidence ledger of run reports.
- The secret HMAC key for sensitive files.

## What modeloath protects against

| Threat | Mitigation |
|---|---|
| Accidental change to a file (bad copy, edited dataset, partial download) | SHA-256 per file; size checked first |
| Deliberate change by someone without the private key | Ed25519 signature over the canonical manifest; any edit to the manifest breaks it |
| Adding a file (e.g. a planted dataset shard or a second checkpoint) | Files on disk that are not in the manifest are reported as `added` |
| Removing or renaming a file | Reported as `removed` (and `added` for the new name) |
| Swapping the contents of two files | Each Merkle leaf binds the path to the hash |
| Manifest signed by another key, or carrying a copied key id | Key id must match the trusted key and the signature must verify with it |
| Hiding a file through exclusions at verify time | Exclusions are part of the signed manifest; the verifier takes none from the caller |
| Manifest paths that escape the directory (`../`, absolute, drive letters) | Paths validated even when the signature is valid |
| Symlinks pointing outside the directory | Symlinks and junctions are refused when sealing and reported when verifying |
| A checkpoint that runs code when loaded (pickle `__reduce__` payloads) | Static opcode scan; sealing is refused unless `--allow-dangerous` |
| Hiding a pickle import from the scanner (decoy strings, memo tricks, computed names, `__dunder__` chains) | The pickle stack is simulated, so `STACK_GLOBAL` resolves from the real stack; a name computed at load time is dangerous |
| Hiding a payload behind a broken byte, in a second pickle, in compression or past a size limit | Imports before a parse error are kept; back-to-back pickles are followed; zlib/gzip/bz2/xz are opened and other compressions are dangerous; a stream past the scan limits is dangerous, not skipped |
| Exhausting the scanner (huge arguments, endless lines, deep JSON, decompression bombs, millions of no-op opcodes) | Bounded reads: large arguments are skipped, lines are capped, decompression stops at 2 GiB, a pickle stops at 5 million opcodes or 10 seconds; hitting a limit makes the file dangerous, never clean |
| Pickle gadgets that load another pickle or run code indirectly (`pandas.read_pickle`, `joblib.load`, `numpy.load`, `logging.config.dictConfig`, `numpy.distutils`, `torch.utils.cpp_extension`) | On the denylist: dangerous, and sealing is refused |
| Programs disguised as documents or data (`invoice.pdf.exe`, right-to-left names, a "CSV" that is an executable) | Name checks and magic numbers validated against their header fields |
| Archives that write outside the extraction folder, link out of it, or explode in size | Zip/tar entries checked for traversal, absolute paths, links, bombs and duplicates, without extracting |
| Documents and models that run code or read other files | Office macros, PDF JavaScript/launch actions, Keras `Lambda` layers and custom modules, ONNX external data outside the model folder |
| Secrets or personal data shipped by mistake | Keys, private keys, payment cards (Luhn) and CPFs (check digits) are reported without printing the value; with `--sensitive`, nothing of them reaches the manifest |
| A manifest claiming to be signed by someone it is not | The signer shown is the trusted key or identity the signature was checked against; the claim is only shown labelled as unverified |
| A payload planted under a manifest's file name | Only the manifest in use is skipped; any other file with that name is hashed and reported |
| Terminal escape sequences or right-to-left characters in file names | Escaped in everything modeloath prints |
| Action inputs that start with a dash | Passed as `--opt=value` and after `--`, so they cannot become options |
| Malformed safetensors headers aimed at parsers | Bounds, offsets, overlap and gap checks |
| Running tests on artifacts that fail verification | The pytest plugin stops the session before collection; the action fails the job |
| Artifacts changed while tests run | The plugin re-verifies after the run and fails the session |
| Editing, deleting, reordering or injecting past run reports | Every report is signed and links to the hash of the previous one |
| Re-signing one edited report with the runner key | The next entry still links to the original hash, so the chain breaks; rewriting every later entry too is caught only by `--expect-head` |
| Hiding a refused run | Refused runs are written to the ledger before pytest exits |
| Shell injection through action inputs | Inputs are passed as environment variables, not expanded into the script |
| Recovering a small sensitive file from its hash by trying candidates | Files marked `--sensitive` get HMAC-SHA256 under a secret key; no plain hash or chunk hash of them is stored |
| Verifying sensitive files with the wrong HMAC key (silently "all modified") | The manifest stores a public key fingerprint (`hmac_key_id`); a mismatch is reported as such |
| A long-lived signing key leaking from the approver's machine | `--sigstore` keyless signing: the signing key lives for minutes and is never stored; trust is placed in an identity |
| A keyless manifest signed by another person or another workflow | The certificate's identity and OIDC issuer must equal `--cert-identity` / `--cert-oidc-issuer`; the identity field in the envelope is informational and never trusted |
| Backdating or quietly re-signing a keyless manifest | Every keyless signature is recorded in Sigstore's public transparency log; the verifier requires the inclusion proof |
| An attacker editing one tensor of a model | Per-tensor SHA-256 names exactly the tensors that changed, including renamed, injected and removed ones |
| A file swapped during a long run and put back before it ends | `modeloath watch` re-hashes touched files during the run; a file that deviated once keeps the run failed |

## What modeloath does NOT protect against

- **A compromised verifying machine.** An attacker with administrator or root rights can replace the `modeloath` binary, the trusted public key or the Python runtime. Verification is only as trustworthy as the machine it runs on. Hardware-backed attestation (TPM, secure boot) is out of scope.
- **A compromised identity (keyless).** With `--sigstore`, whoever controls the identity can sign: a hijacked email account, or anyone who can change and run the trusted workflow on the trusted branch. Pin `--cert-identity` to a specific workflow file and ref, and protect that branch.
- **Trust in Sigstore.** Keyless verification trusts Sigstore's root of trust (distributed with TUF) and its certificate authority. `--offline` uses the cached root and needs one online run first.
- **Identity privacy (keyless).** The signer's identity is published in a public log. That is the point of transparency, but it means a person's email becomes public.
- **A stolen private key.** Anyone holding it can sign anything. Encrypt it with `MODELOATH_KEY_PASSPHRASE`, keep it off test machines, and rotate it if it leaks. Key revocation is not implemented yet.
- **Approving bad content.** The signature proves *who* approved the files, not that the files are correct, unbiased or free of data poisoning.
- **Changes invisible to polling.** The pytest plugin only checks before and after the run; use `modeloath watch` for long jobs. `watch` polls size and modification time: a write that preserves both (for example, one that resets the timestamp with `touch -d`), or a change made and undone within one poll interval, is missed. A smaller `--interval` narrows the window at the cost of more `stat` calls.
- **Reads that bypass the watched directory.** `watch` sees the files on disk, not what the process actually read. A job that loads data from another path, a cache or the network is outside its view.
- **Removing the newest ledger entries.** A hash chain cannot show that its tail is missing. Store the head hash somewhere the runner cannot rewrite (a CI artifact, a ticket, a second system) and check it with `--expect-head`.
- **A stolen runner key.** Whoever holds it can append convincing reports, and can rewrite an entry together with every entry after it. Only a head hash stored outside the runner's reach (`--expect-head`) exposes such a rewrite.
- **Concurrent writers.** Two runs appending to the same ledger at the same moment can interleave. Use one ledger per runner.
- **Novel pickle payloads using allowlisted callables.** The scanner uses an allowlist and a denylist. Callables outside both are warnings, not errors. The safe choice remains not loading pickles at all: prefer safetensors.
- **Malware in general.** `check` recognizes known tricks in file formats. It is not an antivirus: it has no malware signatures, does not analyse what a program does, and cannot tell a harmful program from a harmless one, only that a file *is* a program pretending to be something else. "No known problems" is not a proof of safety.
- **Formats it does not parse.** Content inside formats modeloath does not understand (for example a payload inside an image's pixels, or a macro in an encrypted Office file) is not seen. Password-protected archive entries are reported as not inspected.
- **joblib files with embedded NumPy arrays.** joblib writes raw array bytes in the middle of its pickle stream. The scanner reports everything up to the first array and then says the rest is unverified (a warning), because it cannot walk past raw bytes.
- **Files left out by signed exclude patterns.** `verify` lists them but does not hash them, because the approver chose to exclude them; `check` still looks inside them.
- **Secrets it has no pattern for.** Secret detection covers common key formats and checksummed numbers; a password in plain prose, or a key format not on the list, is not found.
- **Sensitive files that were not marked as sensitive.** Only files matching `--sensitive` get an HMAC. Every other file gets a plain SHA-256, which can be brute-forced if the content is small and predictable.
- **A leaked HMAC key.** Whoever holds it can run the enumeration attack against the HMACs. Keep it with the same care as the data, and re-seal with a new key if it leaks.
- **File sizes.** The size of every file, sensitive or not, is in the manifest in clear.
- **Replay of an old, validly signed manifest.** The manifest records `created_at`, but the verifier does not enforce freshness or versions.
