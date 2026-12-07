# Security policy

modelseal exists to catch tampering, so a way to get tampered files past `modelseal verify` is a security bug.

## Reporting a vulnerability

Report privately through GitHub: **Security → Report a vulnerability** on this repository (private vulnerability reporting). Please do not open a public issue or pull request for it.

Include:

- the modelseal version (`modelseal --version`) and the command you ran;
- a minimal directory and manifest that reproduce the problem, or a script that builds them;
- what you expected and what happened.

You can expect an acknowledgement within 7 days. Once a fix is ready, it is released and the advisory is published, crediting you unless you prefer otherwise.

## In scope

- A modified, added or removed file that `verify`, `watch` or the pytest plugin does not report.
- A manifest or ledger accepted with an invalid signature, from an untrusted key, or from an identity other than `--cert-identity`.
- Path traversal, symlink escapes or code execution while sealing, scanning or verifying.
- A pickle payload that runs code on load and is not flagged as dangerous by `modelseal scan`, using a callable on the denylist or outside the allowlist.

## Out of scope

The limits listed under "What modelseal does NOT protect against" in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), such as a compromised verifying machine or a stolen signing key, are known and documented. Ideas to narrow them are welcome as regular issues.

## Supported versions

Until 1.0, only the latest release receives fixes.
