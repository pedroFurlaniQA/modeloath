"""Command-line interface: keygen, hmac-keygen, seal, verify, watch, scan, ledger."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

from . import __version__
from .ai import DANGEROUS, scan_file
from .attest import append_to_ledger, artifact_record, build_run_report, utc_now, verify_ledger
from .errors import ModelSealError
from .hashing import generate_hmac_key, hmac_key_id, load_hmac_key, save_hmac_key
from .keyless import SigstoreSigner, SigstoreTrust, obtain_identity_token
from .manifest import (
    DEFAULT_CHUNK_SIZE,
    MANIFEST_NAME,
    list_files,
    read_envelope,
    seal_directory,
    write_envelope,
)
from .signing import (
    PASSPHRASE_ENV,
    Ed25519Signer,
    Ed25519Trust,
    Signer,
    Trust,
    generate_private_key,
    key_id,
    load_private_key,
    load_public_key,
    save_private_key,
    save_public_key,
)
from .verify import VerifyReport, verify_directory
from .watch import VIOLATIONS, Event, Watcher, run_watch

EXIT_OK = 0
EXIT_INTEGRITY = 1  # files changed, or dangerous content found by scan
EXIT_AUTHENTICITY = 2  # signature missing, invalid or from an untrusted key
EXIT_USAGE = 3

MIB = 1024 * 1024


def _passphrase() -> bytes | None:
    value = os.environ.get(PASSPHRASE_ENV)
    return value.encode("utf-8") if value else None


def _print_findings(findings: dict[str, list[dict[str, str]]], verbose: bool) -> None:
    counts = Counter(f["severity"] for items in findings.values() for f in items)
    if not counts:
        print("  findings  : none")
        return
    summary = ", ".join(f"{n} {sev}" for sev, n in sorted(counts.items()))
    print(f"  findings  : {summary}")
    for path, items in findings.items():
        for f in items:
            if verbose or f["severity"] != "info":
                print(f"    [{f['severity']}] {path}: {f['message']}")


def describe_where(where: dict[str, Any] | None) -> str:
    """'chunks 3-4 of 40, bytes 12582912-20971520, tensors: layers.3.weight'."""
    if not where:
        return ""
    if where.get("exact"):
        # Sealed with one hash per tensor: these are exactly the tensors that changed.
        shown = where["tensors"][:8]
        parts = [
            f"{len(where['tensors'])} of {where['total_tensors']} tensors changed: "
            + ", ".join(shown)
            + (" ..." if len(where["tensors"]) > 8 else "")
        ]
        if "size_changed" in where:
            parts.append(f"size {where['size_changed']['sealed']} -> {where['size_changed']['current']}")
        return " (" + "; ".join(parts) + ")"
    parts = [f"{len(where['chunks'])} of {where['total_chunks']} chunks changed"]
    if where["byte_ranges"]:
        parts.append(
            "bytes "
            + ", ".join(f"{s}-{e}" for s, e in where["byte_ranges"][:5])
            + (" ..." if len(where["byte_ranges"]) > 5 else "")
        )
    if "size_changed" in where:
        parts.append(f"size {where['size_changed']['sealed']} -> {where['size_changed']['current']}")
    if where.get("tensors"):
        shown = where["tensors"][:8]
        parts.append("tensors in changed bytes: " + ", ".join(shown) + (" ..." if len(where["tensors"]) > 8 else ""))
    return " (" + "; ".join(parts) + ")"


def describe_report(report: VerifyReport) -> list[str]:
    """Problem lines of a verification, shared by verify, watch and the pytest plugin."""
    lines = []
    if report.signature_error:
        lines.append(f"signature: {report.signature_error}")
    for path in report.modified:
        lines.append(f"modified: {path}{describe_where(report.chunk_changes.get(path))}")
    lines += [f"added: {p}" for p in report.added]
    lines += [f"removed: {p}" for p in report.removed]
    lines += [f"error: {e}" for e in report.errors]
    return lines


def _exit_code(report: VerifyReport) -> int:
    if not report.signature_valid:
        return EXIT_AUTHENTICITY
    return EXIT_OK if report.integrity_ok else EXIT_INTEGRITY


def _load_hmac(path: str | None) -> bytes | None:
    return load_hmac_key(path) if path else None


def _trust(args: argparse.Namespace) -> Trust:
    """Who must have signed: an Ed25519 public key, or a Sigstore identity."""
    identity, issuer = args.cert_identity, args.cert_oidc_issuer
    if args.pubkey and (identity or issuer):
        raise ModelSealError("use either --pubkey or --cert-identity/--cert-oidc-issuer, not both")
    if args.pubkey:
        return Ed25519Trust(load_public_key(args.pubkey))
    if identity and issuer:
        return SigstoreTrust(identity, issuer, staging=args.sigstore_staging, offline=args.offline)
    if identity or issuer:
        raise ModelSealError("keyless verification needs both --cert-identity and --cert-oidc-issuer")
    raise ModelSealError("say who must have signed: --pubkey PATH, or --cert-identity and --cert-oidc-issuer")


def _signer(args: argparse.Namespace) -> Signer:
    if bool(args.key) == bool(args.sigstore):
        raise ModelSealError("sign with exactly one of --key PATH or --sigstore")
    if args.key:
        return Ed25519Signer(load_private_key(args.key, _passphrase()))
    token = obtain_identity_token(staging=args.sigstore_staging, interactive=not args.no_browser)
    print(f"note: signing as {token.identity}; Sigstore records this identity in its PUBLIC transparency log", file=sys.stderr)
    return SigstoreSigner(token, staging=args.sigstore_staging)


# --------------------------------------------------------------------------
# keys
# --------------------------------------------------------------------------


def cmd_keygen(args: argparse.Namespace) -> int:
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    private_path, public_path = out / f"{args.name}.key", out / f"{args.name}.pub"
    for p in (private_path, public_path):
        if p.exists():
            raise ModelSealError(f"{p} already exists; refusing to overwrite a key")
    passphrase = _passphrase()
    key = generate_private_key()
    save_private_key(key, private_path, passphrase)
    save_public_key(key.public_key(), public_path)
    print(f"private key: {private_path}  (keep it secret; never commit it)")
    print(f"public key : {public_path}  (share it with whoever verifies)")
    print(f"key id     : {key_id(key.public_key())}")
    if not passphrase:
        print(f"warning: private key is NOT encrypted; set {PASSPHRASE_ENV} to encrypt it", file=sys.stderr)
    return EXIT_OK


def cmd_hmac_keygen(args: argparse.Namespace) -> int:
    path = Path(args.path)
    if path.exists():
        raise ModelSealError(f"{path} already exists; refusing to overwrite a key")
    path.parent.mkdir(parents=True, exist_ok=True)
    key = generate_hmac_key()
    save_hmac_key(key, path)
    print(f"HMAC key: {path}  (secret: give it only to whoever seals or verifies sensitive files)")
    print(f"key id  : {hmac_key_id(key)}")
    return EXIT_OK


# --------------------------------------------------------------------------
# seal / verify
# --------------------------------------------------------------------------


def cmd_seal(args: argparse.Namespace) -> int:
    root = Path(args.directory)
    out = Path(args.out) if args.out else root / MANIFEST_NAME
    if out.resolve() != (root / MANIFEST_NAME).resolve() and out.resolve().is_relative_to(root.resolve()):
        raise ModelSealError(f"write the manifest outside {root} or use the default {MANIFEST_NAME}")
    if args.sensitive and not args.hmac_key:
        raise ModelSealError("--sensitive needs --hmac-key (create one with `modelseal hmac-keygen`)")
    if args.chunk_mib < 0:
        raise ModelSealError("--chunk-mib must be >= 0")

    signer = _signer(args)
    envelope = seal_directory(
        root,
        signer,
        args.exclude,
        args.allow_dangerous,
        chunk_size=int(args.chunk_mib * MIB),
        sensitive=args.sensitive,
        hmac_key=_load_hmac(args.hmac_key),
    )
    write_envelope(out, envelope)

    m = envelope["manifest"]
    kinds = Counter(e["kind"] for e in m["files"])
    chunked = sum(1 for e in m["files"] if e.get("chunks"))
    tensored = [e for e in m["files"] if e.get("tensors")]
    keyed = sum(1 for e in m["files"] if "hmac_sha256" in e)
    print(f"sealed {root}")
    print(
        f"  files     : {m['file_count']} ({m['total_bytes']} bytes) - " + ", ".join(f"{n} {k}" for k, n in sorted(kinds.items()))
    )
    if chunked:
        print(f"  chunked   : {chunked} large file(s) in {m['chunk_size'] // 1024} KiB chunks")
    if tensored:
        print(
            f"  tensors   : {sum(len(e['tensors']) for e in tensored)} hashed one by one in {len(tensored)} safetensors file(s)"
        )
    if keyed:
        print(f"  sensitive : {keyed} file(s) protected by HMAC key {m['hmac_key_id']}")
    print(f"  merkle    : {m['merkle_root']}")
    print(f"  signed by : {signer.identity}" + (" (Sigstore keyless)" if args.sigstore else ""))
    print(f"  manifest  : {out}")
    _print_findings({e["path"]: e["findings"] for e in m["files"] if e["findings"]}, args.verbose)
    return EXIT_OK


def _code(text: str) -> str:
    """Inline code span; file names cannot inject markdown or HTML."""
    return "`" + str(text).replace("`", "'").replace("\n", " ") + "`"


def render_markdown(root: Path, report: VerifyReport) -> str:
    """Verification result as markdown, e.g. for a GitHub Actions job summary."""
    status = "PASS" if report.ok else "FAIL"
    rows = [
        f"### modelseal verify {_code(root)}: **{status}**",
        "",
        "| Check | Result |",
        "|---|---|",
        f"| Signature | {'OK' if report.signature_valid else 'FAIL'} (signed by {_code(report.signer_key_id)}) |",
        f"| Integrity | {'OK' if report.integrity_ok else 'FAIL'} ({report.files_checked} files checked) |",
    ]
    details = [f"- {_code(line)}" for line in describe_report(report)]
    for path, items in report.findings.items():
        details += [f"- {f['severity']}: {_code(path)} {_code(f['message'])}" for f in items if f["severity"] != "info"]
    return "\n".join(rows + ([""] + details if details else [])) + "\n\n"


def cmd_verify(args: argparse.Namespace) -> int:
    root = Path(args.directory)
    envelope = read_envelope(args.manifest or root / MANIFEST_NAME)
    report = verify_directory(root, envelope, _trust(args), _load_hmac(args.hmac_key))

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"verify {root}")
        print(f"  signature : {'OK' if report.signature_valid else 'FAIL'} (signed by {report.signer_key_id})")
        print(f"  integrity : {'OK' if report.integrity_ok else 'FAIL'} ({report.files_checked} files checked)")
        for line in describe_report(report):
            print(f"    {line}")
        _print_findings(report.findings, args.verbose)
        print("RESULT: PASS" if report.ok else "RESULT: FAIL")

    if args.summary_file:
        with open(args.summary_file, "a", encoding="utf-8") as fh:
            fh.write(render_markdown(root, report))
    return _exit_code(report)


# --------------------------------------------------------------------------
# watch
# --------------------------------------------------------------------------


def _print_event(event: Event) -> None:
    stamp = time.strftime("%H:%M:%S", time.localtime(event.time))
    marker = "!!" if event.kind in VIOLATIONS else "  "
    print(f"{marker} {stamp} {event.kind:<8} {event.path}{describe_where(event.detail)}", flush=True)


def cmd_watch(args: argparse.Namespace) -> int:
    command = args.cmd
    if args.interval <= 0:
        raise ModelSealError("--interval must be positive")
    if bool(args.ledger) != bool(args.run_key):
        raise ModelSealError("--ledger and --run-key must be used together")
    if not command and args.duration is None and args.kill_on_change:
        raise ModelSealError("--kill-on-change needs a command to kill")

    root = Path(args.directory)
    envelope = read_envelope(args.manifest or root / MANIFEST_NAME)
    public_key = _trust(args)
    hmac_key = _load_hmac(args.hmac_key)
    run_key = load_private_key(args.run_key, _passphrase()) if args.run_key else None
    started_at = utc_now()

    before = verify_directory(root, envelope, public_key, hmac_key)
    if not before.ok:
        print(f"watch {root}: initial verification FAILED; not starting")
        for line in describe_report(before):
            print(f"    {line}")
        if args.ledger:
            report = build_run_report([artifact_record(root, envelope, before, None)], None, started_at, utc_now(), "refused")
            append_to_ledger(args.ledger, report, run_key)
        return _exit_code(before)

    target = " ".join(command) if command else (f"{args.duration}s" if args.duration else "Ctrl+C")
    print(f"watch {root}: {before.files_checked} files verified; watching every {args.interval}s until {target}", flush=True)
    watcher = Watcher(root, envelope["manifest"], hmac_key)
    result = run_watch(watcher, command, args.interval, args.duration, args.kill_on_change, _print_event)
    after = verify_directory(root, envelope, public_key, hmac_key)

    deviated = sorted(watcher.ever_deviated)
    print(
        "RESULT: PASS"
        if result.ok and after.ok
        else "RESULT: FAIL" + (f" ({len(deviated)} file(s) deviated during the run: {', '.join(deviated)})" if deviated else "")
    )
    if result.killed:
        print("command was terminated because the artifacts changed")
    if result.command_exit is not None:
        print(f"command exit code: {result.command_exit}")

    if args.ledger:
        status = "interrupted" if result.interrupted else ("killed" if result.killed else "completed")
        report = build_run_report(
            [artifact_record(root, envelope, before, after)],
            None,
            started_at,
            utc_now(),
            status,
            extra={
                "watch": {
                    "interval_seconds": args.interval,
                    "command_exit": result.command_exit,
                    "deviated": deviated,
                    "events": [e.to_dict() for e in result.events],
                }
            },
        )
        entry = append_to_ledger(args.ledger, report, run_key)
        print(f"run report #{entry['report']['sequence']} ({status}) appended to {args.ledger}")

    if not (result.ok and after.ok):
        return EXIT_INTEGRITY
    return result.command_exit or EXIT_OK


# --------------------------------------------------------------------------
# scan / ledger
# --------------------------------------------------------------------------


def cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.path)
    if target.is_dir():
        listing = list_files(target)
        paths = [(rel, target / rel) for rel in listing.files]
    else:
        paths = [(target.name, target)]
    findings = {rel: [f.to_dict() for f in scan_file(p)] for rel, p in paths}
    findings = {k: v for k, v in findings.items() if v}

    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        print(f"scan {target} ({len(paths)} files)")
        _print_findings(findings, args.verbose)
    dangerous = any(f["severity"] == DANGEROUS for items in findings.values() for f in items)
    return EXIT_INTEGRITY if dangerous else EXIT_OK


def cmd_ledger_verify(args: argparse.Namespace) -> int:
    result = verify_ledger(args.ledger, _trust(args), args.expect_head)
    print(f"ledger {args.ledger}")
    print(f"  entries   : {result.entries}")
    print(f"  signatures: {'OK' if not result.signature_errors else 'FAIL'}")
    print(f"  chain     : {'OK' if not result.chain_errors else 'FAIL'}")
    for err in result.signature_errors + result.chain_errors:
        print(f"    error   : {err}")
    print(f"  head      : {result.head}")
    print("RESULT: PASS" if result.ok else "RESULT: FAIL")
    if result.signature_errors:
        return EXIT_AUTHENTICITY
    return EXIT_OK if result.ok else EXIT_INTEGRITY


# --------------------------------------------------------------------------
# parser
# --------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="modelseal",
        description="Seal and verify the integrity and authenticity of AI datasets and models.",
    )
    parser.add_argument("--version", action="version", version=f"modelseal {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_sigstore_instance(p: argparse.ArgumentParser) -> None:
        p.add_argument("--sigstore-staging", action="store_true", help="use Sigstore's staging instance (for testing)")

    def add_trust_args(p: argparse.ArgumentParser, pubkey_help: str = "trusted public key (PEM)") -> None:
        trust = p.add_argument_group("who must have signed (one of)")
        trust.add_argument("--pubkey", help=pubkey_help)
        trust.add_argument(
            "--cert-identity",
            metavar="ID",
            help="Sigstore keyless: the signer's identity (email, or workflow URL "
            "https://github.com/OWNER/REPO/.github/workflows/FILE@REF)",
        )
        trust.add_argument(
            "--cert-oidc-issuer",
            metavar="URL",
            help="Sigstore keyless: the identity's issuer, e.g. https://token.actions.githubusercontent.com",
        )
        add_sigstore_instance(trust)
        trust.add_argument("--offline", action="store_true", help="Sigstore keyless: use the cached trust root, no network")

    p = sub.add_parser("keygen", help="create an Ed25519 signing key pair")
    p.add_argument("--out-dir", default="keys")
    p.add_argument("--name", default="modelseal")
    p.set_defaults(func=cmd_keygen)

    p = sub.add_parser("hmac-keygen", help="create a secret HMAC key for sensitive files")
    p.add_argument("path")
    p.set_defaults(func=cmd_hmac_keygen)

    p = sub.add_parser("seal", help="hash, scan and sign every file in a directory")
    p.add_argument("directory")
    p.add_argument("--key", help="Ed25519 private key (PEM) that signs the manifest")
    p.add_argument(
        "--sigstore",
        action="store_true",
        help="sign keylessly with Sigstore: your OIDC identity instead of a key "
        "(needs modelseal[sigstore]; the identity goes into a public log)",
    )
    p.add_argument(
        "--no-browser",
        action="store_true",
        help="with --sigstore, fail instead of opening a browser login when no ambient or $SIGSTORE_IDENTITY_TOKEN token exists",
    )
    add_sigstore_instance(p)
    p.add_argument("--out", help=f"manifest path (default: <directory>/{MANIFEST_NAME})")
    p.add_argument(
        "--exclude", action="append", default=[], metavar="GLOB", help="skip files matching GLOB; recorded in the signed manifest"
    )
    p.add_argument(
        "--chunk-mib",
        type=float,
        default=DEFAULT_CHUNK_SIZE / MIB,
        metavar="N",
        help="hash files larger than N MiB per chunk too, to locate changes (0 disables; default 4)",
    )
    p.add_argument(
        "--sensitive",
        action="append",
        default=[],
        metavar="GLOB",
        help="files matching GLOB get a keyed HMAC instead of a plain hash",
    )
    p.add_argument("--hmac-key", metavar="PATH", help="secret HMAC key for --sensitive files")
    p.add_argument("--allow-dangerous", action="store_true", help="seal even if a file can run code when loaded")
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(func=cmd_seal)

    def add_verify_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("directory")
        add_trust_args(p)
        p.add_argument("--manifest", help=f"manifest path (default: <directory>/{MANIFEST_NAME})")
        p.add_argument("--hmac-key", metavar="PATH", help="secret HMAC key, if the seal has sensitive files")

    p = sub.add_parser("verify", help="check a directory against its signed manifest")
    add_verify_args(p)
    p.add_argument("--json", action="store_true", help="machine-readable report")
    p.add_argument("--summary-file", metavar="PATH", help="also append a markdown summary to PATH (e.g. $GITHUB_STEP_SUMMARY)")
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser(
        "watch",
        help="verify, then watch the files while a command runs",
        description="Verify DIRECTORY, then keep watching it while COMMAND runs "
        "(or for --duration seconds, or until Ctrl+C). Example: "
        "modelseal watch data/ --pubkey a.pub -- python train.py",
        usage="modelseal watch DIRECTORY (--pubkey PATH | --cert-identity ID --cert-oidc-issuer URL) [options] [-- COMMAND ...]",
    )
    add_verify_args(p)
    p.add_argument("--interval", type=float, default=2.0, metavar="SECONDS", help="poll interval (default 2)")
    p.add_argument("--duration", type=float, metavar="SECONDS", help="stop after this long (without a command)")
    p.add_argument("--kill-on-change", action="store_true", help="terminate the command as soon as a file deviates")
    p.add_argument("--ledger", metavar="PATH", help="append a signed run report with every event")
    p.add_argument("--run-key", metavar="PATH", help="private key that signs the run report")
    p.set_defaults(func=cmd_watch, cmd=[])

    p = sub.add_parser("scan", help="static safety scan of model files (no signing)")
    p.add_argument("path")
    p.add_argument("--json", action="store_true")
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("ledger", help="work with a ledger of signed run reports")
    ledger_sub = p.add_subparsers(dest="ledger_command", required=True)
    p = ledger_sub.add_parser("verify", help="check every signature and link of a ledger")
    p.add_argument("ledger")
    add_trust_args(p, "public key of the runner that signs reports")
    p.add_argument("--expect-head", metavar="HASH", help="hash of the last entry recorded elsewhere; detects a removed tail")
    p.set_defaults(func=cmd_ledger_verify)
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # `modelseal watch DIR [options] -- COMMAND...`: everything after the first
    # "--" belongs to the command, so split it off before argparse sees it.
    command: list[str] = []
    if argv[:1] == ["watch"] and "--" in argv:
        split = argv.index("--")
        argv, command = argv[:split], argv[split + 1 :]
    args = build_parser().parse_args(argv)
    if command:
        args.cmd = command
    try:
        return args.func(args)
    except ModelSealError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
