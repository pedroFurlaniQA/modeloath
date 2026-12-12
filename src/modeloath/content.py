"""Content checks for any file, whatever its name says it is.

A file can be byte-for-byte the one that was approved and still be harmful.
These checks look inside every file for the things that hurt people who open,
load or share files they did not make:

- programs disguised as data (a "dataset.csv" that is a Windows executable),
  double extensions and right-to-left tricks in file names;
- archives that write outside the folder they are extracted to, link to
  files elsewhere, or expand to absurd sizes;
- Office macros and PDFs with JavaScript or launch actions;
- Keras models with Lambda layers and ONNX models that read files outside
  their folder, which run code or leak data when loaded;
- secrets (API keys, private keys) and personal data (CPF, card numbers) that
  should not leave the machine.

Nothing is executed, imported, extracted or decompressed beyond small,
bounded reads. Reported secrets never include any of their characters, since
findings end up in manifests that are shared.
"""

from __future__ import annotations

import json
import re
import struct
import tarfile
import zipfile
from collections import Counter
from collections.abc import Iterator
from pathlib import Path, PurePosixPath

from .findings import DANGEROUS, INFO, WARNING, Finding
from .source import open_binary, size_of

MAX_TEXT_SCAN = 64 * 1024 * 1024  # secrets / personal data: bytes read per file
MAX_STREAM_SCAN = 512 * 1024 * 1024  # Keras .h5, ONNX, PDF, OLE: bytes searched per file
MAX_ARCHIVE_MEMBERS = 10_000
MAX_CONFIG_BYTES = 16 * 1024 * 1024
BOMB_TOTAL = 1024 * 1024 * 1024  # 1 GiB uncompressed ...
BOMB_RATIO = 100  # ... at more than 100x the archive size
READ_BLOCK = 1024 * 1024
OVERLAP = 4096

# Extensions Windows runs on double-click, or that are programs outright
# (.pyd: a Python extension module, which is a Windows DLL).
EXECUTABLE_EXTENSIONS = frozenset(
    {
        ".exe", ".dll", ".scr", ".com", ".pif", ".msi", ".msp", ".cpl", ".sys", ".drv",
        ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".jse", ".wsf", ".wsh", ".hta",
        ".lnk", ".jar", ".app", ".so", ".dylib", ".pyd", ".appimage", ".deb", ".rpm", ".apk",
    }
)  # fmt: skip
# Extensions people trust to be inert documents or data.
INERT_EXTENSIONS = frozenset(
    {
        ".txt", ".csv", ".tsv", ".json", ".jsonl", ".parquet", ".arrow", ".feather", ".avro", ".tfrecord",
        ".xml", ".yaml", ".yml", ".md", ".pdf", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".svg",
        ".mp3", ".wav", ".mp4", ".mov", ".avi", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
        ".safetensors", ".pt", ".pth", ".bin", ".ckpt", ".pkl", ".pickle", ".onnx", ".gguf", ".h5",
        ".keras", ".npy", ".npz", ".tflite", ".zip", ".tar", ".gz", ".model", ".vocab",
    }
)  # fmt: skip
TAR_SUFFIXES = (".tar", ".tgz", ".tar.gz", ".tbz2", ".tar.bz2", ".txz", ".tar.xz")
# Written as code points, so this file holds no bidirectional controls of its own.
BIDI_CONTROLS = frozenset(chr(c) for c in (*range(0x202A, 0x202F), *range(0x2066, 0x206A)))


# --------------------------------------------------------------------- helpers


def _stream(path: Path, limit: int) -> Iterator[bytes]:
    """Overlapping blocks of the file, so a pattern split across two reads is still seen."""
    tail = b""
    read = 0
    with open(path, "rb") as fh:
        while read < limit:
            block = fh.read(min(READ_BLOCK, limit - read))
            if not block:
                return
            read += len(block)
            yield tail + block
            tail = block[-OVERLAP:]


def _search(path: Path, pattern: re.Pattern[bytes], limit: int = MAX_STREAM_SCAN) -> re.Match[bytes] | None:
    for block in _stream(path, limit):
        match = pattern.search(block)
        if match:
            return match
    return None


def _unsafe_member(name: str) -> bool:
    """True for archive paths that escape the extraction folder (zip slip)."""
    norm = name.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        return True
    return ".." in norm.split("/")


def executable_kind(head: bytes) -> str | None:
    """What kind of program these first bytes start, or None."""
    if head[:2] == b"MZ" and len(head) >= 64:
        (pe_offset,) = struct.unpack_from("<I", head, 0x3C)
        if pe_offset + 4 <= len(head) and head[pe_offset : pe_offset + 4] == b"PE\0\0":
            return "a Windows program"
    # Magic numbers alone are four bytes that random data (tensor weights)
    # can start with, so the header fields after them must make sense too.
    if head[:4] == b"\x7fELF" and len(head) >= 52 and head[4] in (1, 2) and head[5] in (1, 2) and head[6] == 1:
        return "a Linux program"
    macho = {b"\xcf\xfa\xed\xfe": "<", b"\xce\xfa\xed\xfe": "<", b"\xfe\xed\xfa\xcf": ">", b"\xfe\xed\xfa\xce": ">"}
    if head[:4] in macho and len(head) >= 28:
        _cpu, _sub, filetype, ncmds = struct.unpack_from(macho[head[:4]] + "iIII", head, 4)
        if 1 <= filetype <= 12 and 0 < ncmds < 10_000:
            return "a macOS program"
    if head[:4] == b"\xca\xfe\xba\xbe" and len(head) >= 8:
        (count,) = struct.unpack_from(">I", head, 4)
        if 1 <= count <= 80:  # fat binary architecture count, or a Java class version
            return "a macOS program or Java class"
    if re.match(rb"#! ?/[\w.+-]+(/[\w.+-]+)*", head[:256]):
        return "a script"
    return None


def _suffixes(name: str) -> list[str]:
    return [s.lower() for s in PurePosixPath(name.replace("\\", "/")).suffixes]


# --------------------------------------------------------------------- names and disguises


def check_name(name: str) -> list[Finding]:
    """File-name tricks: right-to-left overrides and double extensions."""
    findings: list[Finding] = []
    if any(ch in BIDI_CONTROLS for ch in name):
        findings.append(
            Finding(
                DANGEROUS,
                "file name hides its real extension with right-to-left text control characters, a classic malware trick",
            )
        )
    suffixes = _suffixes(name)
    if len(suffixes) >= 2 and suffixes[-1] in EXECUTABLE_EXTENSIONS and suffixes[-2] in INERT_EXTENSIONS:
        findings.append(Finding(DANGEROUS, f"double extension: looks like a {suffixes[-2]} file but is a {suffixes[-1]} program"))
    elif suffixes and suffixes[-1] in EXECUTABLE_EXTENSIONS:
        findings.append(Finding(WARNING, f"{suffixes[-1]} file: a program that runs when opened"))
    return findings


def check_disguise(name: str, head: bytes) -> list[Finding]:
    """A program inside a file whose name says it is data."""
    kind = executable_kind(head)
    if not kind:
        return []
    suffixes = _suffixes(name)
    ext = suffixes[-1] if suffixes else ""
    if ext in EXECUTABLE_EXTENSIONS:
        return []  # honest program; check_name already reported it
    if kind == "a script":
        if ext in INERT_EXTENSIONS:
            return [Finding(WARNING, f"named like a {ext} file but starts like a script (#!)")]
        return []
    return [Finding(DANGEROUS, f"disguised program: named like {'a ' + ext + ' file' if ext else 'data'} but is actually {kind}")]


# --------------------------------------------------------------------- archives


def check_zip(path) -> list[Finding]:
    findings: list[Finding] = []
    try:
        with open_binary(path) as fh, zipfile.ZipFile(fh) as zf:
            members = zf.infolist()
            if len(members) > MAX_ARCHIVE_MEMBERS:
                findings.append(
                    Finding(WARNING, f"archive has {len(members)} entries; only the first {MAX_ARCHIVE_MEMBERS} were inspected")
                )
                members = members[:MAX_ARCHIVE_MEMBERS]
            total = 0
            names = Counter()
            for info in members:
                total += info.file_size
                names[info.filename] += 1
                if _unsafe_member(info.filename):
                    findings.append(
                        Finding(
                            DANGEROUS, f"archive entry {info.filename!r} would be written outside the folder it is extracted to"
                        )
                    )
                if (info.external_attr >> 16) & 0o170000 == 0o120000:
                    findings.append(
                        Finding(
                            WARNING,
                            f"archive entry {info.filename!r} is a symbolic link; extracting it can point outside the folder",
                        )
                    )
                if (
                    info.compress_size
                    and info.file_size / info.compress_size > 10 * BOMB_RATIO
                    and info.file_size > BOMB_TOTAL // 16
                ):
                    findings.append(
                        Finding(
                            WARNING,
                            f"archive entry {info.filename!r} expands {info.file_size // info.compress_size}x: possible zip bomb",
                        )
                    )
                findings.extend(f.within(info.filename) for f in check_name(info.filename))
                if info.filename.lower().endswith("vbaproject.bin"):
                    findings.append(Finding(WARNING, "Office document with macros: code that runs if you enable editing/content"))
                if info.flag_bits & 0x1 or info.is_dir() or not info.file_size:
                    continue
                with zf.open(info) as member:
                    head = member.read(4096)
                findings.extend(f.within(info.filename) for f in check_disguise(info.filename, head))
            archive_size = size_of(path)
            if total > BOMB_TOTAL and total > BOMB_RATIO * max(archive_size, 1):
                findings.append(
                    Finding(
                        WARNING,
                        f"archive expands to {total // (1024 * 1024)} MiB from {archive_size // 1024} KiB: possible zip bomb",
                    )
                )
            duplicates = [n for n, c in names.items() if c > 1]
            if duplicates:
                findings.append(
                    Finding(WARNING, f"archive has duplicate entries ({duplicates[0]!r}...): tools disagree on which one is used")
                )
            if any(info.flag_bits & 0x1 for info in members):
                findings.append(Finding(INFO, "archive has password-protected entries that could not be inspected"))
    except (zipfile.BadZipFile, NotImplementedError, OSError, RuntimeError, EOFError) as exc:
        findings.append(Finding(WARNING, f"archive could not be inspected ({type(exc).__name__}); contents unverified"))
    return findings


def check_tar(path: Path) -> list[Finding]:
    findings: list[Finding] = []
    try:
        with tarfile.open(path, "r:*") as tf:
            for count, member in enumerate(tf):
                if count >= MAX_ARCHIVE_MEMBERS:
                    findings.append(
                        Finding(WARNING, f"archive has more than {MAX_ARCHIVE_MEMBERS} entries; the rest were not inspected")
                    )
                    break
                if _unsafe_member(member.name):
                    findings.append(
                        Finding(
                            DANGEROUS, f"archive entry {member.name!r} would be written outside the folder it is extracted to"
                        )
                    )
                if (member.issym() or member.islnk()) and _unsafe_member(member.linkname):
                    findings.append(
                        Finding(DANGEROUS, f"archive entry {member.name!r} links to {member.linkname!r}, outside the folder")
                    )
                elif member.issym() or member.islnk():
                    findings.append(Finding(INFO, f"archive entry {member.name!r} is a link"))
                if member.isdev():
                    findings.append(Finding(WARNING, f"archive entry {member.name!r} is a device file"))
                findings.extend(f.within(member.name) for f in check_name(member.name))
    except (tarfile.TarError, OSError, EOFError) as exc:
        findings.append(Finding(WARNING, f"archive could not be inspected ({type(exc).__name__}); contents unverified"))
    return findings


# --------------------------------------------------------------------- documents


_PDF_ACTIONS = re.compile(rb"/(JavaScript|JS|Launch|EmbeddedFile|SubmitForm|ImportData)\b")
_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_OLE_MACRO = re.compile(rb"_VBA_PROJECT|V\x00B\x00A\x00P\x00r\x00o\x00j\x00e\x00c\x00t|Attribut\x00e VB_Name")


def check_pdf(path: Path) -> list[Finding]:
    actions = set()
    for block in _stream(path, MAX_STREAM_SCAN):
        actions.update(m.group(1).decode() for m in _PDF_ACTIONS.finditer(block))
    if not actions:
        return []
    severity = DANGEROUS if "Launch" in actions else WARNING
    return [
        Finding(
            severity,
            f"PDF with active content ({', '.join(sorted(actions))}): it can run code or open programs/links when viewed",
        )
    ]


def check_ole(path: Path) -> list[Finding]:
    if _search(path, _OLE_MACRO):
        return [Finding(WARNING, "Office document with macros: code that runs if you enable editing/content")]
    return []


# --------------------------------------------------------------------- AI formats that run code


_KERAS_LAMBDA = re.compile(rb'"class_name"\s*:\s*"(?:Lambda|__lambda__)"')
_KERAS_MODULE = re.compile(rb'"module"\s*:\s*"([^"]{1,200})"')


# Keras resolves "module" + "class_name" from the config to a Python object
# and calls it. safe_mode only blocks Lambda layers, so a config naming a
# function elsewhere (keras.utils.get_file, keras.config.
# enable_unsafe_deserialization, anything in builtins or os) still runs it:
# CVE-2025-8747, CVE-2025-9906.
_KERAS_UNSAFE_PREFIXES = (
    "keras.config", "keras.utils", "keras.saving", "keras.backend",
    "keras.src.utils", "keras.src.saving", "keras.src.backend", "keras.src.config",
    "tensorflow.io", "tf.io",
)  # fmt: skip
_KERAS_UNSAFE_ROOTS = frozenset(
    {
        "builtins", "os", "posix", "nt", "subprocess", "sys", "importlib", "shutil", "socket", "pickle",
        "marshal", "ctypes", "runpy", "pty", "code", "urllib", "requests", "http", "io", "pathlib", "tempfile",
    }
)  # fmt: skip
# Modules whose plain functions a config may legitimately name.
_KERAS_FUNCTION_HOMES = ("activations", "initializers", "losses", "metrics", "regularizers", "constraints", "ops")
_KERAS_ROOTS = ("keras", "tensorflow", "tf_keras", "tf")


def _keras_module_severity(module: str) -> str | None:
    root = module.split(".")[0]
    if root in _KERAS_UNSAFE_ROOTS or any(module == p or module.startswith(p + ".") for p in _KERAS_UNSAFE_PREFIXES):
        return DANGEROUS
    return None if root in _KERAS_ROOTS else WARNING


def _keras_custom_modules(modules: set[str]) -> list[Finding]:
    unsafe = sorted(m for m in modules if _keras_module_severity(m) == DANGEROUS)
    odd = sorted(m for m in modules if _keras_module_severity(m) == WARNING)
    findings = []
    if unsafe:
        findings.append(
            Finding(
                DANGEROUS,
                f"Keras model names code outside its layers ({', '.join(unsafe[:3])}): "
                "loading it calls that code, even in safe mode",
            )
        )
    if odd:
        findings.append(Finding(WARNING, f"Keras model refers to custom code ({', '.join(odd[:3])}); loading imports it"))
    return findings


def _keras_function_home(module: object) -> bool:
    parts = module.split(".") if isinstance(module, str) else []
    return bool(parts) and parts[0] in _KERAS_ROOTS and any(p in _KERAS_FUNCTION_HOMES for p in parts[1:])


def check_keras_config(config: object) -> list[Finding]:
    findings: list[Finding] = []
    modules: set[str] = set()
    functions: set[str] = set()
    lambdas = 0
    stack = [config]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            kind = node.get("class_name")
            if kind in ("Lambda", "__lambda__"):
                lambdas += 1
            if isinstance(node.get("module"), str):
                modules.add(node["module"])
            if (kind == "function" or node.get("registered_name") == "function") and not _keras_function_home(node.get("module")):
                functions.add(f"{node.get('module') or '?'}.{node.get('config') if isinstance(node.get('config'), str) else '?'}")
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    if lambdas:
        findings.append(
            Finding(DANGEROUS, f"Keras model with {lambdas} Lambda layer(s): loading it can run arbitrary Python code")
        )
    if functions:
        findings.append(
            Finding(
                DANGEROUS,
                f"Keras model asks the loader to call a function ({', '.join(sorted(functions)[:3])}): "
                "that runs code when it is loaded, even in safe mode",
            )
        )
    return findings + _keras_custom_modules(modules)


def check_keras_zip(path: Path) -> list[Finding]:
    try:
        with zipfile.ZipFile(path) as zf:
            info = zf.getinfo("config.json")
            if info.file_size > MAX_CONFIG_BYTES:
                return [Finding(WARNING, "Keras config too large to inspect")]
            return check_keras_config(json.loads(zf.read(info)))
    except KeyError:
        return [Finding(WARNING, ".keras file has no config.json; contents unverified")]
    except (zipfile.BadZipFile, ValueError, RecursionError, OSError) as exc:
        return [Finding(WARNING, f"Keras file could not be inspected ({type(exc).__name__}); contents unverified")]


def check_keras_h5(path: Path) -> list[Finding]:
    findings: list[Finding] = []
    lambdas = 0
    modules: set[str] = set()
    for block in _stream(path, MAX_STREAM_SCAN):
        lambdas = max(lambdas, len(_KERAS_LAMBDA.findall(block)))
        modules.update(m.decode("utf-8", "replace") for m in _KERAS_MODULE.findall(block))
    if lambdas:
        findings.append(Finding(DANGEROUS, "Keras model with Lambda layer(s): loading it can run arbitrary Python code"))
    return findings + _keras_custom_modules(modules)


_ONNX_LOCATION = re.compile(rb"\x0a\x08location\x12")


def check_onnx(path: Path) -> list[Finding]:
    """External-data paths in an ONNX model (field `location` of StringStringEntryProto)."""
    bad: set[str] = set()
    external: set[str] = set()
    for block in _stream(path, MAX_STREAM_SCAN):
        for match in _ONNX_LOCATION.finditer(block):
            pos, length, shift = match.end(), 0, 0
            while pos < len(block) and shift < 35:  # protobuf varint
                byte = block[pos]
                length |= (byte & 0x7F) << shift
                pos += 1
                shift += 7
                if not byte & 0x80:
                    break
            if length > 4096 or pos + length > len(block):
                continue
            location = block[pos : pos + length].decode("utf-8", "replace")
            (bad if _unsafe_member(location) else external).add(location)
    findings = [
        Finding(DANGEROUS, f"ONNX model reads external data from '{loc}', outside its folder: loading it can read any file")
        for loc in sorted(bad)
    ]
    if external:
        findings.append(Finding(INFO, f"ONNX model keeps weights in external file(s): {', '.join(sorted(external)[:3])}"))
    return findings


# --------------------------------------------------------------------- secrets and personal data

SECRET_PATTERNS: dict[str, re.Pattern[bytes]] = {
    "private key": re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
    "AWS access key": re.compile(rb"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])"),
    "GitHub token": re.compile(rb"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})"),
    "OpenAI/Anthropic API key": re.compile(rb"(?<![A-Za-z0-9_-])sk-(?:proj-|ant-[a-z0-9]+-)?[A-Za-z0-9_-]{32,}"),
    "Google API key": re.compile(rb"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"),
    "Hugging Face token": re.compile(rb"(?<![A-Za-z0-9_])hf_[A-Za-z]{34}(?![A-Za-z0-9])"),
    "Slack token": re.compile(rb"(?<![A-Za-z0-9])xox[abprs]-[A-Za-z0-9-]{10,}"),
    "Stripe live key": re.compile(rb"(?<![A-Za-z0-9])[rs]k_live_[0-9A-Za-z]{20,}"),
}
_CPF = re.compile(rb"(?<![\d.])(\d{3})\.(\d{3})\.(\d{3})-(\d{2})(?![\d-])")
# Not after "digit." (the decimals of 0.9123456789012345, common in model cards
# and tokenizer scores) and not before more decimals or an exponent.
# Digits run together, or in the groups printed on cards (4-4-4-4[-3], Amex 4-6-5).
# Free spacing would match any list of small numbers (SVG paths, token ids).
_CARD = re.compile(
    rb"(?<![\d-])(?<!\d\.)"
    rb"(?:\d{13,19}|\d{4}([ -])\d{4}\1\d{4}\1\d{4}(?:\1\d{3})?|\d{4}([ -])\d{6}\2\d{5})"
    rb"(?![\d-])(?!\.\d)(?![eE][-+]?\d)"
)

# Where a match of each pattern can start, found without the lookbehinds that
# keep the patterns above from using the regex engine's fast scan: (fast
# pattern, bytes from the start of a match to where it matches). Every match
# starts at such a place; see _matches, and the tests that compare the two.
_SECRET_STARTS: dict[str, tuple[re.Pattern[bytes], int]] = {
    "private key": (re.compile(rb"-----BEGIN "), 0),
    "AWS access key": (re.compile(rb"AKIA|ASIA"), 0),
    "GitHub token": (re.compile(rb"gh[pousr]_|github_pat_"), 0),
    "OpenAI/Anthropic API key": (re.compile(rb"sk-"), 0),
    "Google API key": (re.compile(rb"AIza"), 0),
    "Hugging Face token": (re.compile(rb"hf_"), 0),
    "Slack token": (re.compile(rb"xox[abprs]-"), 0),
    "Stripe live key": (re.compile(rb"k_live_"), 1),
}
_CPF_START = re.compile(rb"\d{3}\.\d{3}\.\d{3}-\d{2}")
_CARD_START = re.compile(rb"\d{4}[\d -]")


def _matches(pattern: re.Pattern[bytes], start: re.Pattern[bytes], block: bytes, shift: int = 0) -> Iterator[re.Match[bytes]]:
    """The same matches as ``pattern.finditer(block)``, found much faster.

    ``start`` must match, ``shift`` bytes later, wherever ``pattern`` can
    match. Then the leftmost place ``start`` finds is the leftmost place a
    match can begin, and ``pattern.match`` there (it still sees the bytes
    before, for its lookbehinds) decides as ``finditer`` would.
    """
    pos = 0
    while True:
        candidate = start.search(block, pos + shift)
        if candidate is None:
            return
        at = candidate.start() - shift
        match = pattern.match(block, at)
        if match:
            yield match
            pos = max(match.end(), at + 1)
        else:
            pos = at + 1


def valid_cpf(digits: str) -> bool:
    if len(digits) != 11 or len(set(digits)) == 1:
        return False
    nums = [int(d) for d in digits]
    for size in (9, 10):
        check = sum(n * w for n, w in zip(nums[:size], range(size + 1, 1, -1), strict=True)) * 10 % 11 % 10
        if check != nums[size]:
            return False
    return True


def valid_card(digits: str) -> bool:
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    if not re.match(r"4|5[1-5]|2[2-7]|3[47]|6(?:011|5)", digits):
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def _count(n: int, kind: str) -> str:
    """'an AWS access key', '3 AWS access keys'."""
    if n == 1:
        return ("an " if kind[:1].lower() in "aeiou" else "a ") + kind
    return f"{n} {kind}s"


def check_secrets(path: Path, personal: bool = True) -> list[Finding]:
    """Secrets and personal data. Reports kinds and counts, never the values.

    personal=False skips card and CPF numbers: in binary files (weights,
    pickles) long digit runs are object ids and raw numbers, not people's data.
    """
    # Sets, not counters: blocks overlap, so the same match can be seen twice.
    secrets: dict[str, set[bytes]] = {kind: set() for kind in SECRET_PATTERNS}
    cpfs: set[bytes] = set()
    cards: set[bytes] = set()
    for block in _stream(path, MAX_TEXT_SCAN):
        for kind, pattern in SECRET_PATTERNS.items():
            start, shift = _SECRET_STARTS[kind]
            secrets[kind].update(m.group(0) for m in _matches(pattern, start, block, shift))
        if not personal:
            continue
        cpfs.update(m.group(0) for m in _matches(_CPF, _CPF_START, block) if valid_cpf(b"".join(m.groups()).decode()))
        for m in _matches(_CARD, _CARD_START, block):
            digits = re.sub(rb"\D", b"", m.group(0)).decode()
            if valid_card(digits):
                cards.add(digits.encode())
    findings = [
        Finding(
            WARNING,
            f"contains {_count(len(found), kind)}: anyone who gets this file can use it",
        )
        for kind, found in sorted(secrets.items())
        if found
    ]
    if cpfs:
        findings.append(
            Finding(
                WARNING,
                f"contains {len(cpfs)} CPF number(s): personal data; seal it with --sensitive or remove it before sharing",
            )
        )
    if cards:
        findings.append(Finding(WARNING, f"contains {len(cards)} payment card number(s): personal data that must not be shared"))
    return findings


# --------------------------------------------------------------------- entry point


def scan_content(path: Path, name: str, head: bytes) -> list[Finding]:
    """Every content check that applies to this file. Never raises for a bad file."""
    findings = check_name(name) + check_disguise(name, head)
    suffixes = _suffixes(name)
    ext = suffixes[-1] if suffixes else ""
    try:
        if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
            findings += check_zip(path)
            if ext == ".keras":
                findings += check_keras_zip(path)
        elif "".join(suffixes[-2:]).endswith(TAR_SUFFIXES) or head[257:262] == b"ustar":
            findings += check_tar(path)
        if head.startswith(b"\x89HDF\r\n\x1a\n") or ext in (".h5", ".hdf5"):
            findings += check_keras_h5(path)
        if ext == ".onnx":
            findings += check_onnx(path)
        if head.startswith(b"%PDF"):
            findings += check_pdf(path)
        if head.startswith(_OLE_MAGIC):
            findings += check_ole(path)
        # Numbers in drawings are coordinates, not people's data; secrets are still looked for.
        personal = b"\x00" not in head and not head.startswith(b"\x80") and ext != ".svg"
        findings += check_secrets(path, personal=personal)
    except OSError as exc:
        findings.append(Finding(WARNING, f"could not read the file ({type(exc).__name__}); contents unverified"))
    return findings
