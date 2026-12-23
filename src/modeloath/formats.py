"""Checks for model formats and project files that hide behaviour outside the weights.

These are the places a file can be "just data" to a pickle scanner and still
change what happens when it is used:

- GGUF files and Hugging Face tokenizer configs carry a chat template, a
  Jinja program rendered on every conversation. It can reach Python internals
  (code execution in unsandboxed renderers) or quietly add instructions.
- Hugging Face configs can point at Python files to run (``auto_map``).
- TensorFlow, TFLite and ONNX graphs can hold operators that run Python or
  read and write files.
- 7z and RAR archives cannot be opened here, so a model packed in one would
  otherwise pass unchecked.
- ``package.json`` install hooks and Python ``.pth`` path files run code the
  moment a project is installed or Python starts.

Nothing is executed, rendered or extracted: these are bounded reads only.
"""

from __future__ import annotations

import json
import re
import struct
from pathlib import Path, PurePosixPath

from .content import MAX_CONFIG_BYTES, MAX_STREAM_SCAN, _stream
from .findings import DANGEROUS, WARNING, Finding, system_error, unreadable
from .prompts import hidden_in_text
from .source import open_binary, size_of

MAX_TEMPLATE_BYTES = 4 * 1024 * 1024
MAX_GGUF_KEYS = 1_000_000
MAX_GGUF_ITEMS = 3_000_000  # strings walked inside arrays (vocabularies are a few hundred thousand)

# ------------------------------------------------------------------ chat templates

# Python internals reachable from Jinja: the classic template-injection route
# to code execution (``x.__class__.__mro__...``, ``lipsum.__globals__``).
_TEMPLATE_CODE = [
    (re.compile(r"__\w+__"), "Python internals"),
    (re.compile(r"\|\s*attr\s*\("), "the attr() filter"),
    (re.compile(r"\\x5f|\\u005f|\\137", re.IGNORECASE), "escaped underscores"),
    (re.compile(r"\b(?:os|subprocess|sys|importlib|builtins|socket|shutil|pty)\s*[.\[]"), "system modules"),
    (re.compile(r"\b(?:eval|exec|popen|compile|getattr|__import__)\s*\("), "code-running calls"),
]
_TEMPLATE_URL = re.compile(r"https?://[^\s'\"<>)}]{4,}", re.IGNORECASE)


def check_chat_template(text: str, where: str = "chat template") -> list[Finding]:
    """A chat template is a program: flag ones that reach for code, or carry web addresses."""
    findings: list[Finding] = []
    hits = sorted({label for pattern, label in _TEMPLATE_CODE if pattern.search(text)})
    if hits:
        findings.append(
            Finding(
                DANGEROUS,
                f"{where} uses {', '.join(hits)}: rendering it can run code on the machine that loads the model",
            )
        )
    findings += hidden_in_text(text, strict=True, where=where)
    if _TEMPLATE_URL.search(text):
        findings.append(
            Finding(
                WARNING,
                f"{where} contains a web address: a template can silently add text or links to every conversation",
            )
        )
    return findings


# ------------------------------------------------------------------ GGUF


class _Malformed(Exception):
    pass


_GGUF_FIXED = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}
_GGUF_STRING, _GGUF_ARRAY = 8, 9


class _Gguf:
    def __init__(self, fh, size: int) -> None:
        self.fh, self.size, self.items = fh, size, 0
        self.templates: list[tuple[str, str]] = []
        self.oversize = False

    def read(self, n: int) -> bytes:
        data = self.fh.read(n)
        if len(data) != n:
            raise _Malformed
        return data

    def u32(self) -> int:
        return struct.unpack("<I", self.read(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.read(8))[0]

    def skip(self, n: int) -> None:
        if n < 0 or n > self.size - self.fh.tell():
            raise _Malformed
        self.fh.seek(n, 1)

    def string(self, keep: bool, limit: int = MAX_TEMPLATE_BYTES) -> str | None:
        n = self.u64()
        if n > self.size - self.fh.tell():
            raise _Malformed
        if not keep:
            self.fh.seek(n, 1)
            return None
        if n > limit:
            self.oversize = True
            self.fh.seek(n, 1)
            return None
        return self.read(n).decode("utf-8", "replace")

    def value(self, key: str, vtype: int, keep: bool, depth: int = 0) -> None:
        if vtype in _GGUF_FIXED:
            self.skip(_GGUF_FIXED[vtype])
        elif vtype == _GGUF_STRING:
            text = self.string(keep)
            if text is not None:
                self.templates.append((key, text))
        elif vtype == _GGUF_ARRAY and depth < 4:
            itype, count = self.u32(), self.u64()
            if itype in _GGUF_FIXED:
                self.skip(count * _GGUF_FIXED[itype])
            elif itype in (_GGUF_STRING, _GGUF_ARRAY):
                self.items += count
                if self.items > MAX_GGUF_ITEMS:
                    raise _Malformed
                for _ in range(count):
                    self.value(key, itype, keep, depth + 1)
            else:
                raise _Malformed
        else:
            raise _Malformed


def check_gguf(path) -> list[Finding]:
    """Read GGUF metadata and inspect every chat template it carries."""
    size = size_of(path)
    try:
        with open_binary(path) as fh:
            if fh.read(4) != b"GGUF":
                return [Finding(WARNING, "file does not start with the GGUF magic")]
            gguf = _Gguf(fh, size)
            version = gguf.u32()
            if version not in (2, 3):
                return [Finding(WARNING, f"GGUF version {version} is not supported; its chat template was not inspected")]
            gguf.u64()  # tensor count
            keys = gguf.u64()
            if keys > MAX_GGUF_KEYS:
                raise _Malformed
            for _ in range(keys):
                key = gguf.string(True, limit=65535)
                if key is None:
                    raise _Malformed
                gguf.value(key, gguf.u32(), "chat_template" in key)
    except (_Malformed, struct.error, OSError, RecursionError) as exc:
        if blocked := system_error(exc):
            return [unreadable(blocked)]
        return [Finding(WARNING, "GGUF metadata is malformed; its chat template could not be inspected")]
    findings: list[Finding] = []
    for key, text in gguf.templates:
        findings += check_chat_template(text, f"chat template ({key})")
    if gguf.oversize:
        findings.append(Finding(WARNING, "GGUF chat template is too large to inspect"))
    return findings


# ------------------------------------------------------------------ Hugging Face configs


def _templates_in(config: object) -> list[str]:
    value = config.get("chat_template") if isinstance(config, dict) else None
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):  # [{"name": ..., "template": ...}, ...]
        return [item["template"] for item in value if isinstance(item, dict) and isinstance(item.get("template"), str)]
    return []


def _auto_map_targets(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [t for item in value for t in _auto_map_targets(item)]
    if isinstance(value, dict):
        return [t for item in value.values() for t in _auto_map_targets(item)]
    return []


def check_hf_config(path: Path) -> list[Finding]:
    """tokenizer_config.json / config.json: chat templates and custom-code pointers."""
    if path.stat().st_size > MAX_CONFIG_BYTES:
        return []
    raw = path.read_bytes()
    if b'"chat_template"' not in raw and b'"auto_map"' not in raw:
        return []
    try:
        config = json.loads(raw)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return [Finding(WARNING, "config is not valid JSON; its chat template and custom-code settings were not inspected")]
    findings: list[Finding] = []
    for text in _templates_in(config):
        findings += check_chat_template(text)
    targets = _auto_map_targets(config.get("auto_map")) if isinstance(config, dict) else []
    if targets:
        remote = sorted(t for t in targets if "--" in t)
        detail = f"code from another repository ({remote[0]})" if remote else f"Python files next to it ({sorted(targets)[0]})"
        findings.append(
            Finding(
                WARNING,
                f"config points at custom code (auto_map): loading with trust_remote_code=True runs {detail}",
            )
        )
    return findings


def check_template_file(path: Path) -> list[Finding]:
    if path.stat().st_size > MAX_TEMPLATE_BYTES:
        return [Finding(WARNING, "chat template is too large to inspect")]
    return check_chat_template(path.read_bytes().decode("utf-8", "replace"))


# ------------------------------------------------------------------ graph operators


def _op_pattern(names: list[str], tags: bytes) -> re.Pattern[bytes]:
    """Protobuf strings: a field tag, a one-byte length, then the operator name."""
    options = b"|".join(re.escape(bytes([len(n)]) + n.encode()) for n in names)
    return re.compile(b"[" + re.escape(tags) + b"](" + options + b")")


_TF_OPS = {
    "PyFunc": (DANGEROUS, "runs Python code"),
    "PyFuncStateless": (DANGEROUS, "runs Python code"),
    "EagerPyFunc": (DANGEROUS, "runs Python code"),
    "WriteFile": (DANGEROUS, "writes files on the machine that runs the model"),
    "ReadFile": (WARNING, "reads files from the machine that runs the model"),
    "MatchingFiles": (WARNING, "lists files on the machine that runs the model"),
}
# NodeDef.op is field 2 (tag 0x12); OpDef.name is field 1 (tag 0x0a).
_TF_PATTERN = _op_pattern(list(_TF_OPS), b"\x12\x0a")


def check_tf_graph(path: Path) -> list[Finding]:
    """TensorFlow SavedModel / GraphDef (.pb): operators that reach outside the model."""
    seen: set[str] = set()
    for block in _stream(path, MAX_STREAM_SCAN):
        seen.update(m.group(1)[1:].decode() for m in _TF_PATTERN.finditer(block))
    return [Finding(_TF_OPS[op][0], f"TensorFlow graph uses the {op} operator, which {_TF_OPS[op][1]}") for op in sorted(seen)]


_TFLITE_OPS = {
    b"FlexPyFunc": (DANGEROUS, "runs Python code"),
    b"FlexEagerPyFunc": (DANGEROUS, "runs Python code"),
    b"FlexWriteFile": (DANGEROUS, "writes files on the machine that runs the model"),
    b"FlexReadFile": (WARNING, "reads files from the machine that runs the model"),
}
_TFLITE_PATTERN = re.compile(b"|".join(re.escape(op) for op in sorted(_TFLITE_OPS, key=len, reverse=True)))


def check_tflite(path: Path, head: bytes) -> list[Finding]:
    if head[4:8] != b"TFL3":
        return [Finding(WARNING, "file does not have the TFLite identifier")]
    seen: set[bytes] = set()
    for block in _stream(path, MAX_STREAM_SCAN):
        seen.update(_TFLITE_PATTERN.findall(block))
    return [
        Finding(_TFLITE_OPS[op][0], f"TFLite model uses the {op.decode()} operator, which {_TFLITE_OPS[op][1]}")
        for op in sorted(seen)
    ]


# NodeProto.op_type is field 4 (tag 0x22).
_ONNX_PYOP = _op_pattern(["PyOp", "PyCustomOpDef"], b"\x22")


def check_onnx_ops(path: Path) -> list[Finding]:
    for block in _stream(path, MAX_STREAM_SCAN):
        if _ONNX_PYOP.search(block):
            return [Finding(WARNING, "ONNX model uses a Python operator (PyOp): running it calls Python code outside the model")]
    return []


# ------------------------------------------------------------------ archives we cannot open

_OPAQUE_ARCHIVES = ((b"7z\xbc\xaf\x27\x1c", "7z", (".7z",)), (b"Rar!\x1a\x07", "RAR", (".rar",)))
_DATA_EXTENSIONS = frozenset(
    {
        ".safetensors", ".pt", ".pth", ".bin", ".ckpt", ".pkl", ".pickle", ".joblib", ".onnx", ".gguf", ".h5",
        ".keras", ".npy", ".npz", ".tflite", ".pb", ".csv", ".tsv", ".json", ".jsonl", ".parquet", ".txt",
    }
)  # fmt: skip


def check_opaque_archive(name: str, head: bytes) -> list[Finding]:
    ext = PurePosixPath(name.replace("\\", "/")).suffix.lower()
    for magic, kind, honest in _OPAQUE_ARCHIVES:
        if not head.startswith(magic):
            continue
        if ext in honest:
            return [
                Finding(
                    WARNING,
                    f"{kind} archive: modeloath cannot look inside it, so its contents are unverified; "
                    "extract it in an empty folder and check the result",
                    unchecked=True,
                )
            ]
        severity = DANGEROUS if ext in _DATA_EXTENSIONS else WARNING
        return [
            Finding(
                severity,
                f"named like a {ext or 'plain'} file but is a {kind} archive that modeloath cannot open: "
                "a known way to hide a malicious model from scanners",
                unchecked=True,
            )
        ]
    return []


# ------------------------------------------------------------------ project files that run on install

_NPM_HOOKS = ("preinstall", "install", "postinstall", "prepare")
_PTH_CODE = re.compile(rb"^[ \t]*import[ \t]", re.MULTILINE)


def check_package_json(path: Path) -> list[Finding]:
    if path.stat().st_size > MAX_CONFIG_BYTES:
        return []
    try:
        scripts = json.loads(path.read_bytes()).get("scripts")
    except (UnicodeDecodeError, ValueError, RecursionError, AttributeError):
        return []
    hooks = [h for h in _NPM_HOOKS if isinstance(scripts, dict) and isinstance(scripts.get(h), str) and scripts[h].strip()]
    if not hooks:
        return []
    return [
        Finding(
            WARNING,
            f"package.json runs a command on install ({', '.join(hooks)}): read it before running npm install",
        )
    ]


def check_pth_text(head: bytes) -> list[Finding]:
    """A text .pth file is a Python path file: lines starting with ``import`` run at every startup."""
    if b"\x00" in head or head.startswith((b"PK", b"\x80")) or not _PTH_CODE.search(head):
        return []
    return [Finding(DANGEROUS, "Python path file (.pth) with an import line: it runs code every time Python starts")]


# ------------------------------------------------------------------ entry point


def scan_formats(path: Path, name: str, head: bytes) -> list[Finding]:
    """Every check in this module that applies to the file. Never raises for a bad file."""
    pure = PurePosixPath(name.replace("\\", "/"))
    ext, base = pure.suffix.lower(), pure.name.lower()
    findings = check_opaque_archive(name, head)
    try:
        if ext == ".gguf" and head.startswith(b"GGUF"):
            findings += check_gguf(path)
        elif ext == ".jinja":
            findings += check_template_file(path)
        elif base == "package.json":
            findings += check_package_json(path)
        elif ext == ".json":
            findings += check_hf_config(path)
        elif ext == ".pb":
            findings += check_tf_graph(path)
        elif ext == ".tflite":
            findings += check_tflite(path, head)
        elif ext == ".onnx":
            findings += check_onnx_ops(path)
        elif ext == ".pth":
            findings += check_pth_text(head)
    except OSError as exc:
        findings.append(unreadable(exc))
    return findings
