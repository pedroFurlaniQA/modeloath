"""Static checks for AI model and dataset files.

Nothing here ever loads or unpickles a file. Pickle streams are walked
opcode by opcode with ``pickletools`` to find which Python callables they
would import, because importing and calling arbitrary callables is how a
malicious checkpoint runs code on the machine that loads it.
"""

from __future__ import annotations

import io
import json
import pickletools
import struct
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath

DANGEROUS = "dangerous"
WARNING = "warning"
INFO = "info"

MAX_PICKLE_BYTES = 256 * 1024 * 1024
MAX_SAFETENSORS_HEADER = 100 * 1024 * 1024

MODEL_EXTENSIONS = frozenset(
    {
        ".safetensors",
        ".pt",
        ".pth",
        ".bin",
        ".ckpt",
        ".pkl",
        ".pickle",
        ".joblib",
        ".onnx",
        ".gguf",
        ".h5",
        ".keras",
        ".npy",
        ".npz",
        ".tflite",
    }
)
DATASET_EXTENSIONS = frozenset({".csv", ".tsv", ".jsonl", ".parquet", ".arrow", ".feather", ".tfrecord", ".avro"})
PICKLE_EXTENSIONS = frozenset({".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".joblib"})


@dataclass(frozen=True)
class Finding:
    severity: str  # "dangerous" | "warning" | "info"
    message: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def classify(path: str) -> str:
    """Return "model", "dataset" or "other" from the file extension."""
    ext = PurePosixPath(path).suffix.lower()
    if ext in MODEL_EXTENSIONS:
        return "model"
    if ext in DATASET_EXTENSIONS:
        return "dataset"
    return "other"


# --------------------------------------------------------------------------
# Pickle scanning
# --------------------------------------------------------------------------

# Modules whose import inside a pickle is a strong sign of code execution,
# file or network access.
_DANGEROUS_MODULES = frozenset(
    {
        "os",
        "posix",
        "nt",
        "subprocess",
        "sys",
        "socket",
        "shutil",
        "runpy",
        "importlib",
        "pty",
        "ctypes",
        "code",
        "codeop",
        "pdb",
        "webbrowser",
        "multiprocessing",
        "asyncio",
        "threading",
        "signal",
        "marshal",
        "pickle",
        "_pickle",
        "dill",
        "cloudpickle",
        "requests",
        "urllib",
        "http",
        "ftplib",
        "smtplib",
        "telnetlib",
        "tempfile",
        "glob",
        "pathlib",
        "io",
        "_io",
        "zipimport",
        "operator",
        "types",
    }
)
_DANGEROUS_BUILTINS = frozenset(
    {
        "eval",
        "exec",
        "compile",
        "open",
        "__import__",
        "getattr",
        "setattr",
        "delattr",
        "globals",
        "locals",
        "vars",
        "input",
        "breakpoint",
        "exit",
        "quit",
    }
)
_SAFE_BUILTINS = frozenset(
    {
        "set",
        "frozenset",
        "dict",
        "list",
        "tuple",
        "bytearray",
        "bytes",
        "complex",
        "slice",
        "range",
        "int",
        "float",
        "str",
        "bool",
        "object",
    }
)
# Callables that ordinary PyTorch / NumPy / scikit-learn checkpoints use.
_SAFE_GLOBALS: dict[str, frozenset[str]] = {
    "collections": frozenset({"OrderedDict", "defaultdict"}),
    "_codecs": frozenset({"encode"}),
    "copyreg": frozenset({"_reconstructor"}),
    "copy_reg": frozenset({"_reconstructor"}),
    "torch._utils": frozenset({"_rebuild_tensor", "_rebuild_tensor_v2", "_rebuild_parameter", "_rebuild_parameter_with_state"}),
    "torch": frozenset(
        {
            "FloatStorage",
            "HalfStorage",
            "DoubleStorage",
            "LongStorage",
            "IntStorage",
            "ShortStorage",
            "CharStorage",
            "ByteStorage",
            "BoolStorage",
            "BFloat16Storage",
            "Size",
            "device",
            "float32",
            "float16",
            "bfloat16",
            "float64",
            "int64",
            "int32",
            "int8",
            "uint8",
            "bool",
        }
    ),
    "numpy": frozenset({"ndarray", "dtype"}),
    "numpy.core.multiarray": frozenset({"_reconstruct", "scalar"}),
    "numpy._core.multiarray": frozenset({"_reconstruct", "scalar"}),
}

_STRING_OPS = frozenset({"STRING", "BINSTRING", "SHORT_BINSTRING", "UNICODE", "SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8"})


def _global_severity(module: str | None, name: str | None) -> str | None:
    """Severity for one imported callable, or None when it is known safe."""
    if not module or not name:
        return WARNING
    if module in ("builtins", "__builtin__"):
        if name in _DANGEROUS_BUILTINS:
            return DANGEROUS
        return None if name in _SAFE_BUILTINS else WARNING
    if module.split(".")[0] in _DANGEROUS_MODULES:
        return DANGEROUS
    if name in _SAFE_GLOBALS.get(module, ()):
        return None
    return WARNING


def _imports_in_one_pickle(stream: io.BytesIO) -> set[tuple[str | None, str | None]]:
    """Walk one pickle (up to STOP) and return the (module, name) pairs it imports."""
    imports: set[tuple[str | None, str | None]] = set()
    recent: list[object] = []  # values pushed by string / memo-get opcodes
    memo: dict[int, object] = {}
    for opcode, arg, _pos in pickletools.genops(stream):
        op = opcode.name
        if op in _STRING_OPS:
            recent.append(arg)
        elif op == "MEMOIZE":
            memo[len(memo)] = recent[-1] if recent else None
        elif op in ("PUT", "BINPUT", "LONG_BINPUT"):
            memo[arg] = recent[-1] if recent else None
        elif op in ("GET", "BINGET", "LONG_BINGET"):
            recent.append(memo.get(arg))
        elif op in ("GLOBAL", "INST"):
            module, _, name = str(arg).partition(" ")
            imports.add((module, name))
        elif op == "STACK_GLOBAL":
            if len(recent) >= 2 and isinstance(recent[-2], str) and isinstance(recent[-1], str):
                imports.add((recent[-2], recent[-1]))
            else:
                imports.add((None, None))
    return imports


def scan_pickle_bytes(data: bytes, label: str = "pickle") -> list[Finding]:
    """Report the callables a pickle stream would import when loaded."""
    findings: list[Finding] = []
    imports: set[tuple[str | None, str | None]] = set()
    stream = io.BytesIO(data)
    try:
        # Legacy torch files hold several pickles back to back, followed by
        # raw tensor storage. Keep scanning while another pickle follows.
        while stream.tell() < len(data):
            imports |= _imports_in_one_pickle(stream)
            if data[stream.tell() : stream.tell() + 1] != b"\x80":
                break
    except Exception as exc:  # malformed stream: report, never crash
        findings.append(Finding(WARNING, f"{label}: could not parse pickle stream ({type(exc).__name__}); contents unverified"))

    for module, name in sorted(imports, key=lambda mn: (str(mn[0]), str(mn[1]))):
        severity = _global_severity(module, name)
        if severity == DANGEROUS:
            findings.append(
                Finding(DANGEROUS, f"{label}: imports {module}.{name}, which can run code or touch files/network when loaded")
            )
        elif severity == WARNING:
            if module is None:
                findings.append(Finding(WARNING, f"{label}: imports a callable that could not be resolved statically"))
            else:
                findings.append(
                    Finding(WARNING, f"{label}: imports {module}.{name}, not on the allowlist of known-safe ML callables")
                )
    return findings


def _scan_pickle_file(path: Path) -> list[Finding]:
    if path.stat().st_size > MAX_PICKLE_BYTES:
        return [Finding(WARNING, f"pickle larger than {MAX_PICKLE_BYTES} bytes; not scanned")]
    return scan_pickle_bytes(path.read_bytes(), path.name)


def _scan_zip_checkpoint(path: Path) -> list[Finding]:
    """PyTorch >= 1.6 saves a zip archive whose *.pkl members hold the pickles."""
    findings: list[Finding] = []
    try:
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                if not info.filename.endswith(".pkl"):
                    continue
                if info.file_size > MAX_PICKLE_BYTES:
                    findings.append(Finding(WARNING, f"{info.filename}: pickle too large; not scanned"))
                    continue
                findings.extend(scan_pickle_bytes(zf.read(info), info.filename))
    except zipfile.BadZipFile as exc:
        findings.append(Finding(WARNING, f"malformed zip archive: {exc}"))
    return findings


# --------------------------------------------------------------------------
# Format checks
# --------------------------------------------------------------------------


def check_safetensors(path: Path) -> list[Finding]:
    """Validate the safetensors header: bounds, offsets, no gaps or overlaps."""
    size = path.stat().st_size
    with open(path, "rb") as fh:
        raw = fh.read(8)
        if len(raw) < 8:
            return [Finding(WARNING, "safetensors file too small to hold a header")]
        (header_len,) = struct.unpack("<Q", raw)
        if header_len > MAX_SAFETENSORS_HEADER or 8 + header_len > size:
            return [Finding(WARNING, f"safetensors header length {header_len} is invalid")]
        try:
            header = json.loads(fh.read(header_len))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return [Finding(WARNING, "safetensors header is not valid JSON")]
    if not isinstance(header, dict):
        return [Finding(WARNING, "safetensors header is not a JSON object")]

    data_len = size - 8 - header_len
    ranges: list[tuple[int, int]] = []
    for name, info in header.items():
        if name == "__metadata__":
            continue
        offsets = info.get("data_offsets") if isinstance(info, dict) else None
        if (
            not isinstance(offsets, list)
            or len(offsets) != 2
            or not all(isinstance(o, int) for o in offsets)
            or not 0 <= offsets[0] <= offsets[1] <= data_len
        ):
            return [Finding(WARNING, f"safetensors tensor {name!r} has invalid data_offsets")]
        ranges.append((offsets[0], offsets[1]))

    expected = 0
    for start, end in sorted(ranges):
        if start != expected:
            return [Finding(WARNING, "safetensors tensors overlap or leave gaps in the data")]
        expected = end
    if expected != data_len:
        return [Finding(WARNING, "safetensors data section has trailing bytes")]
    return []


def scan_file(path: str | Path) -> list[Finding]:
    """Static safety checks for one file. Never executes or unpickles it."""
    path = Path(path)
    ext = path.suffix.lower()
    if ext == ".safetensors":
        return check_safetensors(path)

    with open(path, "rb") as fh:
        head = fh.read(4096)

    if ext == ".gguf":
        return [] if head.startswith(b"GGUF") else [Finding(WARNING, "file does not start with the GGUF magic")]
    if ext == ".npy":
        if head.startswith(b"\x93NUMPY") and b"'descr': '|O'" in head:
            return [Finding(WARNING, "object array: loading needs allow_pickle=True, which runs pickle")]
        return []
    if ext == ".npz" and head.startswith(b"PK\x03\x04"):
        return []  # members are .npy; object arrays need allow_pickle (off by default)

    findings: list[Finding] = []
    if head.startswith(b"PK\x03\x04") and ext in PICKLE_EXTENSIONS:
        findings = _scan_zip_checkpoint(path)
    elif head.startswith(b"\x80") or ext in (".pkl", ".pickle", ".joblib"):
        findings = _scan_pickle_file(path)
    else:
        return []  # e.g. a raw .bin that is not a pickle

    findings.insert(0, Finding(INFO, "pickle-based format: loading it can run code; prefer safetensors"))
    return findings


def safetensors_layout(path: str | Path) -> list[tuple[str, int, int]] | None:
    """Byte ranges (absolute, end exclusive) of the header and every tensor.

    Returns None when the file is not a well-formed safetensors file. Used to
    turn "bytes 8.4M to 12.5M changed" into "tensor layers.3.attn.weight
    changed".
    """
    path = Path(path)
    if check_safetensors(path):
        return None
    with open(path, "rb") as fh:
        (header_len,) = struct.unpack("<Q", fh.read(8))
        header = json.loads(fh.read(header_len))
    base = 8 + header_len
    layout = [("<header>", 0, base)]
    for name, info in header.items():
        if name != "__metadata__":
            start, end = info["data_offsets"]
            layout.append((name, base + start, base + end))
    return layout
