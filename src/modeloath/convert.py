"""Turn a PyTorch checkpoint into safetensors without ever running it.

A checkpoint written by ``torch.save`` is a zip archive: the raw numbers of
every tensor sit in their own entries, and one pickle says how to assemble
them. Loading that pickle is what runs code. Here the pickle is *read* by a
small interpreter that knows only the handful of steps a plain set of weights
needs (make a dict, make a tuple, "this tensor is these bytes with this
shape"). Nothing in the file is imported, called or executed.

It fails closed: one instruction outside that list, one tensor whose
description does not match its bytes, and the conversion is refused. So a
payload cannot run during conversion, and it cannot reach the output, which
is a safetensors file: a format that holds numbers and nothing else.

What this does not do: judge the numbers. Weights trained or edited to
misbehave are copied as they are.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .ai import DANGEROUS, _genops, _Reader, _ScanLimit, _Unknown, check_safetensors, scan_file
from .errors import ConversionRefused

MAX_TENSORS = 1_000_000
MAX_HEADER_BYTES = 100 * 1024 * 1024
MAX_DEPTH = 64
COPY_CHUNK = 4 * 1024 * 1024

# torch storage class -> (safetensors dtype, bytes per element)
_STORAGES = {
    "FloatStorage": ("F32", 4),
    "HalfStorage": ("F16", 2),
    "DoubleStorage": ("F64", 8),
    "BFloat16Storage": ("BF16", 2),
    "LongStorage": ("I64", 8),
    "IntStorage": ("I32", 4),
    "ShortStorage": ("I16", 2),
    "CharStorage": ("I8", 1),
    "ByteStorage": ("U8", 1),
    "BoolStorage": ("BOOL", 1),
}
_REBUILD = {("torch._utils", "_rebuild_tensor_v2"), ("torch._utils", "_rebuild_tensor")}
_ALLOWED_GLOBALS = (
    _REBUILD
    | {("collections", "OrderedDict"), ("torch._utils", "_rebuild_parameter"), ("torch", "Size"), ("torch", "device")}
    | {("torch", name) for name in _STORAGES}
)
_KEY_RE = re.compile(r"[A-Za-z0-9_]{1,64}")


@dataclass(frozen=True)
class _Global:
    module: str
    name: str


@dataclass(frozen=True)
class _Storage:
    dtype: str
    itemsize: int
    key: str
    numel: int


@dataclass(frozen=True)
class _Tensor:
    storage: _Storage
    offset: int
    shape: tuple[int, ...]

    @property
    def numel(self) -> int:
        n = 1
        for dim in self.shape:
            n *= dim
        return n


class _Opaque:
    """A value that is carried around but never used: bytes, a device, a long integer."""


_OPAQUE = _Opaque()
_MARK = object()


@dataclass
class ConvertResult:
    output: Path
    tensors: int
    data_bytes: int
    skipped: int
    source_sha256: str
    output_sha256: str
    names: list[str] = field(default_factory=list)


def _refuse(reason: str) -> ConversionRefused:
    return ConversionRefused(f"not converted: {reason}")


# ------------------------------------------------------------------ the interpreter


def _is_ints(value: object) -> bool:
    return isinstance(value, tuple) and all(type(v) is int and v >= 0 for v in value)


def _make_tensor(args: tuple) -> _Tensor:
    if len(args) < 4:
        raise _refuse("a tensor is described with too few fields")
    storage, offset, shape, stride = args[:4]
    if not isinstance(storage, _Storage) or type(offset) is not int or offset < 0 or not _is_ints(shape) or not _is_ints(stride):
        raise _refuse("a tensor is described with unexpected values")
    if len(stride) != len(shape):
        raise _refuse("a tensor's shape and stride disagree")
    tensor = _Tensor(storage, offset, shape)
    # Only plain row-major layouts: the bytes on disk are then exactly the
    # tensor. Anything else (a view, a transposed tensor) would need arithmetic
    # on the data, which this converter never does.
    expected = 1
    for dim, step in zip(reversed(shape), reversed(stride), strict=True):
        if dim > 1 and step != expected:
            raise _refuse("a tensor is stored as a view of another one (non-contiguous), which cannot be copied as is")
        expected *= dim
    if offset + tensor.numel > storage.numel:
        raise _refuse("a tensor claims more data than its storage holds")
    return tensor


def _call(fn: object, args: object) -> object:
    if not isinstance(fn, _Global) or not isinstance(args, tuple):
        raise _refuse("the file calls something that is not a known weight-building step")
    target = (fn.module, fn.name)
    if target == ("collections", "OrderedDict"):
        if args:
            raise _refuse("an ordered dict is built in an unexpected way")
        return {}
    if target in _REBUILD:
        return _make_tensor(args)
    if target == ("torch._utils", "_rebuild_parameter"):
        if not args or not isinstance(args[0], _Tensor):
            raise _refuse("a parameter does not wrap a tensor")
        return args[0]
    if target == ("torch", "Size"):
        if len(args) != 1 or not _is_ints(tuple(args[0]) if isinstance(args[0], (tuple, list)) else None):
            raise _refuse("a size is built in an unexpected way")
        return tuple(args[0])
    if target == ("torch", "device"):
        return _OPAQUE
    raise _refuse(f"the file calls {fn.module}.{fn.name}, which is not a weight-building step")


def _storage(pid: object) -> _Storage:
    if (
        not isinstance(pid, tuple)
        or len(pid) < 5
        or pid[0] != "storage"
        or not isinstance(pid[1], _Global)
        or pid[1].module != "torch"
        or pid[1].name not in _STORAGES
        or not isinstance(pid[2], str)
        or not _KEY_RE.fullmatch(pid[2])
        or type(pid[4]) is not int
        or pid[4] < 0
    ):
        raise _refuse("a tensor points at its data in an unexpected way")
    dtype, itemsize = _STORAGES[pid[1].name]
    return _Storage(dtype, itemsize, pid[2], pid[4])


def _resolve(module: object, name: object) -> _Global:
    if not isinstance(module, str) or not isinstance(name, str) or (module, name) not in _ALLOWED_GLOBALS:
        shown = f"{module}.{name}" if isinstance(module, str) and isinstance(name, str) else "a computed name"
        raise _refuse(
            f"the file imports {shown[:120]}. Only plain weights can be converted; "
            "this file stores Python objects or code as well"
        )
    return _Global(module, name)


def _hashable(key: object) -> object:
    if isinstance(key, (str, int, float, bool)) or key is None:
        return key
    if isinstance(key, tuple) and all(isinstance(k, (str, int, float, bool)) for k in key):
        return key
    raise _refuse("a dictionary uses a key that is not text or a number")


_LITERALS = {"NONE": None, "NEWTRUE": True, "NEWFALSE": False}
_VALUE_OPS = frozenset(
    {
        "INT", "BININT", "BININT1", "BININT2", "LONG", "LONG1", "LONG4", "FLOAT", "BINFLOAT",
        "STRING", "BINSTRING", "SHORT_BINSTRING", "UNICODE", "BINUNICODE", "SHORT_BINUNICODE", "BINUNICODE8",
        "BINBYTES", "SHORT_BINBYTES", "BINBYTES8", "BYTEARRAY8",
    }
)  # fmt: skip
_IGNORED_OPS = frozenset({"PROTO", "FRAME"})
# interpret() builds real values (one Python object per opcode), so it keeps a
# tighter cap than the scan: the pickle of a checkpoint is small.
MAX_INTERPRET_OPS = 5_000_000


def interpret(stream) -> object:
    """Read one pickle into plain Python values and tensor descriptions. Runs nothing from it."""
    reader = _Reader(stream)
    stack: list[object] = []
    memo: dict[int, object] = {}
    budget = MAX_INTERPRET_OPS

    def pop_mark() -> list[object]:
        for index in range(len(stack) - 1, -1, -1):
            if stack[index] is _MARK:
                items = stack[index + 1 :]
                del stack[index:]
                return items
        raise _refuse("the pickle is malformed (no mark)")

    try:
        for opcode, arg in _genops(reader):
            budget -= 1
            if budget < 0:
                raise _refuse("the pickle is too long to read")
            if not budget & 0xFFF:
                reader.check_time()
            op = opcode.name
            if op in _IGNORED_OPS:
                continue
            if op == "STOP":
                if len(stack) != 1:
                    raise _refuse("the pickle is malformed (it does not end with one value)")
                return stack[0]
            if op in _VALUE_OPS:
                keep = isinstance(arg, (int, float, str)) and not isinstance(arg, _Unknown)
                stack.append(arg if keep else _OPAQUE)
            elif op in _LITERALS:
                stack.append(_LITERALS[op])
            elif op == "MARK":
                stack.append(_MARK)
            elif op == "GLOBAL":
                module, _, name = str(arg).partition(" ")
                stack.append(_resolve(module, name))
            elif op == "STACK_GLOBAL":
                name, module = stack.pop(), stack.pop()
                stack.append(_resolve(module, name))
            elif op == "BINPERSID":
                stack.append(_storage(stack.pop()))
            elif op == "REDUCE":
                args, fn = stack.pop(), stack.pop()
                stack.append(_call(fn, args))
            elif op == "BUILD":
                # torch sets `_metadata` on the state dict this way. Only
                # allowed on a dict, where it adds nothing to the weights.
                state, target = stack.pop(), stack[-1]
                if not isinstance(target, dict) or not isinstance(state, dict):
                    raise _refuse("the file sets attributes on an object, which plain weights do not need")
            elif op == "EMPTY_TUPLE":
                stack.append(())
            elif op == "TUPLE":
                stack.append(tuple(pop_mark()))
            elif op in ("TUPLE1", "TUPLE2", "TUPLE3"):
                n = int(op[-1])
                items = stack[-n:]
                if len(items) != n:
                    raise IndexError
                del stack[-n:]
                stack.append(tuple(items))
            elif op == "EMPTY_LIST":
                stack.append([])
            elif op == "LIST":
                stack.append(pop_mark())
            elif op == "APPEND":
                value, target = stack.pop(), stack[-1]
                if not isinstance(target, list):
                    raise _refuse("the pickle appends to something that is not a list")
                target.append(value)
            elif op == "APPENDS":
                items, target = pop_mark(), stack[-1]
                if not isinstance(target, list):
                    raise _refuse("the pickle appends to something that is not a list")
                target.extend(items)
            elif op == "EMPTY_DICT":
                stack.append({})
            elif op == "DICT":
                items = pop_mark()
                if len(items) % 2:
                    raise _refuse("the pickle is malformed (odd dictionary)")
                stack.append({_hashable(k): v for k, v in zip(items[::2], items[1::2], strict=True)})
            elif op == "SETITEM":
                value, key, target = stack.pop(), stack.pop(), stack[-1]
                if not isinstance(target, dict):
                    raise _refuse("the pickle sets an item on something that is not a dictionary")
                target[_hashable(key)] = value
            elif op == "SETITEMS":
                items, target = pop_mark(), stack[-1]
                if not isinstance(target, dict) or len(items) % 2:
                    raise _refuse("the pickle sets items on something that is not a dictionary")
                for key, value in zip(items[::2], items[1::2], strict=True):
                    target[_hashable(key)] = value
            elif op == "MEMOIZE":
                memo[len(memo)] = stack[-1]
            elif op in ("PUT", "BINPUT", "LONG_BINPUT"):
                memo[int(arg)] = stack[-1]
            elif op in ("GET", "BINGET", "LONG_BINGET"):
                if int(arg) not in memo:
                    raise _refuse("the pickle is malformed (unknown memo entry)")
                stack.append(memo[int(arg)])
            elif op == "POP":
                stack.pop()
            elif op == "POP_MARK":
                pop_mark()
            elif op == "DUP":
                stack.append(stack[-1])
            else:
                raise _refuse(f"the pickle uses an instruction ({op}) that plain weights do not need")
    except _ScanLimit as exc:
        raise _refuse(f"reading the pickle {exc}") from None
    except (IndexError, ValueError, TypeError, struct.error, UnicodeError, RecursionError):
        raise _refuse("the pickle is malformed") from None
    raise _refuse("the pickle is malformed (no end)")


# ------------------------------------------------------------------ from values to named tensors


def _flatten(root: object) -> tuple[dict[str, _Tensor], int]:
    """Every tensor reachable through dicts, lists and tuples, named by its path. Also counts what was left out."""
    tensors: dict[str, _Tensor] = {}
    skipped = 0
    active: set[int] = set()

    def walk(value: object, name: str, depth: int) -> None:
        nonlocal skipped
        if isinstance(value, _Tensor):
            label = name or "tensor"
            if label in tensors or label == "__metadata__":
                raise _refuse(f"two tensors would get the same name ({label[:80]})")
            if len(tensors) >= MAX_TENSORS:
                raise _refuse("the file holds too many tensors")
            tensors[label] = value
        elif isinstance(value, (dict, list, tuple)):
            if depth > MAX_DEPTH or id(value) in active:
                raise _refuse("the file's structure is nested too deeply or refers to itself")
            active.add(id(value))
            pairs = value.items() if isinstance(value, dict) else enumerate(value)
            for key, item in pairs:
                part = key if isinstance(key, str) else str(key)
                walk(item, f"{name}.{part}" if name else part, depth + 1)
            active.discard(id(value))
        elif value is not None:
            skipped += 1

    walk(root, "", 0)
    return tensors, skipped


# ------------------------------------------------------------------ writing


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(COPY_CHUNK), b""):
            digest.update(block)
    return digest.hexdigest()


def _open_checkpoint(source: Path) -> tuple[zipfile.ZipFile, str]:
    with open(source, "rb") as fh:
        if fh.read(4) != b"PK\x03\x04":
            raise _refuse(
                "only PyTorch zip checkpoints (written by torch.save since version 1.6) can be converted; "
                "this file is another kind of pickle"
            )
    try:
        zf = zipfile.ZipFile(source)
    except (zipfile.BadZipFile, OSError):
        raise _refuse("the archive cannot be read") from None
    names = zf.namelist()
    if len(set(names)) != len(names):
        zf.close()
        raise _refuse("the archive has two entries with the same name, and readers disagree on which one is used")
    pickles = [n for n in names if n == "data.pkl" or n.endswith("/data.pkl")]
    if len(pickles) != 1:
        zf.close()
        raise _refuse("the archive does not hold exactly one data.pkl, so it is not a plain torch checkpoint")
    return zf, pickles[0][: -len("data.pkl")]


def convert(source: str | Path, output: str | Path | None = None, force: bool = False) -> ConvertResult:
    """Write the weights of a torch checkpoint to a safetensors file. Never loads the checkpoint."""
    source = Path(source)
    output = Path(output) if output else source.with_suffix(".safetensors")
    if output.resolve() == source.resolve():
        raise _refuse("the output would overwrite the source")
    if output.exists() and not force:
        raise _refuse(f"{output} already exists (use --force to replace it)")

    # The ordinary scan first: an archive that is dangerous in other ways
    # (a payload, a path that escapes the folder) is not worth converting.
    dangerous = [f.message for f in scan_file(source) if f.severity == DANGEROUS]
    if dangerous:
        raise _refuse(f"the scan found a problem first: {dangerous[0]}")

    zf, prefix = _open_checkpoint(source)
    with zf:
        try:
            if prefix + "byteorder" in zf.namelist() and zf.read(prefix + "byteorder").strip() != b"little":
                raise _refuse("the checkpoint was written on a big-endian machine")
            with zf.open(prefix + "data.pkl") as stream:
                root = interpret(stream)
            tensors, skipped = _flatten(root)
            if not tensors:
                raise _refuse("no tensors were found in the file")

            header: dict[str, object] = {}
            plan: list[tuple[zipfile.ZipInfo, int, int]] = []
            position = 0
            for name, tensor in tensors.items():
                try:
                    info = zf.getinfo(f"{prefix}data/{tensor.storage.key}")
                except KeyError:
                    raise _refuse(f"the data of tensor {name[:80]!r} is missing from the archive") from None
                if info.flag_bits & 0x1 or info.file_size != tensor.storage.numel * tensor.storage.itemsize:
                    raise _refuse(f"the data of tensor {name[:80]!r} does not have the size its description says")
                length = tensor.numel * tensor.storage.itemsize
                header[name] = {
                    "dtype": tensor.storage.dtype,
                    "shape": list(tensor.shape),
                    "data_offsets": [position, position + length],
                }
                plan.append((info, tensor.offset * tensor.storage.itemsize, length))
                position += length

            source_hash = _sha256_file(source)
            header["__metadata__"] = {"format": "pt", "converted_by": f"modeloath {__version__}", "source_sha256": source_hash}
            raw = json.dumps(header, separators=(",", ":"), ensure_ascii=True).encode()
            raw += b" " * (-len(raw) % 8)
            if len(raw) > MAX_HEADER_BYTES:
                raise _refuse("the tensor list is too large for a safetensors header")

            temp = output.with_name(output.name + ".tmp")
            digest = hashlib.sha256()
            try:
                with open(temp, "wb") as out:
                    for piece in (struct.pack("<Q", len(raw)), raw):
                        out.write(piece)
                        digest.update(piece)
                    for info, start, length in plan:
                        with zf.open(info) as member:
                            member.seek(start)
                            left = length
                            while left:
                                block = member.read(min(left, COPY_CHUNK))
                                if not block:
                                    raise _refuse("a tensor's data ends early")
                                out.write(block)
                                digest.update(block)
                                left -= len(block)
                # The result must pass the same strict checks as any other safetensors file.
                problems = check_safetensors(temp)
                if problems:
                    raise _refuse(f"the result failed its own check ({problems[0].message})")
                os.replace(temp, output)
            finally:
                if temp.exists():
                    temp.unlink()
        except (zipfile.BadZipFile, OSError, EOFError, NotImplementedError, RuntimeError, zlib.error) as exc:
            raise _refuse(f"the archive cannot be read ({type(exc).__name__})") from None

    return ConvertResult(
        output=output,
        tensors=len(tensors),
        data_bytes=position,
        skipped=skipped,
        source_sha256=source_hash,
        output_sha256=digest.hexdigest(),
        names=list(tensors)[:5],
    )
