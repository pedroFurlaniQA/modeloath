"""What a Windows Installer package (.msi) says it will do, read without installing it.

An .msi is a small database inside a compound file (the container of old
Office documents). Its tables name the services, registry keys and commands
of the installation. This reads those tables itself: Windows' own library
would mean handing a hostile file to a DLL, and works only on Windows.

What the installed program does later is not in there. A custom action can
also run a DLL or a script: that it exists is reported, not what it does.

Everything read is chosen by whoever made the file: sizes are bounded, and a
chain of sectors can never be longer than the file.
"""

from __future__ import annotations

import re
import struct
import sys
from array import array
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import BinaryIO

from .findings import WARNING, Finding

MAX_TABLE = 64 * 1024 * 1024  # bytes read from one table
MAX_ENTRIES = 200_000  # streams in the file, and rows in a table
MAX_STRINGS = 1_000_000
_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"
_NONE = 0xFFFFFFFA  # sector numbers from here on are marks, not sectors


class Malformed(ValueError):
    """Not a database modeloath can follow."""


# --------------------------------------------------------------------------
# The compound file
# --------------------------------------------------------------------------


class _Compound:
    """The streams in the root folder of a compound file."""

    def __init__(self, fh: BinaryIO) -> None:
        self.fh = fh
        self.size = fh.seek(0, 2)
        head = self._at(0, 512)
        (shift, mini_shift) = struct.unpack_from("<HH", head, 0x1E)
        if head[:8] != b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" or shift not in (9, 12) or mini_shift != 6:
            raise Malformed("header")
        self.sector = 1 << shift
        self.sectors = self.size // self.sector + 1
        directory, _, self.cutoff, mini_fat, _, difat, _ = struct.unpack_from("<IIIIIII", head, 0x30)
        fat_sectors = [n for n in struct.unpack_from("<109I", head, 0x4C) if n < _NONE]
        seen: set[int] = set()
        while difat < _NONE:
            if difat in seen:
                raise Malformed("loop")
            seen.add(difat)
            *numbers, difat = struct.unpack(f"<{self.sector // 4}I", self._sector(difat))
            fat_sectors += [n for n in numbers if n < _NONE]
        # One of these describes sector / 4 others: many more than the file needs is a trick to fill the memory.
        if len(fat_sectors) > 2 * self.sectors * 4 // self.sector + 16:
            raise Malformed("table")
        self.fat = self._numbers(b"".join(self._sector(n) for n in fat_sectors))
        entries = self._chain(directory, None)
        self.mini_fat = self._numbers(self._chain(mini_fat, None)) if mini_fat < _NONE else array("I")
        self.streams: dict[str, tuple[int, int]] = {}
        root = self._entry(entries, 0)
        self.mini = self._chain(root[4], root[5]) if root[5] else b""
        self._list(entries, root[3])

    def _at(self, offset: int, count: int) -> bytes:
        self.fh.seek(offset)
        data = self.fh.read(count)
        if len(data) != count:
            raise Malformed("cut short")
        return data

    def _sector(self, number: int) -> bytes:
        self.fh.seek((number + 1) * self.sector)
        data = self.fh.read(self.sector)
        if not data:
            raise Malformed("cut short")
        return data  # the last one may be short

    @staticmethod
    def _numbers(data: bytes) -> array[int]:
        numbers = array("I", data[: len(data) // 4 * 4])
        if sys.byteorder == "big":
            numbers.byteswap()
        return numbers

    def _chain(self, start: int, size: int | None) -> bytes:
        """The sectors linked from start: all of them, or as many as size needs."""
        if size is not None and size > MAX_TABLE:
            raise Malformed("size")
        parts: list[bytes] = []
        seen: set[int] = set()
        number = start
        while number < _NONE and (size is None or len(parts) * self.sector < size):
            if number in seen or number >= len(self.fat):
                raise Malformed("chain")
            if len(parts) * self.sector > MAX_TABLE:
                raise Malformed("size")
            seen.add(number)
            parts.append(self._sector(number))
            number = self.fat[number]
        data = b"".join(parts)
        if size is not None and len(data) < size:
            raise Malformed("cut short")
        return data[:size]

    @staticmethod
    def _entry(entries: bytes, index: int) -> tuple[str, int, tuple[int, int], int, int, int]:
        raw = entries[128 * index : 128 * index + 128]
        if len(raw) != 128:
            raise Malformed("directory")
        length, kind = struct.unpack_from("<HB", raw, 64)
        left, right, child = struct.unpack_from("<III", raw, 68)
        start, size = struct.unpack_from("<II", raw, 116)
        return raw[: max(min(length, 64) - 2, 0)].decode("utf-16-le", "replace"), kind, (left, right), child, start, size

    def _list(self, entries: bytes, first: int) -> None:
        todo, seen = [first], set()
        while todo:
            index = todo.pop()
            if index >= _NONE:
                continue
            if index in seen or len(seen) > MAX_ENTRIES:
                raise Malformed("loop")
            seen.add(index)
            name, kind, beside, _, start, size = self._entry(entries, index)
            todo += beside
            if kind == 2:
                name = _plain_name(name)
                if name in self.streams:
                    raise Malformed("two streams with one name")
                self.streams[name] = (start, size)

    def read(self, name: str) -> bytes:
        start, size = self.streams[name]
        if size > MAX_TABLE:
            raise Malformed("size")
        if size >= self.cutoff:
            return self._chain(start, size)
        parts: list[bytes] = []
        while size > 64 * len(parts):
            if start >= len(self.mini_fat) or 64 * (start + 1) > len(self.mini) + 63:
                raise Malformed("chain")
            parts.append(self.mini[64 * start : 64 * start + 64])
            start = self.mini_fat[start]
        data = b"".join(parts)[:size]
        if len(data) != size:
            raise Malformed("cut short")
        return data


def _plain_name(name: str) -> str:
    """Stream names pack two characters into one; "!" stands for the mark of a table."""
    out = []
    for char in name:
        code = ord(char)
        if 0x3800 <= code < 0x4800:
            out.append(_ALPHABET[(code - 0x3800) & 63] + _ALPHABET[(code - 0x3800) >> 6])
        elif 0x4800 <= code < 0x4840:
            out.append(_ALPHABET[code - 0x4800])
        else:
            out.append("!" if code == 0x4840 else char)
    return "".join(out)


# --------------------------------------------------------------------------
# The database
# --------------------------------------------------------------------------


class Database:
    def __init__(self, fh: BinaryIO) -> None:
        self.file = _Compound(fh)
        try:
            pool, data = self.file.read("!_StringPool"), self.file.read("!_StringData")
        except KeyError as exc:
            raise Malformed("no strings") from exc
        if len(pool) < 4:
            raise Malformed("strings")
        page, flags = struct.unpack_from("<HH", pool)
        self.wide = 3 if flags & 0x8000 else 2
        self.strings = _strings(pool, data, _codec(page))
        self.columns: dict[str, list[tuple[str, int]]] = {}
        layout = [("Table", 0x0D00), ("Number", 0x0502), ("Name", 0x0D00), ("Type", 0x0502)]
        for table, _, name, kind in self._rows("!_Columns", layout):
            self.columns.setdefault(str(table), []).append((str(name), int(kind)))

    def _text(self, reference: int) -> str:
        if reference >= len(self.strings):
            raise Malformed("string")
        return self.strings[reference]

    def _rows(self, stream: str, layout: list[tuple[str, int]]) -> Iterator[tuple[str | int, ...]]:
        if stream not in self.file.streams:
            return
        data = self.file.read(stream)
        widths = [_width(kind, self.wide) for _, kind in layout]
        count, rest = divmod(len(data), sum(widths))
        if rest or count > MAX_ENTRIES:
            raise Malformed("table")
        columns, at = [], 0
        # A table is stored column by column.
        for (_, kind), width in zip(layout, widths, strict=True):
            cells = [int.from_bytes(data[i : i + width], "little") for i in range(at, at + count * width, width)]
            at += count * width
            if kind & 0x0800 and width == self.wide and not _is_stream(kind):
                columns.append([self._text(c) for c in cells])
            else:
                # Numbers are stored with their top bit flipped; 0 stands for none.
                columns.append([(c & 0xFFFF) - 0x8000 if width == 2 else c - 0x80000000 if c else 0 for c in cells])
        yield from zip(*columns, strict=True)

    def table(self, name: str) -> list[dict[str, str | int]]:
        layout = self.columns.get(name)
        if not layout:
            return []
        names = [column for column, _ in layout]
        return [dict(zip(names, row, strict=True)) for row in self._rows("!" + name, layout)]


def _is_stream(kind: int) -> bool:
    return kind & ~0x1000 & 0xFFFF == 0x0900


def _width(kind: int, wide: int) -> int:
    if kind & 0x0800:
        return 2 if _is_stream(kind) else wide
    return 2 if kind & 0xFF <= 2 else 4


def _codec(page: int) -> str:
    import codecs

    name = "utf-8" if page == 65001 else f"cp{page or 1252}"
    try:
        return codecs.lookup(name).name
    except LookupError:
        return "cp1252"


def _strings(pool: bytes, data: bytes, codec: str) -> list[str]:
    if len(pool) > 4 * MAX_STRINGS:
        raise Malformed("strings")
    strings, at, i = [""], 0, 4
    while i + 4 <= len(pool):
        length, used = struct.unpack_from("<HH", pool, i)
        i += 4
        if not length and used:  # 64 KiB or more: the length is in the next entry
            if i + 4 > len(pool):
                raise Malformed("strings")
            (length,) = struct.unpack_from("<I", pool, i)
            i += 4
        if at + length > len(data):
            raise Malformed("strings")
        strings.append(data[at : at + length].decode(codec, "replace"))
        at += length
    return strings


# --------------------------------------------------------------------------
# What it says it will do
# --------------------------------------------------------------------------

_RUN_KEY = re.compile(
    r"\\CurrentVersion\\(?:Policies\\Explorer\\)?Run(?:Once|OnceEx|Services|ServicesOnce)?(?:\\|$)", re.IGNORECASE
)
_COMMAND = re.compile(
    r"\b(?:cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|schtasks|netsh|curl|msbuild|"
    r"installutil|wmic|reg|sc|net|attrib|icacls|takeown|vssadmin)(?:\.exe\b|\s+[/-]|\s+(?:add|create|start|stop|delete)\b)"
    r"|https?://",
    re.IGNORECASE,
)
_PROPERTY = re.compile(r"\[([A-Za-z_][\w.]*)\]")


@dataclass
class Plan:
    product: str = ""
    version: str = ""
    maker: str = ""
    files: int = 0
    signature: bytes = b""
    services: list[str] = field(default_factory=list)
    startup: list[str] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)
    code: list[str] = field(default_factory=list)

    def findings(self) -> list[Finding]:
        found = []
        for what, items in (
            ("the installer adds a Windows service: ", self.services),
            ("the installer makes a program start with Windows: ", self.startup),
            ("the installer runs commands: ", self.commands),
            ("the installer runs its own code while it installs (what it does was not analysed): ", self.code),
        ):
            items = list(dict.fromkeys(items))
            if items:
                more = f" and {len(items) - 3} more" if len(items) > 3 else ""
                found.append(Finding(WARNING, what + "; ".join(items[:3]) + more))
        return found


def read_plan(fh: BinaryIO) -> Plan:
    """What the database declares. Malformed when it cannot be followed."""
    db = Database(fh)
    if "Property" not in db.columns:
        raise Malformed("no properties")
    properties = {str(r.get("Property")): str(r.get("Value", "")) for r in db.table("Property")}

    def show(text: object) -> str:
        """text with the properties the database itself defines filled in, cut to a readable length."""
        for _ in range(3):  # a property can name another one
            text = _PROPERTY.sub(lambda m: properties.get(m[1], m[0])[:500], str(text)[:2000])
        return text if len(text) <= 160 else text[:157] + "..."

    plan = Plan(
        show(properties.get("ProductName", "")),
        show(properties.get("ProductVersion", "")),
        show(properties.get("Manufacturer", "")),
    )
    plan.files = len(db.table("File"))
    if "\5DigitalSignature" in db.file.streams:
        plan.signature = db.file.read("\5DigitalSignature")
    starts = {0: "starts with the computer", 1: "starts with the computer", 2: "starts with Windows"}
    for row in db.table("ServiceInstall"):
        name = show(row.get("DisplayName") or row.get("Name"))
        plan.services.append(f"{name!r} ({starts.get(row.get('StartType'), 'starts on demand')})")
    for row in db.table("Registry"):
        if _RUN_KEY.search(show(row.get("Key"))):
            plan.startup.append(show(row.get("Value")) or show(row.get("Name")))
    for row in db.table("Shortcut"):
        if row.get("Directory_") == "StartupFolder":
            plan.startup.append(show(row.get("Name")).rpartition("|")[2])
    for row in db.table("CustomAction"):
        kind, action = int(row.get("Type") or 0) & 0x3F, str(row.get("Action"))
        source, target = show(row.get("Source")), show(row.get("Target"))
        if kind in (2, 18, 34, 50):
            program = "" if kind == 34 else show(f"[{source}]") if kind == 50 else source
            plan.commands.append(f"{program} {target}".strip())
        elif kind == 51 and _COMMAND.search(target):
            plan.commands.append(target)  # set aside for an action that runs it
        elif kind in (1, 17):
            plan.code.append(f"{show(action)!r} (DLL)")
        elif kind in (5, 6, 21, 22, 37, 38, 53, 54):
            plan.code.append(f"{show(action)!r} (script)")
        elif kind in (7, 23, 39):
            plan.commands.append(f"another installer: {source}")
    return plan
