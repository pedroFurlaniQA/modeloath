"""Facts about a Windows program (PE: .exe, .dll, .sys...), read without running it.

None of this says whether a program is harmful: honest programs are unsigned
or packed too, and harmful ones have been signed. It tells the person who has
to decide what they are looking at. One thing is proof, though: a signature
that no longer matches means the file was changed after it was signed.

Everything read here is chosen by whoever made the file. Reads are bounded,
and offsets are checked against the size of the file.
"""

from __future__ import annotations

import hashlib
import re
import struct
import sys
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

from .findings import DANGEROUS, WARNING, Finding

MAX_SIGNATURE = 16 * 1024 * 1024
MAX_PARTS = 1000  # elements inside one element of a signature
MAX_SECTIONS = 96  # what Windows accepts
BLOCK = 1024 * 1024
MACHINES = {0x14C: "32-bit", 0x8664: "64-bit", 0xAA64: "64-bit ARM", 0x1C4: "32-bit ARM", 0x200: "Itanium", 0xEBC: "EFI bytecode"}
DIGESTS = {
    bytes.fromhex("2b0e03021a"): "sha1",
    bytes.fromhex("608648016503040201"): "sha256",
    bytes.fromhex("608648016503040202"): "sha384",
    bytes.fromhex("608648016503040203"): "sha512",
    bytes.fromhex("2a864886f70d0205"): "md5",
}
# What Windows opens as a PE file, by extension.
PROGRAM_EXTENSIONS = frozenset({".exe", ".dll", ".scr", ".sys", ".drv", ".cpl", ".pyd", ".ocx", ".xll", ".efi"})
OPENED = "a program that runs when opened"
_NOT_VERIFIED = ", not verified)"
_WX = 0x20000000 | 0x80000000  # a section that is both executable and writable


class Malformed(ValueError):
    """The headers do not describe a program modeloath can follow."""


@dataclass
class Program:
    machine: str
    dll: bool = False
    dotnet: bool = False
    packer: str = ""
    writable_code: bool = False
    extra: int = 0  # bytes after the last section, without the signature
    installer: str = ""
    # "": no signature inside the file; "unreadable"; "altered": it is of other bytes; "intact".
    signature: str = ""
    signer: str = ""
    hidden: int = 0  # bytes in the signature block that are not the signature


# --------------------------------------------------------------------------
# Signatures: just enough DER to find the signed hash and who the signature names
# --------------------------------------------------------------------------


@dataclass
class _Node:
    tag: int
    start: int  # of the whole element
    body: int
    end: int
    data: bytes = field(repr=False)

    def children(self) -> Iterator[_Node]:
        at, count = self.body, 0
        while at < self.end:
            count += 1
            if count > MAX_PARTS:
                raise Malformed("signature")
            node = _der(self.data, at, self.end)
            yield node
            at = node.end

    def value(self) -> bytes:
        return self.data[self.body : self.end]


def _der(data: bytes, at: int, limit: int) -> _Node:
    if at + 2 > limit or data[at] & 0x1F == 0x1F:
        raise Malformed("signature")
    length, body = data[at + 1], at + 2
    if length & 0x80:
        count = length & 0x7F
        if not 1 <= count <= 4 or body + count > limit:
            raise Malformed("signature")
        length, body = int.from_bytes(data[body : body + count], "big"), body + count
    if body + length > limit:
        raise Malformed("signature")
    return _Node(data[at], at, body, body + length, data)


@dataclass
class Signature:
    length: int  # bytes the signature itself takes
    algorithm: str
    digest: bytes
    signer: str


def read_signature(blob: bytes) -> Signature:
    """The hash an Authenticode signature is of, and the name in its certificate. Neither is verified here."""
    try:
        outer = _der(blob, 0, len(blob))
        signed = next(list(outer.children())[1].children())
        parts = list(signed.children())
        content = next(list(parts[2].children())[1].children())
        algorithm, digest = list(content.children())[1].children()
        name = DIGESTS[next(algorithm.children()).value()]
        certificates = next((p for p in parts if p.tag == 0xA0), None)
        signer = next(parts[-1].children())
        issuer_and_serial = list(signer.children())[1]
        serial = list(issuer_and_serial.children())[1].value()
    except (IndexError, KeyError, StopIteration, ValueError) as exc:
        raise Malformed("signature") from exc
    return Signature(outer.end, name, digest.value(), _signer(certificates, serial))


def _signer(certificates: _Node | None, serial: bytes) -> str:
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    try:
        for certificate in certificates.children() if certificates else ():
            fields = [f for f in next(certificate.children()).children() if f.tag != 0xA0]
            if fields[0].value() != serial:
                continue
            subject = x509.load_der_x509_certificate(certificate.data[certificate.start : certificate.end]).subject
            for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME):
                if names := subject.get_attributes_for_oid(oid):
                    return str(names[0].value)[:100]
    except Exception:  # noqa: BLE001 - a certificate made to be odd: no name, never a crash
        return ""
    return ""


# --------------------------------------------------------------------------
# The program
# --------------------------------------------------------------------------


def _exact(fh: BinaryIO, offset: int, count: int) -> bytes:
    fh.seek(offset)
    data = fh.read(count)
    if len(data) != count:
        raise Malformed("cut short")
    return data


def read_program(path: str | Path) -> Program:
    """Facts about a PE file. Malformed when its headers cannot be followed."""
    with open(path, "rb") as fh:
        size = fh.seek(0, 2)
        (pe,) = struct.unpack("<I", _exact(fh, 0x3C, 4))
        if _exact(fh, pe, 4) != b"PE\0\0":
            raise Malformed("not a program")
        machine, sections, _, _, _, optional_size, flags = struct.unpack("<HHIIIHH", _exact(fh, pe + 4, 20))
        optional = _exact(fh, pe + 24, optional_size)
        magic = int.from_bytes(optional[:2], "little")
        if magic not in (0x10B, 0x20B) or sections > MAX_SECTIONS:
            raise Malformed("header")
        tables = 96 if magic == 0x10B else 112
        if len(optional) < tables:
            raise Malformed("header")
        (count,) = struct.unpack_from("<I", optional, tables - 4)

        def table(index: int) -> tuple[int, int]:
            at = tables + 8 * index
            return struct.unpack_from("<II", optional, at) if index < count and at + 8 <= len(optional) else (0, 0)

        program = Program(MACHINES.get(machine, "unusual processor"), dll=bool(flags & 0x2000), dotnet=table(14)[0] != 0)
        end = 0
        names = []
        headers = _exact(fh, pe + 24 + optional_size, 40 * sections)
        for i in range(sections):
            name, _, _, raw_size, raw_at, _, _, _, _, traits = struct.unpack_from("<8sIIIIIIHHI", headers, 40 * i)
            names.append(name.rstrip(b"\0"))
            if raw_size:
                end = max(end, raw_at + raw_size)
            program.writable_code |= traits & _WX == _WX
        if any(n.startswith(b"UPX") for n in names):
            program.packer = "UPX"

        at, length = table(4)  # the one table whose address is an offset in the file
        signed = at != 0 and length != 0
        program.extra = max(size - end - (length if signed and at >= end else 0), 0) if end else 0
        if program.extra:
            fh.seek(end)
            start = fh.read(BLOCK)
            program.installer = (
                "NSIS"
                if b"\xef\xbe\xad\xdeNullsoftInst" in start
                else "Inno Setup"
                if b"Inno Setup Setup Data (" in start
                else ""
            )
        if signed:
            _check_signature(fh, program, at, length, size, checksum=pe + 24 + 64, entry=pe + 24 + tables + 32)
        return program


def _check_signature(fh: BinaryIO, program: Program, at: int, length: int, size: int, checksum: int, entry: int) -> None:
    program.signature = "unreadable"
    if length < 8 or length > MAX_SIGNATURE or at + length > size or at < entry + 8:
        return
    block = _exact(fh, at, length)
    stated, _, kind = struct.unpack_from("<IHH", block)
    if kind != 2 or not 8 < stated <= length:
        return
    try:
        signature = read_signature(block[8:stated])
    except Malformed:
        return
    program.signer = signature.signer
    program.hidden = len(block[8 + signature.length :].strip(b"\0"))
    # What is signed is the whole file but for the checksum, the table entry and the signature.
    digest = hashlib.new(signature.algorithm, usedforsecurity=False)
    for start, stop in ((0, checksum), (checksum + 4, entry), (entry + 8, at), (at + length, size)):
        fh.seek(start)
        left = stop - start
        while left > 0 and (chunk := fh.read(min(BLOCK, left))):
            digest.update(chunk)
            left -= len(chunk)
    program.signature = "intact" if digest.digest() == signature.digest else "altered"


# --------------------------------------------------------------------------
# What this Windows thinks of a signature
# --------------------------------------------------------------------------


def windows_trust(path: str | Path) -> int | None:
    """WinVerifyTrust's answer (0: accepted), without going to the network; None when there is no asking."""
    if sys.platform != "win32":
        return None
    import ctypes
    from ctypes import wintypes

    class FileInfo(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pcwszFilePath", wintypes.LPCWSTR),
            ("hFile", wintypes.HANDLE),
            ("pgKnownSubject", ctypes.c_void_p),
        ]

    class TrustData(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pPolicyCallbackData", ctypes.c_void_p),
            ("pSIPClientData", ctypes.c_void_p),
            ("dwUIChoice", wintypes.DWORD),
            ("fdwRevocationChecks", wintypes.DWORD),
            ("dwUnionChoice", wintypes.DWORD),
            ("pFile", ctypes.POINTER(FileInfo)),
            ("dwStateAction", wintypes.DWORD),
            ("hWVTStateData", wintypes.HANDLE),
            ("pwszURLReference", wintypes.LPCWSTR),
            ("dwProvFlags", wintypes.DWORD),
            ("dwUIContext", wintypes.DWORD),
            ("pSignatureSettings", ctypes.c_void_p),
        ]

    # WINTRUST_ACTION_GENERIC_VERIFY_V2
    action = (ctypes.c_ubyte * 16)(*bytes.fromhex("6bc5aa0044cdd0118cc200c04fc295ee"))
    info = FileInfo(ctypes.sizeof(FileInfo), str(Path(path).absolute()), None, None)
    data = TrustData(cbStruct=ctypes.sizeof(TrustData), dwUIChoice=2, dwUnionChoice=1, pFile=ctypes.pointer(info))
    data.dwProvFlags = 0x10 | 0x1000  # WTD_REVOCATION_CHECK_NONE, WTD_CACHE_ONLY_URL_RETRIEVAL
    try:
        verify = ctypes.WinDLL("wintrust", winmode=0x800).WinVerifyTrust  # from System32 only
    except OSError:
        return None
    verify.argtypes = [wintypes.HWND, ctypes.c_void_p, ctypes.c_void_p]
    verify.restype = ctypes.c_long
    return verify(wintypes.HWND(-1), ctypes.byref(action), ctypes.byref(data)) & 0xFFFFFFFF


# --------------------------------------------------------------------------
# What the checks say
# --------------------------------------------------------------------------

ALTERED = Finding(
    DANGEROUS, "changed after it was signed: its signature is of other contents, so this is not the file that was signed"
)
REVOKED = Finding(DANGEROUS, "signed with a certificate that Windows says was revoked or is not to be trusted")


def without_facts(message: str) -> str:
    """The message as it was before the facts: they can change (a certificate expires) and the finding is the same."""
    return re.sub(rf"({OPENED}) \(.*", r"\1", message, flags=re.DOTALL)


def _names(signer: str) -> str:
    return (f"signature names {signer!r}" if signer else "signature without a readable name") + _NOT_VERIFIED.rstrip(")")


def describe(path: Path, extension: str, is_program: bool, is_installer: bool) -> tuple[list[str], list[Finding]]:
    """(facts, findings) about a file that is honestly named as a program."""
    if extension == ".msi":
        return _describe_installer(path) if is_installer else (["its content is not a Windows installer"], [])
    if extension not in PROGRAM_EXTENSIONS:
        return [], []
    if not is_program:
        return ["its content is not a Windows program"], []
    try:
        program = read_program(path)
    except OSError:
        raise
    except Exception:  # noqa: BLE001 - whatever a hostile header causes, the answer is the same
        return [], [Finding(WARNING, "not checked: the header of this program is damaged or made to be odd", unchecked=True)]
    facts = [f"{program.machine} Windows {'library' if program.dll else 'program'}"]
    if program.dotnet:
        facts.append(".NET")
    if program.packer:
        facts.append(f"packed with {program.packer}, so its code was not seen")
    if program.writable_code:
        facts.append("can rewrite its own code")
    if program.installer:
        facts.append(f"{program.installer} installer: what it installs was not read")
    elif program.extra >= BLOCK:
        facts.append(f"{program.extra // BLOCK} MiB of other data at its end, not read")
    found = []
    if program.signature == "altered":
        facts.append("its signature does not match")
        found.append(ALTERED)
    elif program.signature == "unreadable":
        facts.append("a signature that cannot be read")
    else:
        facts.append(_names(program.signer) if program.signature else "no signature inside the file")
    if program.hidden:
        found.append(
            Finding(
                WARNING,
                f"{program.hidden} bytes hidden next to its signature, where they can be changed without breaking it: "
                "some installers keep a tag there, and some malware its code",
            )
        )
    return facts, found


def _describe_installer(path: Path) -> tuple[list[str], list[Finding]]:
    from .installers import read_plan

    try:
        with open(path, "rb") as fh:
            plan = read_plan(fh)
    except OSError:
        raise
    except Exception:  # noqa: BLE001 - as above
        return [], [Finding(WARNING, "not checked: this installer is damaged or made to be odd", unchecked=True)]
    facts = [f"installs {plan.product!r} {plan.version}".rstrip()]
    facts.append(f"says it is by {plan.maker!r}")
    facts.append(f"{plan.files} file{'' if plan.files == 1 else 's'} inside, not opened")
    if plan.signature:
        try:
            facts.append(_names(read_signature(plan.signature).signer))
        except Malformed:
            facts.append("a signature that cannot be read")
    else:
        facts.append("no signature")
    return facts, plan.findings()


_BAD_DIGEST = 0x80096010
_REVOKED = frozenset({0x800B010C, 0x800B0111, 0x80092010})  # revoked, explicitly distrusted, revoked
_WHY = {
    0x800B0101: "it has expired",
    0x800B0109: "its issuer is not one Windows trusts",
    0x800B010A: "its issuer could not be found on this computer",
}


def ask_windows(path: Path, findings: list[Finding]) -> list[Finding]:
    """findings, with what this Windows says now about the signature one of them mentions.

    Apart from the other checks because it depends on the computer and the
    day, not only on the file, so it must never come from the results cache.
    """
    if sys.platform != "win32":
        return findings
    for i, finding in enumerate(findings):
        if finding.severity == WARNING and f"{OPENED} (" in finding.message and finding.message.endswith(_NOT_VERIFIED):
            answer = windows_trust(path)
            if answer is None:
                return findings
            said = "accepted by Windows" if answer == 0 else f"NOT accepted by Windows: {_WHY.get(answer, f'code {answer:#x}')}"
            told = Finding(WARNING, f"{finding.message.removesuffix(_NOT_VERIFIED)}, {said})")
            more = [ALTERED] if answer == _BAD_DIGEST else [REVOKED] if answer in _REVOKED else []
            return [*findings[:i], told, *findings[i + 1 :], *more]
    return findings
