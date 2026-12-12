"""What a safety check found in a file."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass

# Characters that can rewrite or hide what a terminal shows: C0/C1 controls (ANSI
# escape sequences start with ESC), DEL, and Unicode bidirectional controls
# that make "exe.txt" display as "txt.exe". File names and archive members
# come from whoever made the file, so they are escaped before display.
_CONTROL = "".join(
    chr(c)
    for c in [
        *range(0x00, 0x20), *range(0x7F, 0xA0), 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A),
        # Invisible characters that can hide text in a message: zero-width ones and Unicode tags.
        0x180E, *range(0x200B, 0x200E), *range(0x2060, 0x2065), 0xFEFF, *range(0xE0000, 0xE0080),
    ]
)  # fmt: skip
_UNSAFE = re.compile("[" + re.escape(_CONTROL.replace(chr(10), "").replace(chr(9), "")) + "]")
_UNSAFE_OR_LINEBREAK = re.compile("[" + re.escape(_CONTROL) + "]")
_BACKSLASH = chr(92)


def _escape(match: re.Match[str]) -> str:
    code = ord(match.group())
    if code < 0x100:
        return "%sx%02x" % (_BACKSLASH, code)  # noqa: UP031
    return "%su%04x" % (_BACKSLASH, code) if code < 0x10000 else "%sU%08x" % (_BACKSLASH, code)  # noqa: UP031


def printable(text: object, keep_newlines: bool = True) -> str:
    r"""text with terminal-control and bidi characters shown as \xNN / \uNNNN."""
    return (_UNSAFE if keep_newlines else _UNSAFE_OR_LINEBREAK).sub(_escape, str(text))


DANGEROUS = "dangerous"  # opening, loading or extracting the file can harm the machine
WARNING = "warning"  # suspicious, or harmful to share, but not harmful to open
INFO = "info"  # worth knowing


@dataclass(frozen=True)
class Finding:
    severity: str  # "dangerous" | "warning" | "info"
    message: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "message", printable(self.message, keep_newlines=False))

    def to_dict(self) -> dict[str, str]:
        return asdict(self)

    def within(self, member: str) -> Finding:
        """The same finding, about one entry of an archive."""
        return Finding(self.severity, f"{member}: {self.message}")
