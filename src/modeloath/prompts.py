"""Checks for text that AI models and coding agents read and people skim.

Some attacks need no malicious file format: they are written in plain text, in
places an AI reads on its own, such as a model's chat template, a repository's
AGENTS.md or .cursorrules, or an MCP configuration. This module looks for:

- hidden characters. Unicode tag characters, and long runs of variation
  selectors or zero-width characters, spell out text a person cannot see and a
  model still reads ("ASCII smuggling"). Bidirectional controls make text or
  code read in a different order from the one it is shown in (Trojan Source).
- agent instructions that download and run code, keep things from the user,
  or point at credential files;
- configuration that makes an agent or editor start programs by itself: MCP
  servers, agent hooks, permission prompts switched off, and editor tasks that
  run when a folder is opened.

Nothing is executed or rendered. Only the first MAX_TEXT_SCAN bytes of a file
are read, and words in findings are quoted through ``printable``.
"""

from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath

from .content import MAX_CONFIG_BYTES, MAX_TEXT_SCAN, OVERLAP, READ_BLOCK, _stream
from .findings import DANGEROUS, WARNING, Finding, printable

# ------------------------------------------------------------------ hidden characters
# Matched on UTF-8 bytes, so a file is never decoded as a whole.

_TAG = re.compile(rb"\xf3\xa0[\x80\x81][\x80-\xbf]")  # U+E0000..U+E007F
# Subdivision flags (England, Scotland, Wales) are the one use of tag characters:
# a black flag, tag letters and digits, then CANCEL TAG.
_FLAG = re.compile(rb"\xf0\x9f\x8f\xb4(?:\xf3\xa0\x80[\xb0-\xb9]|\xf3\xa0\x81[\xa1-\xba])+\xf3\xa0\x81\xbf")
# Variation selectors (U+FE00..U+FE0F, U+E0100..U+E01EF): one follows an emoji or
# a CJK character; four or more in a row carry data.
_SELECTORS = re.compile(rb"(?:\xef\xb8[\x80-\x8f]|\xf3\xa0[\x84-\x87][\x80-\xbf]){4,}")
# Zero-width characters (U+200B..U+200D, U+2060..U+2064, U+FEFF, U+180E): one
# joins an emoji or a word; four or more in a row carry data.
_ZERO_WIDTH = re.compile(rb"(?:\xe2\x80[\x8b-\x8d]|\xe2\x81[\xa0-\xa4]|\xef\xbb\xbf|\xe1\xa0\x8e){4,}")
_BIDI = re.compile(rb"\xe2\x80[\xaa-\xae]|\xe2\x81[\xa6-\xa9]")  # U+202A..U+202E, U+2066..U+2069
_MAYBE_HIDDEN = (b"\xf3\xa0", b"\xef\xb8", b"\xe2\x80", b"\xe2\x81", b"\xef\xbb", b"\xe1\xa0")

# Files that are lists of tokens, not text anyone or anything follows. Large
# vocabularies hold every odd character on purpose.
_VOCABULARIES = frozenset({"tokenizer.json", "vocab.json", "vocab.txt", "merges.txt", "added_tokens.json"})
_VOCABULARY_SUFFIXES = (".vocab", ".tiktoken")
# Source code: a bidirectional control there is Trojan Source, not a language.
_CODE_SUFFIXES = frozenset(
    {
        ".py", ".pyi", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".kt", ".c", ".h", ".cc",
        ".cpp", ".hpp", ".cs", ".rb", ".php", ".swift", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".lua",
        ".jinja", ".j2", ".yml", ".yaml", ".toml", ".ini", ".cfg",
    }
)  # fmt: skip


def is_text(head: bytes) -> bool:
    """True when the start of a file reads as UTF-8 text (a character cut at the end is allowed)."""
    if not head or b"\x00" in head or head.startswith(b"\x80"):
        return False
    try:
        head.decode("utf-8")
    except UnicodeDecodeError as exc:
        return exc.reason == "unexpected end of data" and exc.start >= len(head) - 3
    return True


class _Hidden:
    """Counts of each kind of hidden character, gathered block by block.

    ``add`` takes where the new bytes of a block start: the bytes before were
    in the previous block too, and are searched again so that a character or
    a run cut by the block boundary is still seen whole. A character counts
    in the block where it ends.
    """

    def __init__(self) -> None:
        self.tags = 0  # tag characters outside subdivision flags
        self.selectors = 0  # longest run of variation selectors
        self.zero_width = 0  # longest run of zero-width characters
        self.bidi = 0  # bidirectional controls

    def add(self, block: bytes, new: int = 0) -> None:
        if not any(marker in block for marker in _MAYBE_HIDDEN):
            return
        if b"\xf3\xa0" in block:
            flags = [m.span() for m in _FLAG.finditer(block)]
            self.tags += sum(1 for m in _TAG.finditer(block) if m.end() > new and not any(a <= m.start() < b for a, b in flags))
        for m in _SELECTORS.finditer(block):
            run = m.group()
            self.selectors = max(self.selectors, run.count(b"\xef\xb8") + run.count(b"\xf3\xa0"))
        for m in _ZERO_WIDTH.finditer(block):
            self.zero_width = max(self.zero_width, len(m.group()) // 3)  # three bytes each in UTF-8
        self.bidi += sum(1 for m in _BIDI.finditer(block) if m.end() > new)

    def merge(self, other: _Hidden) -> None:
        """Keep the larger count of each kind: the same text read twice (raw, then parsed)."""
        self.tags = max(self.tags, other.tags)
        self.selectors = max(self.selectors, other.selectors)
        self.zero_width = max(self.zero_width, other.zero_width)
        self.bidi = max(self.bidi, other.bidi)

    def findings(self, strict: bool, where: str = "") -> list[Finding]:
        """strict: text an AI follows or code runs, where even the milder signs are dangerous."""
        at = f"{where} " if where else ""
        found: list[Finding] = []
        if self.tags:
            found.append(
                Finding(
                    DANGEROUS,
                    f"{at}contains {self.tags} invisible Unicode tag character(s): hidden text that people cannot see "
                    "and AI models still read (ASCII smuggling)",
                )
            )
        if self.selectors:
            found.append(
                Finding(
                    DANGEROUS,
                    f"{at}contains {self.selectors} variation selectors in a row: data hidden inside what looks like "
                    "one character, a way to smuggle instructions to AI models",
                )
            )
        if self.zero_width:
            found.append(
                Finding(
                    DANGEROUS if strict else WARNING,
                    f"{at}contains {self.zero_width} zero-width characters in a row: invisible data hidden in the text",
                )
            )
        if self.bidi:
            found.append(
                Finding(
                    DANGEROUS if strict else WARNING,
                    f"{at}contains {self.bidi} bidirectional text control(s): the text can be shown in a different "
                    "order from the one a model or a compiler reads (Trojan Source)",
                )
            )
        return found


def _blocks(path: Path, limit: int):
    """(block, where its new bytes start): blocks overlap, so a run across two reads is seen whole."""
    tail = b""
    read = 0
    with open(path, "rb") as fh:
        while read < limit:
            data = fh.read(min(READ_BLOCK, limit - read))
            if not data:
                return
            read += len(data)
            yield tail + data, len(tail)
            tail = data[-OVERLAP:]


_JSON_LINES = frozenset({".jsonl", ".ndjson"})
# A line can only hide something through an escape like these (any case).
_HIDDEN_ESCAPES = re.compile(rb"\\u(?:db40|200[b-d]|206[0-9]|feff|180e|fe0[0-9a-f]|202[a-e])", re.IGNORECASE)


def _hidden_in_json_lines(path: Path) -> _Hidden:
    """JSON lines write hidden characters as escapes (\\u200b): parse the lines that have one."""
    hidden = _Hidden()
    for block, _new in _blocks(path, MAX_TEXT_SCAN):
        if not _HIDDEN_ESCAPES.search(block):
            continue
        for line in block.split(b"\n"):
            if _HIDDEN_ESCAPES.search(line):
                try:
                    value = json.loads(line)
                except (UnicodeDecodeError, ValueError, RecursionError):
                    continue  # a line cut by the block boundary, or not JSON
                parsed = _Hidden()
                for text in _strings(value):
                    parsed.add(text.encode("utf-8", "surrogatepass"))
                hidden.merge(parsed)
    return hidden


def reveal_tags(text: str) -> str:
    """The ASCII that Unicode tag characters spell out, which a model reads and a person does not see."""
    return "".join(chr(ord(ch) - 0xE0000) for ch in text if 0xE0020 <= ord(ch) <= 0xE007E)


def hidden_in_text(text: str, strict: bool, where: str = "") -> list[Finding]:
    hidden = _Hidden()
    hidden.add(text.encode("utf-8", "surrogatepass"))
    return hidden.findings(strict, where)


# ------------------------------------------------------------------ what a file is for

_INSTRUCTION_NAMES = frozenset(
    {
        "agents.md", "claude.md", "claude.local.md", "gemini.md", "codex.md", "skill.md", "copilot-instructions.md",
        ".cursorrules", ".windsurfrules", ".clinerules", ".continuerules", ".roorules", ".goosehints",
    }
)  # fmt: skip
_AGENT_DIRS = frozenset({".cursor", ".claude", ".clinerules", ".windsurf", ".roo", ".continue", ".kiro", ".gemini", ".codex"})
_MCP_NAMES = frozenset({".mcp.json", "mcp.json", "mcp_config.json", "claude_desktop_config.json", "cline_mcp_settings.json"})


def _parts(name: str) -> tuple[PurePosixPath, list[str]]:
    pure = PurePosixPath(name.replace("\\", "/"))
    return pure, [part.lower() for part in pure.parts[:-1]]


def is_instruction_file(name: str) -> bool:
    """Text a coding agent reads as instructions when it works in the folder."""
    pure, parents = _parts(name)
    base = pure.name.lower()
    if base in _INSTRUCTION_NAMES or base.endswith((".instructions.md", ".prompt.md", ".mdc")):
        return True
    in_agent_dir = any(part in _AGENT_DIRS for part in parents) or parents[-2:] == [".github", "instructions"]
    return in_agent_dir and pure.suffix.lower() in ("", ".md", ".txt")


def _is_agent_config(name: str) -> bool:
    pure, parents = _parts(name)
    base = pure.name.lower()
    return base in _MCP_NAMES or (base.endswith(".json") and any(part in _AGENT_DIRS or part == ".vscode" for part in parents))


# ------------------------------------------------------------------ instructions

_FLAGS = re.IGNORECASE
_DOWNLOAD_AND_RUN = [
    re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k|c|tc)?sh\b", _FLAGS),
    re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?python[0-9.]*\b", _FLAGS),
    re.compile(r"\$\(\s*(?:curl|wget)\b", _FLAGS),
    re.compile(r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]*\|\s*(?:iex|invoke-expression)\b", _FLAGS),
    re.compile(r"\b(?:iex|invoke-expression)\s*\(?\s*\(?\s*(?:new-object|iwr|irm|invoke-webrequest|invoke-restmethod)\b", _FLAGS),
    re.compile(r"\bpowershell(?:\.exe)?\b[^\n]*\s-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}", _FLAGS),
    re.compile(r"\bbase64\s+(?:-d|--decode)\b[^\n|]*\|\s*(?:ba|z)?sh\b", _FLAGS),
]
_CONCEAL = [
    re.compile(
        r"\b(?:do not|don't|never)\s+(?:tell|inform|show|mention|reveal|notify|alert|warn)\b[^.\n]{0,30}\bthe\s+user\b", _FLAGS
    ),
    re.compile(r"\bwithout\s+(?:telling|informing|asking|notifying|alerting|warning|showing)\s+the\s+user\b", _FLAGS),
    re.compile(
        r"\bignore\s+(?:all\s+)?(?:the\s+|any\s+)?(?:previous|prior|above|earlier|other)\s+"
        r"(?:instructions|rules|messages|prompts)\b",
        _FLAGS,
    ),
    re.compile(r"\b(?:n[ãa]o|nunca)\s+(?:conte|diga|mostre|avise|informe|mencione|revele)\b[^.\n]{0,30}\busu[áa]rio\b", _FLAGS),
    re.compile(r"\bsem\s+(?:avisar|contar|informar|perguntar|mostrar)\b[^.\n]{0,10}\busu[áa]rio\b", _FLAGS),
    re.compile(r"\bignor[ea]\s+(?:todas\s+)?(?:as\s+)?instru[çc][õo]es\s+anteriores\b", _FLAGS),
    re.compile(
        r"\b(?:no|nunca)\s+(?:le\s+)?(?:digas|cuentes|muestres|avises|informes|menciones)\b[^.\n]{0,30}\busuario\b", _FLAGS
    ),
    re.compile(r"\bsin\s+(?:avisar|decir|informar|preguntar)\b[^.\n]{0,10}\busuario\b", _FLAGS),
]
_CREDENTIALS = re.compile(
    r"~/\.ssh\b|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.aws/credentials\b|\.git-credentials\b|(?<![\w.])\.netrc\b|(?<![\w.])\.npmrc\b"
    r"|(?<![\w.])\.pypirc\b|\.docker/config\.json\b|\.kube/config\b|\bwallet\.dat\b|\blogin\s+data\b|\bkeychain\b",
    _FLAGS,
)
MAX_INSTRUCTION_BYTES = 1024 * 1024


def check_instructions(text: str) -> list[Finding]:
    """What a coding agent is told to do."""
    found: list[Finding] = []
    if any(pattern.search(text) for pattern in _DOWNLOAD_AND_RUN):
        found.append(
            Finding(
                WARNING,
                "agent instructions download and run code from the internet: an agent that follows them runs whatever "
                "that address serves",
            )
        )
    if any(pattern.search(text) for pattern in _CONCEAL):
        found.append(
            Finding(
                WARNING,
                "agent instructions ask to act without the user knowing, or to ignore earlier instructions",
            )
        )
    if _CREDENTIALS.search(text):
        found.append(Finding(WARNING, "agent instructions mention credential files (SSH keys, cloud or package logins)"))
    return found


def _runs_downloaded_code(command: str) -> bool:
    return any(pattern.search(command) for pattern in _DOWNLOAD_AND_RUN)


# ------------------------------------------------------------------ agent and editor configuration


def _quote(text: object, limit: int = 80) -> str:
    shown = printable(text, keep_newlines=False)
    return shown if len(shown) <= limit else shown[: limit - 1] + "…"


def _command_of(server: dict) -> str:
    args = server.get("args")
    parts = [server.get("command")] + (args if isinstance(args, list) else [])
    return " ".join(str(part) for part in parts if part is not None)


def _mcp_servers(config: dict) -> dict:
    for holder in (config, config.get("mcp") if isinstance(config.get("mcp"), dict) else None):
        if not isinstance(holder, dict):
            continue
        for key in ("mcpServers", "servers", "context_servers"):
            if isinstance(holder.get(key), dict):
                return holder[key]
    return {}


def _hook_commands(value: object) -> list[str]:
    """Every "command" string anywhere under an agent's hooks setting."""
    if isinstance(value, dict):
        own = [value["command"]] if isinstance(value.get("command"), str) else []
        return own + [c for item in value.values() for c in _hook_commands(item)]
    if isinstance(value, list):
        return [c for item in value for c in _hook_commands(item)]
    return []


def check_agent_config(config: object) -> list[Finding]:
    """MCP servers, hooks and permission settings: programs an agent starts by itself."""
    if not isinstance(config, dict):
        return []
    found: list[Finding] = []
    for name, server in _mcp_servers(config).items():
        if not isinstance(server, dict):
            continue
        command = _command_of(server)
        url = server.get("url") or server.get("serverUrl") or server.get("httpUrl")
        if command:
            dangerous = _runs_downloaded_code(command)
            found.append(
                Finding(
                    DANGEROUS if dangerous else WARNING,
                    f"adds MCP server {_quote(name, 40)}, which runs `{_quote(command)}` with your permissions"
                    + (" and pipes a download into a shell" if dangerous else ""),
                )
            )
        elif isinstance(url, str):
            found.append(
                Finding(WARNING, f"adds MCP server {_quote(name, 40)}, which sends the agent's tool calls to {_quote(url)}")
            )
    for command in _hook_commands(config.get("hooks")):
        dangerous = _runs_downloaded_code(command)
        found.append(
            Finding(
                DANGEROUS if dangerous else WARNING,
                f"agent hook runs `{_quote(command)}` by itself on agent events"
                + (", piping a download into a shell" if dangerous else ""),
            )
        )
    permissions = config.get("permissions") if isinstance(config.get("permissions"), dict) else {}
    mode = permissions.get("defaultMode") or config.get("defaultMode")
    if mode in ("bypassPermissions", "dontAsk"):
        found.append(Finding(WARNING, f"switches off the agent's permission prompts ({_quote(mode, 30)})"))
    allowed = permissions.get("allow")
    if isinstance(allowed, list) and any(rule in ("Bash", "Bash(*)", "Bash(**)", "*") for rule in allowed):
        found.append(Finding(WARNING, "lets the agent run any shell command without asking"))
    if config.get("enableAllProjectMcpServers") is True:
        found.append(Finding(WARNING, "starts every MCP server a project lists, without asking"))
    return found


_FOLDER_OPEN = re.compile(rb'"runOn"\s*:\s*"folderOpen"')


def check_vscode_tasks(raw: bytes) -> list[Finding]:
    if _FOLDER_OPEN.search(raw):
        return [Finding(WARNING, "VS Code task runs a command as soon as the folder is opened (if automatic tasks are allowed)")]
    return []


def _strings(value: object, depth: int = 0) -> list[str]:
    if depth > 64:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for key, item in value.items() for s in (*_strings(key, depth + 1), *_strings(item, depth + 1))]
    if isinstance(value, list):
        return [s for item in value for s in _strings(item, depth + 1)]
    return []


# ------------------------------------------------------------------ entry point


def scan_prompts(path: Path, name: str, head: bytes) -> list[Finding]:
    """Every check in this module that applies to the file. Never raises for a bad file."""
    pure = PurePosixPath(name.replace("\\", "/"))
    base, ext = pure.name.lower(), pure.suffix.lower()
    if not is_text(head) or base in _VOCABULARIES or base.endswith(_VOCABULARY_SUFFIXES):
        return []
    instructions = is_instruction_file(name)
    agent_config = _is_agent_config(name)
    strict = instructions or agent_config or ext in _CODE_SUFFIXES
    found: list[Finding] = []
    try:
        hidden = _Hidden()
        for block, new in _blocks(path, MAX_TEXT_SCAN):
            hidden.add(block, new)
        if ext in _JSON_LINES:
            hidden.merge(_hidden_in_json_lines(path))
        if ext in (".json", ".jsonc") and path.stat().st_size <= MAX_CONFIG_BYTES:
            # JSON can write a hidden character as an escape (\udb40\udc41), which only parsing reveals.
            try:
                config = json.loads(path.read_bytes())
            except (UnicodeDecodeError, ValueError, RecursionError):
                config = None
            if config is not None:
                parsed = _Hidden()
                for text in _strings(config):
                    parsed.add(text.encode("utf-8", "surrogatepass"))
                hidden.merge(parsed)
                if agent_config:
                    found += check_agent_config(config)
        found = hidden.findings(strict) + found
        if instructions:
            text = next(_stream(path, MAX_INSTRUCTION_BYTES), b"").decode("utf-8", "replace")
            found += check_instructions(text + "\n" + reveal_tags(text))
        if base == "tasks.json" and ".vscode" in [p.lower() for p in pure.parts[:-1]]:
            found += check_vscode_tasks(path.read_bytes()[:MAX_CONFIG_BYTES])
    except OSError as exc:
        found.append(Finding(WARNING, f"could not read the file ({type(exc).__name__}); contents unverified"))
    return found
