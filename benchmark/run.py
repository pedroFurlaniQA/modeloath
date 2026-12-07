"""Run several scanners over the corpus built by make_corpus.py and write the results.

    python benchmark/run.py CORPUS_DIR OUT_DIR modeloath=modeloath picklescan=picklescan modelscan=modelscan \
        fickling=fickling modelaudit=modelaudit

Each NAME=COMMAND pair gives the executable of one tool (install each in its
own virtual environment to avoid dependency clashes). Every tool is run once
per file, through its own command line, with its default settings.

Each run is reduced to one outcome:

    BLOCK  the tool says the file is dangerous (its failing verdict)
    WARN   the tool raises something short of that (suspicious, unknown)
    PASS   the tool reports nothing
    SKIP   the tool says it does not scan this kind of file
    ERROR  the tool crashed or could not read the file

For a malicious file only BLOCK counts as caught. For a benign file BLOCK is a
false alarm.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from pathlib import Path

TIMEOUT = 300


def run(command: list[str], stdout_only: bool = False) -> tuple[int, str]:
    try:
        done = subprocess.run(
            command, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=TIMEOUT, check=False
        )
    except subprocess.TimeoutExpired:
        return -1, "TIMEOUT"
    return done.returncode, done.stdout if stdout_only else done.stdout + "\n" + done.stderr


def modeloath(exe: str, path: Path) -> str:
    code, out = run([exe, "check", str(path), "--json"])
    try:
        verdict = json.loads(out[out.index("{") : out.rindex("}") + 1])["verdict"]
    except (ValueError, KeyError):
        return "ERROR"
    return {"do-not-use": "BLOCK", "look-first": "WARN", "no-known-problems": "PASS"}.get(verdict, "ERROR")


def picklescan(exe: str, path: Path) -> str:
    code, out = run([exe, "-p", str(path)])
    count = {k: int(v) for k, v in re.findall(r"(Scanned files|Infected files|Suspicious globals|Dangerous globals): (\d+)", out)}
    if code not in (0, 1) or not count:
        return "ERROR"
    if count.get("Infected files") or count.get("Dangerous globals"):
        return "BLOCK"
    if count.get("Suspicious globals"):
        return "WARN"
    return "PASS" if count.get("Scanned files") else "SKIP"


def modelscan(exe: str, path: Path) -> str:
    code, out = run([exe, "-p", str(path)])
    levels = {k: int(v) for k, v in re.findall(r"- (LOW|MEDIUM|HIGH|CRITICAL): (\d+)", out)}
    if levels.get("CRITICAL") or levels.get("HIGH"):
        return "BLOCK"
    if levels.get("MEDIUM") or levels.get("LOW"):
        return "WARN"
    if "No issues found" in out and "Scanning " in out and code == 0:
        return "PASS"
    if code == 3 or "skipped" in out.lower() or "No issues found" in out:
        return "SKIP"
    return "ERROR"


def fickling(exe: str, path: Path) -> str:
    code, out = run([exe, "--check-safety", str(path)])
    if "Traceback" in out or code not in (0, 1):
        return "ERROR"
    return "BLOCK" if code == 1 else "PASS"


def modelaudit(exe: str, path: Path) -> str:
    code, out = run([exe, "scan", str(path), "--format", "json"], stdout_only=True)
    try:
        report = json.loads(out[out.index("{") : out.rindex("}") + 1])
    except ValueError:
        return "ERROR"
    severities = {str(issue.get("severity", "")).lower() for issue in report.get("issues", [])}
    if severities & {"critical", "error", "high"}:
        return "BLOCK"
    if severities & {"warning", "medium", "low"}:
        return "WARN"
    if not report.get("files_scanned", 1):
        return "SKIP"
    return "PASS" if code == 0 else "ERROR"


ADAPTERS = {
    "modeloath": modeloath,
    "picklescan": picklescan,
    "modelscan": modelscan,
    "fickling": fickling,
    "modelaudit": modelaudit,
}


def version(name: str, exe: str) -> str:
    if name == "modeloath":  # an editable install: ask the code, not the package metadata
        code, out = run([exe, "--version"])
        return (out.split() or ["?"])[-1] + " (this repository)"
    python = Path(exe).with_name("python.exe" if exe.lower().endswith(".exe") else "python")
    code, out = run([str(python), "-m", "pip", "show", name])
    match = re.search(r"^Version: (\S+)", out, re.MULTILINE)
    return match.group(1) if match else "?"


def main() -> None:
    corpus, out_dir = Path(sys.argv[1]), Path(sys.argv[2])
    tools = dict(pair.split("=", 1) for pair in sys.argv[3:])
    cases = json.loads((corpus / "corpus.json").read_text(encoding="utf-8"))
    versions = {name: version(name, exe) for name, exe in tools.items()}
    started = time.time()
    for index, entry in enumerate(cases, 1):
        entry["outcomes"] = {name: ADAPTERS[name](exe, corpus / entry["file"]) for name, exe in tools.items()}
        print(f"[{index}/{len(cases)}] {entry['file']}: {entry['outcomes']}", flush=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    result = {"versions": versions, "seconds": round(time.time() - started), "cases": cases}
    (out_dir / "results.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    print(f"wrote {out_dir / 'results.json'}")


if __name__ == "__main__":
    main()
