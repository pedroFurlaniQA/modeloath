"""Watch sealed artifacts while a long job (training, evaluation) runs.

``verify`` answers "were the files right at this moment?". A training run
can last hours, and a dataset swapped halfway through, then put back, would
pass a check before and after the run. The watcher polls file metadata
(size, modification time) and re-hashes a file as soon as it is touched, so
a change is reported when it happens, and a file that deviated even once
keeps the run marked as failed, even if it is later restored.

Polling needs no extra dependencies and works on every OS and filesystem,
including network mounts where change notifications are unreliable. The
trade-off: a write that keeps both size and modification time identical,
or one that happens and is undone within a single interval, can be missed.
"""

from __future__ import annotations

import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .manifest import leaves_out, list_files
from .verify import check_file

# Event kinds
MODIFIED = "modified"  # content differs from the sealed file
ADDED = "added"  # a file that is not in the manifest appeared
REMOVED = "removed"  # a sealed file disappeared
RESTORED = "restored"  # a file that had deviated matches the seal again
TOUCHED = "touched"  # metadata changed but the content still matches
SYMLINK = "symlink"  # a symlink appeared
UNREADABLE = "unreadable"  # the system refuses to list a folder or read a file, so changes there cannot be seen

VIOLATIONS = frozenset({MODIFIED, ADDED, REMOVED, SYMLINK, UNREADABLE})


@dataclass(frozen=True)
class Event:
    time: float
    kind: str
    path: str
    detail: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Watcher:
    root: Path
    manifest: dict[str, Any]
    hmac_key: bytes | None = None
    manifest_path: Path | None = None
    events: list[Event] = field(default_factory=list)
    ever_deviated: set[str] = field(default_factory=set)
    _deviating: set[str] = field(default_factory=set)
    _snapshot: dict[str, tuple[int, int]] = field(default_factory=dict)
    _blocked: set[str] = field(default_factory=set)  # folders and files that cannot be looked at now
    _unread: set[str] = field(default_factory=set)  # files that were touched and could not be read yet

    def __post_init__(self) -> None:
        self.root = Path(self.root)
        self._expected = {e["path"]: e for e in self.manifest["files"]}
        self._chunk_size = self.manifest.get("chunk_size") or 0
        self._snapshot, _, _ = self._stat_all()

    @property
    def ok(self) -> bool:
        """True while no file has ever deviated from the seal."""
        return not self.ever_deviated

    def _stat_all(self) -> tuple[dict[str, tuple[int, int]], list[str], dict[str, OSError]]:
        exclude = self.manifest.get("exclude", [])
        listing = list_files(self.root, exclude, self.manifest_path)
        blocked = {folder: exc for folder, exc in listing.unreadable.items() if not leaves_out(exclude, folder)}
        snapshot = {}
        for rel in listing.files:
            try:
                st = (self.root / rel).stat()
            except FileNotFoundError:  # removed between listing and stat
                continue
            except OSError as exc:
                blocked[rel] = exc
                continue
            snapshot[rel] = (st.st_size, st.st_mtime_ns)
        return snapshot, listing.symlinks, blocked

    def _record(self, kind: str, path: str, detail: dict[str, Any] | None = None) -> Event:
        event = Event(time.time(), kind, path, detail)
        self.events.append(event)
        if kind in VIOLATIONS:
            self.ever_deviated.add(path)
            self._deviating.add(path)
        elif kind == RESTORED:
            self._deviating.discard(path)
        return event

    def _check_content(self, path: str) -> Event | None:
        try:
            matches, where = check_file(self.root / path, self._expected[path], self._chunk_size, self.hmac_key)
        except FileNotFoundError:
            self._unread.discard(path)
            return self._record(REMOVED, path)
        except OSError as exc:
            if path not in self._unread:  # said once, then tried again at every poll
                self._unread.add(path)
                return self._record(UNREADABLE, path, {"reason": type(exc).__name__})
            return None
        self._unread.discard(path)
        if not matches:
            return self._record(MODIFIED, path, where)
        return self._record(RESTORED if path in self._deviating else TOUCHED, path)

    def poll(self) -> list[Event]:
        """Compare the directory with the last snapshot; return new events."""
        before = len(self.events)
        current, symlinks, blocked = self._stat_all()
        for path, exc in blocked.items():
            if path not in self._blocked:
                self._record(UNREADABLE, path, {"reason": type(exc).__name__})
        self._deviating -= self._blocked - set(blocked) - set(self._expected)  # can be looked at again
        self._blocked = set(blocked)
        # Not seen is not removed: compare those files with what they were once they can be seen again.
        for path, seen in self._snapshot.items():
            if path not in current and any(b in (".", path) or path.startswith(b + "/") for b in blocked):
                current[path] = seen
        for link in symlinks:
            if link not in self._deviating:
                self._record(SYMLINK, link)
        for path in sorted(set(current) | set(self._snapshot)):
            old, new = self._snapshot.get(path), current.get(path)
            if old == new:
                continue
            sealed = path in self._expected
            if new is None:
                if sealed:
                    self._record(REMOVED, path)
                else:
                    self._deviating.discard(path)  # an extra file went away again
            elif sealed:
                self._check_content(path)
            elif old is None:
                self._record(ADDED, path)
            else:
                self._record(MODIFIED, path)  # an unsealed extra file keeps changing
        for path in self._unread & set(current):
            current[path] = (-1, -1)  # never equal to a real one: read it again next time
        self._snapshot = current
        return self.events[before:]


@dataclass
class WatchResult:
    ok: bool
    events: list[Event]
    command_exit: int | None
    killed: bool
    interrupted: bool


def run_watch(
    watcher: Watcher,
    command: Sequence[str] | None,
    interval: float,
    duration: float | None = None,
    kill_on_change: bool = False,
    on_event: Callable[[Event], None] = lambda e: None,
) -> WatchResult:
    """Poll until the command exits (or duration elapses, or Ctrl+C)."""
    process = subprocess.Popen(list(command)) if command else None
    deadline = time.monotonic() + duration if duration is not None else None
    killed = interrupted = False
    try:
        while True:
            if process is not None and process.poll() is not None:
                break
            if deadline is not None and time.monotonic() >= deadline:
                break
            time.sleep(interval)
            for event in watcher.poll():
                on_event(event)
            if kill_on_change and not watcher.ok and process is not None and process.poll() is None:
                process.terminate()
                killed = True
    except KeyboardInterrupt:
        interrupted = True
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
        for event in watcher.poll():  # catch anything since the last poll
            on_event(event)

    return WatchResult(
        ok=watcher.ok,
        events=list(watcher.events),
        command_exit=process.wait() if process is not None else None,
        killed=killed,
        interrupted=interrupted,
    )
