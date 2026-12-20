"""Incremental file following that survives rotation, truncation and restarts.

:class:`FileFollower` follows every file matching a path or glob. Files are tracked by
``(st_dev, st_ino)``, not by name, which makes rotation fall out naturally:

* **rename rotation** (``access.log`` -> ``access.log.1`` + new ``access.log``): the old inode
  no longer matches the pattern (or matches under a new name); it is drained to EOF through
  the still-open handle, then closed. The new inode is read from offset 0.
* **copytruncate**: same inode, size drops below our offset -> restart at 0.
* **glob**: new matching files appear at any time and are read from the start.
* **gzip**: ``*.gz`` matches are read once, whole, and remembered (never re-read).
* **restart**: :meth:`checkpoint` returns ``{path, dev, ino, offset}`` per file, where offset
  counts only complete lines; :meth:`restore` resumes from there when the inode still matches.

Only complete (newline-terminated) lines are returned. A line longer than ``max_line`` bytes
is discarded and counted in ``oversize_dropped`` — never fatal.
"""

from __future__ import annotations

import glob
import gzip
import os
from dataclasses import dataclass
from typing import Any, BinaryIO

_GLOB_CHARS = set("*?[")


@dataclass
class _Tracked:
    path: str
    handle: BinaryIO
    pos: int  # bytes read so far (including a pending partial line)
    partial: bytes = b""
    skipping: bool = False  # inside an oversize line, discard until newline

    @property
    def offset(self) -> int:
        """Offset of the end of the last complete line."""
        return self.pos - len(self.partial)


class FileFollower:
    """Follow one path or glob pattern."""

    def __init__(self, pattern: str, start_at: str = "end", max_line: int = 65536,
                 max_bytes_per_poll: int = 4 << 20):
        self.pattern = pattern
        self.start_at = start_at
        self.max_line = max_line
        self.max_bytes_per_poll = max_bytes_per_poll
        self.files: dict[tuple[int, int], _Tracked] = {}
        self.gz_done: set[str] = set()
        self.oversize_dropped = 0
        self.read_errors = 0
        self._first_scan = True
        self._restored: dict[tuple[int, int], int] = {}
        self._resumed = False

    # ------------------------------------------------------------------ helpers
    def _matches(self) -> list[str]:
        if _GLOB_CHARS & set(self.pattern):
            return sorted(glob.glob(self.pattern))
        return [self.pattern] if os.path.exists(self.pattern) else []

    def _read(self, tr: _Tracked, budget: int) -> tuple[list[str], int]:
        lines: list[str] = []
        used = 0
        while used < budget:
            try:
                chunk = tr.handle.read(min(1 << 20, budget - used))
            except OSError:
                self.read_errors += 1
                break
            if not chunk:
                break
            used += len(chunk)
            tr.pos += len(chunk)
            data = tr.partial + chunk
            parts = data.split(b"\n")
            tr.partial = parts.pop()
            for raw in parts:
                if tr.skipping:
                    tr.skipping = False
                    continue
                if len(raw) > self.max_line:
                    self.oversize_dropped += 1
                    continue
                lines.append(raw.rstrip(b"\r").decode("utf-8", errors="replace"))
            if len(tr.partial) > self.max_line:
                if not tr.skipping:
                    self.oversize_dropped += 1
                tr.skipping = True
                tr.partial = b""
        return lines, used

    def _open(self, path: str, key: tuple[int, int], size: int) -> _Tracked | None:
        try:
            fh = open(path, "rb")  # noqa: SIM115 - handle lives in _Tracked
        except OSError:
            self.read_errors += 1
            return None
        if key in self._restored and self._restored[key] <= size:
            offset = self._restored.pop(key)
        elif self._first_scan and not self._resumed and self.start_at == "end":
            offset = size
        else:
            offset = 0
        self._restored.pop(key, None)
        fh.seek(offset)
        return _Tracked(path=path, handle=fh, pos=offset)

    def _read_gzip(self, path: str, gz_key: str) -> list[str]:
        self.gz_done.add(gz_key)
        if self._first_scan and not self._resumed and self.start_at == "end":
            return []
        lines: list[str] = []
        try:
            with gzip.open(path, "rb") as fh:
                for raw in fh:
                    raw = raw.rstrip(b"\n").rstrip(b"\r")
                    if len(raw) > self.max_line:
                        self.oversize_dropped += 1
                        continue
                    lines.append(raw.decode("utf-8", errors="replace"))
        except (OSError, EOFError, gzip.BadGzipFile):
            self.read_errors += 1
        return lines

    # --------------------------------------------------------------------- poll
    def poll(self) -> list[str]:
        """Return new complete lines from all matching files (bounded per call)."""
        out: list[str] = []
        current: dict[tuple[int, int], tuple[str, os.stat_result]] = {}
        gz_paths: list[tuple[str, str]] = []
        for path in self._matches():
            try:
                st = os.stat(path)
            except OSError:
                continue
            if path.endswith(".gz"):
                gz_key = f"{st.st_dev}:{st.st_ino}:{st.st_size}"
                if gz_key not in self.gz_done:
                    gz_paths.append((path, gz_key))
                continue
            current[(st.st_dev, st.st_ino)] = (path, st)

        # 1. Files that disappeared or were rotated out of the pattern: drain then close.
        for key in [k for k in self.files if k not in current]:
            tr = self.files.pop(key)
            lines, _ = self._read(tr, 1 << 30)
            out.extend(lines)
            tr.handle.close()

        # 2. Compressed rotations, once each.
        for path, gz_key in gz_paths:
            out.extend(self._read_gzip(path, gz_key))

        # 3. Live files, oldest first so rotated siblings come before the fresh file.
        budget = self.max_bytes_per_poll
        for key, (path, st) in sorted(current.items(), key=lambda kv: (kv[1][1].st_mtime, kv[1][0])):
            tr = self.files.get(key)
            if tr is None:
                tr = self._open(path, key, st.st_size)
                if tr is None:
                    continue
                self.files[key] = tr
            tr.path = path
            if st.st_size < tr.pos:  # copytruncate / truncation
                tr.handle.seek(0)
                tr.pos = 0
                tr.partial = b""
                tr.skipping = False
            if st.st_size > tr.pos and budget > 0:
                lines, used = self._read(tr, budget)
                budget -= used
                out.extend(lines)
        self._first_scan = False
        return out

    def drain(self, max_rounds: int = 1000) -> list[str]:
        """Poll until nothing new is available (used by ``--once`` and tests)."""
        out: list[str] = []
        for _ in range(max_rounds):
            got = self.poll()
            if not got:
                break
            out.extend(got)
        return out

    def close(self) -> None:
        for tr in self.files.values():
            try:
                tr.handle.close()
            except OSError:
                pass
        self.files.clear()

    # --------------------------------------------------------------- checkpoint
    def checkpoint(self) -> dict[str, Any]:
        return {
            "pattern": self.pattern,
            "files": [{"path": tr.path, "dev": k[0], "ino": k[1], "offset": tr.offset}
                      for k, tr in self.files.items()],
            "gz_done": sorted(self.gz_done),
        }

    def restore(self, snap: dict[str, Any]) -> None:
        """Load a checkpoint; must be called before the first :meth:`poll`."""
        self._resumed = True
        for f in snap.get("files", []):
            try:
                self._restored[(int(f["dev"]), int(f["ino"]))] = int(f["offset"])
            except (KeyError, TypeError, ValueError):
                continue
        self.gz_done = {str(x) for x in snap.get("gz_done", [])}
