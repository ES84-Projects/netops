"""Conservative log cursors; advance only after successful archive delivery."""
from __future__ import annotations

from contextlib import contextmanager
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from collections import deque
from io import BytesIO
import zlib


@contextmanager
def export_lock(path: Path, *, operation: str = "daily export"):
    """OS lock releases automatically after a crash; the lock file is persistent."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as stream:
        stream.seek(0, os.SEEK_END)
        if stream.tell() == 0:
            stream.write(b"0")
            stream.flush()
        stream.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise RuntimeError(f"Another {operation} holds {path}") from exc
        try:
            yield
        finally:
            stream.seek(0)
            if os.name == "nt":
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(stream, fcntl.LOCK_UN)


def load_state(path: Path) -> dict:
    if not path.exists():
        return {"version": 1, "devices": {}}
    state = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(state, dict) or state.get("version") != 1 or not isinstance(state.get("devices"), dict):
        raise ValueError(f"Invalid Junos cursor state: {path}; preserve it for recovery")
    for streams in state["devices"].values():
        if not isinstance(streams, dict):
            raise ValueError("Invalid device cursor")
        for cursor in streams.values():
            if (not isinstance(cursor, list) or not cursor or len(cursor) > 32
                    or any(not isinstance(item, str) or not re.fullmatch(r"[a-f0-9]{64}", item) for item in cursor)):
                raise ValueError("Invalid log cursor")
    return state


def save_state(path: Path, state: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, filename = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    temporary = Path(filename)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(state, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def incremental_logs(logs: dict[str, bytes], previous: dict, stream_bases: set[str] | None = None) -> tuple[dict, dict, list[str]]:
    """Match a 32-line tail across oldest-to-newest rotations, never by wall time.

    Missing overlap means replay all available data and report a possible gap.
    Cursor hashes contain no raw audit contents. Commit history stays a snapshot.
    """
    groups: dict[str, list] = {}
    output = {}
    warnings = []
    pending = dict(previous)

    def stream_name(name):
        # Configured names may themselves end in digits or .txt. Prefer exact
        # base names over guessing that those suffixes indicate a rotation.
        if stream_bases:
            if name in stream_bases:
                return name, -1
            for base in sorted(stream_bases, key=len, reverse=True):
                match = re.fullmatch(re.escape(base) + r"\.(\d+)(?:\.gz|\.txt)?", name)
                if match:
                    return base, int(match[1])
        match = re.fullmatch(r"(.+)\.(\d+)(?:\.gz|\.txt)?", name)
        return (match[1], int(match[2])) if match else (name, -1)

    for name, payload in logs.items():
        if not name.startswith("junos-log/") or name.endswith("_commit-history.txt"):
            output[name] = payload
            continue
        base, rotation = stream_name(name)
        if name.endswith(".gz"):
            try:
                payload = gzip.decompress(payload)
            except (OSError, EOFError, zlib.error) as exc:
                # Preserve the original and do not move this stream's cursor.
                output[name] = payload
                warnings.append(f"{name}: unreadable gzip; raw file preserved ({type(exc).__name__})")
                groups.setdefault(base, []).append((rotation, None))
                continue
        groups.setdefault(base, []).append((rotation, payload))
    for base, rotations in groups.items():
        if any(lines is None for _, lines in rotations):
            for name, payload in logs.items():
                if stream_name(name)[0] == base:
                    output[name] = payload
            continue
        anchor = previous.get(base, [])
        tail = deque(maxlen=32)
        recent = deque(maxlen=len(anchor) or 1)
        matched = False
        data = BytesIO()
        for _, payload in sorted(rotations, key=lambda item: item[0], reverse=True):
            for line in BytesIO(payload):
                digest = hashlib.sha256(line.rstrip(b"\r\n")).hexdigest()
                tail.append(digest)
                recent.append(digest)
                data.write(line)
                if anchor and not matched and list(recent) == anchor:
                    # Earliest match favors replay over suppressing repeated blocks.
                    matched = True
                    data.seek(0)
                    data.truncate()
        if not tail:
            continue
        if anchor and not matched:
            warnings.append(f"{base}: prior cursor missing (rotation/truncation or unavailable history); full available baseline saved; possible gap")
        elif not anchor:
            warnings.append(f"{base}: initial baseline saved")
        if data.tell():
            output[f"{base}_new.log"] = data.getvalue()
        pending[base] = list(tail)
    return output, pending, warnings
