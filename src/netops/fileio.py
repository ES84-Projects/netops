"""Bounded retries for local output files held briefly by Windows readers."""
from __future__ import annotations

from pathlib import Path
import os
import tempfile
import time

RETRY_DELAYS = (0.05, 0.1, 0.2, 0.4, 0.5)


class OutputAccessError(RuntimeError):
    """A local file operation stayed inaccessible; no remote retry is implied."""
    def __init__(self, operation: str, path: Path, cause: OSError):
        self.operation = operation
        self.filename = str(path)
        self.errno = cause.errno
        self.winerror = getattr(cause, "winerror", None)
        self.recovery_path = None
        code = f"Windows error {self.winerror}" if self.winerror is not None else f"errno {self.errno}"
        super().__init__(f"Cannot {operation}: {path} ({code}); file remained inaccessible after bounded retries")


def _access_conflict(exc: OSError) -> bool:
    return isinstance(exc, PermissionError) or getattr(exc, "winerror", None) in {5, 32, 33, 1224}


def retry_file_access(operation: str, path: Path, action):
    """Retry only a supplied local file action, for at most 1.25s of waits."""
    for attempt in range(len(RETRY_DELAYS) + 1):
        try:
            return action()
        except OSError as exc:
            if not _access_conflict(exc):
                raise
            if attempt == len(RETRY_DELAYS):
                raise OutputAccessError(operation, path, exc) from None
            time.sleep(RETRY_DELAYS[attempt])


def ensure_directory(path: Path):
    retry_file_access("create output directory", path, lambda: path.mkdir(parents=True, exist_ok=True))


def read_text(path: Path) -> str:
    return retry_file_access("read output file", path, lambda: path.read_text(encoding="utf-8"))


def atomic_write_text(path: Path, content: str):
    """Keep the prior checkpoint until a complete replacement is available.

    Each write uses its own temporary file. If replacement stays blocked, keep
    that complete file and expose its path as a recovery snapshot.
    """
    ensure_directory(path.parent)
    descriptor, name = retry_file_access("create checkpoint temporary file", path.parent,
        lambda: tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent))
    temporary = Path(name)
    try:
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as stream:
                stream.write(content)
        except OSError as exc:
            if _access_conflict(exc):
                raise OutputAccessError("write checkpoint temporary file", temporary, exc) from None
            raise
        try:
            retry_file_access("replace output file", path, lambda: temporary.replace(path))
        except OutputAccessError as exc:
            exc.recovery_path = str(temporary)
            raise
    except OutputAccessError:
        # Preserve a complete replacement for recovery, rather than removing
        # the only snapshot containing the most recent device/save states.
        raise
    except BaseException:
        # Only this function's own generated, non-recursive temporary file.
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def append_text(path: Path, content: str):
    """Retry opening an audit file, never repeat an append after a write starts."""
    ensure_directory(path.parent)
    stream = retry_file_access("open audit file", path, lambda: path.open("a", encoding="utf-8"))
    try:
        with stream:
            stream.write(content)
    except OSError as exc:
        if _access_conflict(exc):
            raise OutputAccessError("append audit file", path, exc) from None
        raise


def write_exclusive(path: Path, content: bytes):
    """Create a local artifact once; preserve existing files and retry only open."""
    ensure_directory(path.parent)
    stream = retry_file_access("create local artifact", path, lambda: path.open("xb"))
    try:
        with stream:
            stream.write(content)
    except OSError as exc:
        if _access_conflict(exc):
            raise OutputAccessError("write local artifact", path, exc) from None
        raise
