from __future__ import annotations

import ctypes
import errno
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import MagicMock, patch

from netops.fileio import (OutputAccessError, append_text, atomic_write_text,
                           read_text, retry_file_access, write_exclusive)


def denied(path):
    exc = PermissionError(errno.EACCES, "private-error-message", str(path))
    exc.winerror = 32
    return exc


class FileAccessTests(unittest.TestCase):
    def test_transient_replacement_retries_same_complete_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.csv"
            path.write_text("old checkpoint")
            original = Path.replace
            sources = []
            def replace(temporary, target):
                sources.append(temporary)
                self.assertEqual(path.read_text(), "old checkpoint")
                self.assertEqual(temporary.read_text(), "new checkpoint")
                if len(sources) < 3:
                    raise denied(target)
                return original(temporary, target)
            with patch.object(Path, "replace", new=replace), patch("netops.fileio.time.sleep") as sleep:
                atomic_write_text(path, "new checkpoint")
            self.assertEqual(path.read_text(), "new checkpoint")
            self.assertEqual(len(set(sources)), 1)
            self.assertEqual(sleep.call_count, 2)
            self.assertEqual(list(Path(directory).glob("*.tmp")), [])

    def test_permanent_lock_preserves_old_report_and_pending_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.csv"
            path.write_text("old checkpoint")
            with patch.object(Path, "replace", side_effect=denied(path)) as replace, \
                 patch("netops.fileio.time.sleep") as sleep:
                with self.assertRaises(OutputAccessError) as caught:
                    atomic_write_text(path, "latest device states")
            exc = caught.exception
            self.assertEqual(replace.call_count, 6)
            self.assertEqual(sleep.call_count, 5)
            self.assertEqual(path.read_text(), "old checkpoint")
            self.assertEqual(Path(exc.recovery_path).read_text(), "latest device states")
            self.assertEqual(exc.operation, "replace output file")
            self.assertEqual(exc.winerror, 32)
            self.assertEqual(exc.filename, str(path))
            self.assertNotIn("private-error-message", str(exc))

    def test_unique_temporary_names_for_separate_checkpoint_updates(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.csv"
            original = Path.replace
            sources = []
            def replace(temporary, target):
                sources.append(temporary)
                return original(temporary, target)
            with patch.object(Path, "replace", new=replace):
                atomic_write_text(path, "first")
                atomic_write_text(path, "second")
            self.assertEqual(len(set(sources)), 2)
            self.assertEqual(path.read_text(), "second")

    def test_plan_read_recovers_from_transient_access_denial(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "plan.json"
            with patch.object(Path, "read_text", side_effect=[denied(path), '{"ok":true}']) as read, \
                 patch("netops.fileio.time.sleep"):
                self.assertEqual(read_text(path), '{"ok":true}')
            self.assertEqual(read.call_count, 2)

    def test_audit_open_retries_but_append_is_written_once(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "audit.jsonl"
            original = Path.open
            opens = []
            def open_file(target, *args, **kwargs):
                opens.append(target)
                if len(opens) == 1:
                    raise denied(target)
                return original(target, *args, **kwargs)
            with patch.object(Path, "open", new=open_file), patch("netops.fileio.time.sleep"):
                append_text(path, '{"event":"one"}\n')
            self.assertEqual(path.read_text(), '{"event":"one"}\n')
            self.assertEqual(len(opens), 2)

    def test_partial_audit_write_is_not_replayed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "audit.jsonl"
            stream = MagicMock()
            stream.__enter__.return_value = stream
            stream.write.side_effect = denied(path)
            with patch.object(Path, "open", return_value=stream) as open_file, \
                 patch("netops.fileio.time.sleep") as sleep:
                with self.assertRaises(OutputAccessError):
                    append_text(path, "one record")
            open_file.assert_called_once()
            stream.write.assert_called_once_with("one record")
            sleep.assert_not_called()

    def test_exclusive_artifacts_never_overwrite_or_retry_existing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "restore.json"
            path.write_bytes(b"keep original")
            with patch("netops.fileio.time.sleep") as sleep:
                with self.assertRaises(FileExistsError):
                    write_exclusive(path, b"replacement")
            self.assertEqual(path.read_bytes(), b"keep original")
            sleep.assert_not_called()

    def test_non_permission_errors_are_not_retried(self):
        action = MagicMock(side_effect=OSError(errno.ENOSPC, "disk full"))
        with patch("netops.fileio.time.sleep") as sleep:
            with self.assertRaises(OSError):
                retry_file_access("write", Path("report.csv"), action)
        action.assert_called_once()
        sleep.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows file sharing semantics")
    def test_real_windows_reader_lock_releases_during_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.csv"
            path.write_text("old checkpoint")
            api = ctypes.WinDLL("kernel32", use_last_error=True)
            api.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p,
                                       ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p]
            api.CreateFileW.restype = ctypes.c_void_p
            api.CloseHandle.argtypes = [ctypes.c_void_p]
            # Allow concurrent reads, but deny replacement/delete like a CSV
            # viewer that hasn't opened the file with FILE_SHARE_DELETE.
            handle = api.CreateFileW(str(path), 0x80000000, 1, None, 3, 0x80, None)
            self.assertNotEqual(handle, ctypes.c_void_p(-1).value)
            timer = threading.Timer(.15, lambda: api.CloseHandle(handle))
            timer.start()
            try:
                atomic_write_text(path, "new checkpoint")
            finally:
                timer.join()
            self.assertEqual(path.read_text(), "new checkpoint")


if __name__ == "__main__":
    unittest.main()
