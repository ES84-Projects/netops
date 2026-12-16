"""Build independent, sanitized email ZIPs without changing the server archive."""
from __future__ import annotations

import json
import shutil
import zipfile
from pathlib import Path
from io import BytesIO


DISALLOWED = {".exe", ".dll", ".js", ".cmd", ".bat", ".sh", ".reg", ".msi",
              ".vbs", ".jar", ".scr", ".ps1"}


def email_allowed(name: str) -> bool:
    normalized = "/" + name.replace("\\", "/").lower().lstrip("/")
    return "/hotspot/" not in normalized and Path(normalized).suffix not in DISALLOWED


def build_email_archives(source: Path, output_dir: Path, *, max_archive_bytes: int) -> tuple[list[Path], int]:
    """Pack by compressed size, with a strict final size check.

    Large individual files become numbered byte fragments with a JSON manifest.
    Ordinary files stay intact. Every email attachment is an independent ZIP.
    The caller owns output_dir (normally a TemporaryDirectory).
    """
    if max_archive_bytes < 4096:
        raise ValueError("Archive budget must be at least 4096 bytes")
    output_dir.mkdir(parents=True, exist_ok=True)
    paths: list[Path] = []
    archive = None
    entries = 0
    manifest: list[dict] = []
    reserve = 1024

    def start():
        nonlocal archive, entries
        if archive is not None:
            archive.close()
        path = output_dir / f"{source.stem}_EMAIL_{len(paths) + 1:03d}.zip"
        paths.append(path)
        archive = zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6)
        entries = 0

    def pack(name, stream, estimate):
        nonlocal entries
        overhead = 2 * len(name.encode("utf-8")) + 128
        # Account for both local records and the central directory yet to be written.
        used = archive.fp.tell() + sum(46 + len(i.filename.encode("utf-8")) for i in archive.infolist()) + 22
        if entries and used + estimate + overhead + reserve > max_archive_bytes:
            start()
        with archive.open(name, "w", force_zip64=True) as target:
            shutil.copyfileobj(stream, target, length=1024 * 1024)
        entries += 1

    try:
        start()
        with zipfile.ZipFile(source) as src:
            omitted = 0
            for info in src.infolist():
                if info.is_dir():
                    continue
                if not email_allowed(info.filename):
                    omitted += 1
                    continue
                overhead = 2 * len(info.filename.encode("utf-8")) + 128
                if info.compress_size + overhead + reserve <= max_archive_bytes:
                    with src.open(info) as stream:
                        pack(info.filename, stream, info.compress_size)
                    continue
                # Bounded raw chunks also fit when data is incompressible.
                fragment_names = []
                chunk_size = int((max_archive_bytes - overhead - reserve - 1024) / 1.002)
                if chunk_size < 1:
                    raise ValueError(f"Filename too long for archive budget: {info.filename}")
                with src.open(info) as stream:
                    while chunk := stream.read(chunk_size):
                        # A reserved namespace plus an entry number avoids collisions
                        # with original filenames and other fragmented members.
                        name = f"__email_fragments__/{len(manifest):05d}/{len(fragment_names) + 1:05d}.bin"
                        fragment_names.append(name)
                        pack(name, BytesIO(chunk), len(chunk) + len(chunk) // 1000 + 64)
                manifest.append({"original_path": info.filename, "size": info.file_size,
                                 "fragments_in_order": fragment_names})
        if manifest:
            payload = json.dumps({
                "instructions": "Extract every email ZIP into the same directory. Concatenate each file's fragments in the listed order as raw bytes to restore original_path. The file server archive has intact originals.",
                "files": manifest,
            }, indent=2).encode("utf-8")
            if len(payload) + reserve > max_archive_bytes:
                raise ValueError("Fragment manifest exceeds email archive budget")
            pack("__email_fragments__/manifest.json", BytesIO(payload), len(payload))
    finally:
        if archive is not None:
            archive.close()
    for path in paths:
        if path.stat().st_size > max_archive_bytes:
            raise ValueError(f"Email archive exceeds budget: {path.name}")
    return paths, omitted
