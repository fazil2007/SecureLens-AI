"""Defensive ZIP validation and extraction for source-only scanning."""
from __future__ import annotations

import re
import stat
import zipfile
from pathlib import Path, PurePosixPath

MAX_ARCHIVE_ENTRIES = 5_000
MAX_MEMBER_BYTES = 1_000_000
MAX_TOTAL_UNCOMPRESSED_BYTES = 100 * 1024 * 1024
_WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:")


class UnsafeArchiveError(ValueError):
    """An archive violates SecureLens extraction limits or path rules."""


def extract_source_archive(archive_path: Path, destination: Path, *, strip_root: bool = False) -> int:
    """Extract bounded regular files only; never extract links or special files.

    Returns the number of regular files written. The archive is treated as
    untrusted input and its contents are never executed.
    """
    destination.mkdir(parents=True, exist_ok=True)
    root = destination.resolve()
    total_uncompressed = 0
    written = 0

    with zipfile.ZipFile(archive_path) as archive:
        members = archive.infolist()
        if len(members) > MAX_ARCHIVE_ENTRIES:
            raise UnsafeArchiveError("Archive contains too many entries (maximum 5,000).")

        for member in members:
            name = member.filename.replace("\\", "/")
            pure = PurePosixPath(name)
            mode = member.external_attr >> 16
            file_type = stat.S_IFMT(mode)

            if (not name or name.startswith("/") or _WINDOWS_DRIVE.match(name)
                    or ".." in pure.parts or "\x00" in name
                    or any(":" in part for part in pure.parts)):
                raise UnsafeArchiveError("Archive contains an unsafe file path.")

            is_directory = member.is_dir() or file_type == stat.S_IFDIR
            if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
                raise UnsafeArchiveError("Archive contains a link or special file; upload regular source files only.")
            if is_directory:
                continue
            if member.flag_bits & 0x1:
                raise UnsafeArchiveError("Encrypted ZIP entries are not supported.")

            total_uncompressed += member.file_size
            if total_uncompressed > MAX_TOTAL_UNCOMPRESSED_BYTES:
                raise UnsafeArchiveError("Expanded archive exceeds the 100 MB safety limit.")
            if member.file_size > MAX_MEMBER_BYTES:
                continue

            parts = pure.parts[1:] if strip_root and len(pure.parts) > 1 else pure.parts
            if not parts:
                continue
            target = root.joinpath(*parts)
            resolved = target.resolve()
            if resolved != root and root not in resolved.parents:
                raise UnsafeArchiveError("Archive contains a path outside the extraction directory.")

            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(member) as source:
                content = source.read(MAX_MEMBER_BYTES + 1)
            if len(content) > MAX_MEMBER_BYTES:
                continue
            if len(content) != member.file_size:
                raise UnsafeArchiveError("Archive entry size did not match its directory metadata.")
            target.write_bytes(content)
            written += 1

    return written
