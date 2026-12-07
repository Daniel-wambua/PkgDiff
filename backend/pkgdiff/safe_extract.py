from __future__ import annotations

import io
import os
import re
import stat
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath


class UnsafeArchiveError(ValueError):
    """The archive violates extraction safety limits or contains unsafe paths."""


@dataclass(frozen=True)
class ExtractedFile:
    content: bytes
    mode: int


def _safe_relative_path(raw_name: str) -> PurePosixPath:
    if not raw_name or "\x00" in raw_name or "\\" in raw_name:
        raise UnsafeArchiveError("Archive contains an invalid path")
    path = PurePosixPath(raw_name)
    if path.is_absolute() or re.match(r"^[A-Za-z]:", raw_name):
        raise UnsafeArchiveError("Archive contains an absolute path")
    if any(part in ("", ".", "..") for part in raw_name.split("/")):
        raise UnsafeArchiveError("Archive contains a traversal path")
    return path


def _write_file(root: Path, name: str, content: bytes, mode: int) -> str:
    relative = _safe_relative_path(name)
    # Validated paths cannot traverse; links and special files are never written.
    target = root.joinpath(*relative.parts)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)
    safe_mode = 0o755 if mode & 0o111 else 0o644
    os.chmod(target, safe_mode)
    return relative.as_posix()


def extract_archive(
    payload: bytes,
    destination: Path,
    *,
    max_unpacked_bytes: int,
    max_archive_files: int,
    max_file_bytes: int,
) -> dict[str, ExtractedFile]:
    """Extract regular files only; never materialize links or special files."""
    destination.mkdir(parents=True, exist_ok=True)
    files: dict[str, ExtractedFile] = {}
    total_size = 0
    archive_members = 0

    def add(name: str, content: bytes, mode: int) -> None:
        nonlocal total_size
        if len(content) > max_file_bytes:
            raise UnsafeArchiveError("Archive contains a file over the size limit")
        total_size += len(content)
        if total_size > max_unpacked_bytes:
            raise UnsafeArchiveError("Archive exceeds the unpacked size limit")
        stored_name = _write_file(destination, name, content, mode)
        if stored_name in files:
            raise UnsafeArchiveError("Archive contains duplicate file paths")
        normalized_mode = 0o755 if mode & 0o111 else 0o644
        files[stored_name] = ExtractedFile(content, normalized_mode)

    def count_member() -> None:
        nonlocal archive_members
        archive_members += 1
        if archive_members > max_archive_files:
            raise UnsafeArchiveError("Archive exceeds the file-count limit")

    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            entries = archive.infolist()
            if len(entries) > max_archive_files:
                raise UnsafeArchiveError("Archive exceeds the file-count limit")
            for entry in entries:
                count_member()
                _safe_relative_path(entry.filename.rstrip("/")) if entry.filename.rstrip("/") else None
                if entry.is_dir():
                    continue
                unix_mode = entry.external_attr >> 16
                if stat.S_ISLNK(unix_mode):
                    raise UnsafeArchiveError("Archive contains a symbolic link")
                if entry.file_size > max_file_bytes:
                    raise UnsafeArchiveError("Archive contains a file over the size limit")
                with archive.open(entry) as stream:
                    content = stream.read(max_file_bytes + 1)
                if len(content) != entry.file_size:
                    raise UnsafeArchiveError("Archive contains a truncated or corrupt file")
                add(entry.filename, content, unix_mode)
            return files
    except zipfile.BadZipFile:
        pass

    try:
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:*") as archive:
            for entry in archive:
                count_member()
                _safe_relative_path(entry.name.rstrip("/")) if entry.name.rstrip("/") else None
                if entry.isdir():
                    continue
                if not entry.isfile():
                    raise UnsafeArchiveError("Archive contains a link or special file")
                if entry.size > max_file_bytes:
                    raise UnsafeArchiveError("Archive contains a file over the size limit")
                stream = archive.extractfile(entry)
                if stream is None:
                    raise UnsafeArchiveError("Archive file could not be read")
                with stream:
                    content = stream.read(max_file_bytes + 1)
                if len(content) != entry.size:
                    raise UnsafeArchiveError("Archive contains a truncated or corrupt file")
                add(entry.name, content, entry.mode)
            return files
    except tarfile.TarError as exc:
        raise UnsafeArchiveError("Unsupported or corrupt archive format") from exc
