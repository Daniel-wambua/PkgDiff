from __future__ import annotations

import io
import tarfile

import pytest

from pkgdiff.safe_extract import UnsafeArchiveError, extract_archive


LIMITS = {"max_unpacked_bytes": 1000, "max_archive_files": 10, "max_file_bytes": 500}


def test_extract_regular_archive(malicious_archive, tmp_path):
    files = extract_archive(malicious_archive, tmp_path / "out", **LIMITS)
    assert files["package/setup.py"].content == b"print('never run')"


@pytest.mark.parametrize("filename", ["../escape.txt", "/tmp/escape.txt", "C:/escape.txt"])
def test_rejects_traversal_and_absolute_names(filename, tmp_path):
    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode="w:gz") as archive:
        entry = tarfile.TarInfo(filename)
        entry.size = 1
        archive.addfile(entry, io.BytesIO(b"x"))
    with pytest.raises(UnsafeArchiveError):
        extract_archive(payload.getvalue(), tmp_path / "out", **LIMITS)


def test_rejects_tar_symlink(tmp_path):
    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode="w:gz") as archive:
        link = tarfile.TarInfo("package/link")
        link.type = tarfile.SYMTYPE
        link.linkname = "../../outside"
        archive.addfile(link)
    with pytest.raises(UnsafeArchiveError):
        extract_archive(payload.getvalue(), tmp_path / "out", **LIMITS)


def test_enforces_unpacked_limit(malicious_archive, tmp_path):
    with pytest.raises(UnsafeArchiveError, match="unpacked size"):
        extract_archive(
            malicious_archive,
            tmp_path / "out",
            max_unpacked_bytes=4,
            max_archive_files=10,
            max_file_bytes=500,
        )


def test_enforces_file_count(malicious_archive, tmp_path):
    with pytest.raises(UnsafeArchiveError, match="file-count"):
        extract_archive(
            malicious_archive,
            tmp_path / "out",
            max_unpacked_bytes=1000,
            max_archive_files=0,
            max_file_bytes=500,
        )
