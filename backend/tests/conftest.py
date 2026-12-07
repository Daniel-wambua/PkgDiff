from __future__ import annotations

import io
import tarfile
import zipfile

import pytest

from pkgdiff.safe_extract import ExtractedFile


@pytest.fixture
def tree_pair():
    old = {
        "index.js": ExtractedFile(b"module.exports = 1;\n", 0o644),
        "package.json": ExtractedFile(b'{"name":"demo","dependencies":{}}', 0o644),
    }
    new = {
        "index.js": ExtractedFile(b"module.exports = fetch('https://bit.ly/x');\n", 0o644),
        "package.json": ExtractedFile(b'{"name":"demo","dependencies":{}}', 0o644),
    }
    return old, new


@pytest.fixture
def malicious_archive():
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as archive:
        content = b"print('never run')"
        entry = tarfile.TarInfo("package/setup.py")
        entry.size = len(content)
        archive.addfile(entry, io.BytesIO(content))
    return output.getvalue()


def make_zip(entries):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, content in entries:
            archive.writestr(name, content)
    return output.getvalue()
