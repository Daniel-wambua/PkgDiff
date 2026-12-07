from __future__ import annotations

import difflib
from collections import Counter
from pathlib import Path

from pkgdiff.models import FileChange
from pkgdiff.safe_extract import ExtractedFile

TEXT_LIMIT = 1024 * 1024
DIFF_TEXT_LIMIT = 64 * 1024
DIFF_LINE_LIMIT = 500


def _is_text(data: bytes) -> bool:
    return b"\x00" not in data[:8192]


def compare_trees(
    old_files: dict[str, ExtractedFile],
    new_files: dict[str, ExtractedFile],
) -> list[FileChange]:
    changes: list[FileChange] = []
    for path in sorted(old_files.keys() | new_files.keys()):
        old = old_files.get(path)
        new = new_files.get(path)
        if old is None:
            status = "added"
        elif new is None:
            status = "removed"
        elif old.mode != new.mode and old.content == new.content:
            status = "mode-changed"
        elif old.content != new.content:
            status = "modified"
        else:
            continue

        binary = any(
            item is not None and (not _is_text(item.content) or len(item.content) > TEXT_LIMIT)
            for item in (old, new)
        )
        diff = ""
        diffable = all(
            item is None
            or (
                len(item.content) <= DIFF_TEXT_LIMIT
                and item.content.count(b"\n") <= DIFF_LINE_LIMIT
            )
            for item in (old, new)
        )
        if not binary and diffable:
            before = old.content.decode("utf-8", errors="replace").splitlines() if old else []
            after = new.content.decode("utf-8", errors="replace").splitlines() if new else []
            diff = "\n".join(
                difflib.unified_diff(before, after, fromfile=f"a/{path}", tofile=f"b/{path}", lineterm="")
            )
        changes.append(
            FileChange(
                path=path,
                status=status,
                old_mode=old.mode if old else None,
                new_mode=new.mode if new else None,
                binary=binary,
                diff=diff,
            )
        )
    return changes


def added_lines(old: bytes | None, new: bytes | None) -> list[tuple[int, str]]:
    if new is None:
        return []
    new_text = new.decode("utf-8", errors="replace").splitlines()
    old_text = old.decode("utf-8", errors="replace").splitlines() if old else []
    if (
        len(new) > DIFF_TEXT_LIMIT
        or (old is not None and len(old) > DIFF_TEXT_LIMIT)
        or len(new_text) > DIFF_LINE_LIMIT
        or len(old_text) > DIFF_LINE_LIMIT
    ):
        remaining = Counter(old_text)
        added = []
        for index, line in enumerate(new_text, 1):
            if remaining[line]:
                remaining[line] -= 1
            else:
                added.append((index, line))
        return added
    added: list[tuple[int, str]] = []
    matcher = difflib.SequenceMatcher(a=old_text, b=new_text)
    for tag, _, _, b_start, b_end in matcher.get_opcodes():
        if tag in ("insert", "replace"):
            added.extend((index + 1, new_text[index]) for index in range(b_start, b_end))
    return added
