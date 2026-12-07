from pkgdiff.diffing import added_lines, compare_trees
from pkgdiff.safe_extract import ExtractedFile


def test_large_text_change_is_reported_without_building_inline_diff():
    old = {"large.py": ExtractedFile(b"x = 1\n" * 50_000, 0o644)}
    new = {"large.py": ExtractedFile(b"x = 2\n" * 50_000, 0o644)}

    changes = compare_trees(old, new)

    assert len(changes) == 1
    assert changes[0].status == "modified"
    assert not changes[0].binary
    assert changes[0].diff == ""


def test_large_file_line_matching_still_finds_new_lines():
    old = b"unchanged\n" * 1000
    new = old + b"fetch('https://example.com')\n"

    assert added_lines(old, new) == [(1001, "fetch('https://example.com')")]
