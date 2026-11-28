"""Unit and integration tests for CommitGuard staged diff extraction and parser."""

import subprocess
from pathlib import Path
import pytest

from commitguard.core.git import GitDiffError, _unquote_git_path, get_staged_diff, parse_unified_diff


def _init_git_repo(repo_dir: Path) -> None:
    """Initialize a temporary git repository with local user identity."""
    subprocess.run(["git", "init"], cwd=repo_dir, check=True, capture_output=True, text=True)
    subprocess.run(
        ["git", "config", "user.name", "Test User"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
        text=True,
    )


def test_parse_staged_new_file_line_mapping():
    """New file additions map 1-indexed staged line numbers accurately."""
    diff_text = (
        "diff --git a/src/app.py b/src/app.py\n"
        "new file mode 100644\n"
        "index 0000000..983d721\n"
        "--- /dev/null\n"
        "+++ b/src/app.py\n"
        "@@ -0,0 +1,3 @@\n"
        "+import os\n"
        "+def hello():\n"
        "+    return 'world'\n"
    )
    chunks = parse_unified_diff(diff_text)
    assert len(chunks) == 1
    chunk = chunks[0]
    assert chunk.file_path == "src/app.py"
    assert chunk.is_deleted is False
    assert chunk.is_binary is False
    assert chunk.added_lines == [
        (1, "import os"),
        (2, "def hello():"),
        (3, "    return 'world'"),
    ]


def test_parse_modified_file_hunk_tracking_with_context_and_deletions():
    """Context lines increment staged line counter while deleted lines do not."""
    diff_text = (
        "diff --git a/service.py b/service.py\n"
        "index 1111111..2222222 100644\n"
        "--- a/service.py\n"
        "+++ b/service.py\n"
        "@@ -10,5 +10,5 @@ def run():\n"
        " line_10 = True\n"
        "-old_line_11 = False\n"
        "+new_line_11 = True\n"
        " line_12 = True\n"
        "+inserted_13 = 'ok'\n"
        "@@ -30,2 +30,3 @@ def tail():\n"
        " line_30 = 1\n"
        "+added_31 = 2\n"
        " line_32 = 3\n"
    )
    chunks = parse_unified_diff(diff_text)
    assert len(chunks) == 1
    assert chunks[0].added_lines == [
        (11, "new_line_11 = True"),
        (13, "inserted_13 = 'ok'"),
        (31, "added_31 = 2"),
    ]


def test_parse_deleted_files_ignored():
    """Deleted files marked with deleted file mode or +++ /dev/null have is_deleted=True and no added lines."""
    diff_text = (
        "diff --git a/old_secrets.py b/old_secrets.py\n"
        "deleted file mode 100644\n"
        "index a63e147..0000000\n"
        "--- a/old_secrets.py\n"
        "+++ /dev/null\n"
        "@@ -1,2 +0,0 @@\n"
        "-AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'\n"
        "-SECRET = 'supersecretvalue'\n"
    )
    chunks = parse_unified_diff(diff_text)
    assert len(chunks) == 1
    assert chunks[0].file_path == "old_secrets.py"
    assert chunks[0].is_deleted is True
    assert chunks[0].added_lines == []


def test_parse_binary_files_ignored():
    """Binary assets emit Binary files ... differ and produce is_binary=True with no added lines."""
    diff_text = (
        "diff --git a/assets/logo.png b/assets/logo.png\n"
        "new file mode 100644\n"
        "index 0000000..45a21f1\n"
        "Binary files /dev/null and b/assets/logo.png differ\n"
    )
    chunks = parse_unified_diff(diff_text)
    assert len(chunks) == 1
    assert chunks[0].file_path == "assets/logo.png"
    assert chunks[0].is_binary is True
    assert chunks[0].added_lines == []


def test_parse_renamed_files_handled_correctly():
    """Renamed files resolve to the new filename and track added lines accurately."""
    diff_text = (
        "diff --git a/old_name.py b/new_name.py\n"
        "similarity index 75%\n"
        "rename from old_name.py\n"
        "rename to new_name.py\n"
        "index 9cc2545..1c68fb4 100644\n"
        "--- a/old_name.py\n"
        "+++ b/new_name.py\n"
        "@@ -1,2 +1,3 @@\n"
        " def foo():\n"
        "-    return 1\n"
        "+    return 2\n"
        "+    # extra\n"
    )
    chunks = parse_unified_diff(diff_text)
    assert len(chunks) == 1
    assert chunks[0].file_path == "new_name.py"
    assert chunks[0].is_deleted is False
    assert chunks[0].added_lines == [
        (2, "    return 2"),
        (3, "    # extra"),
    ]


def test_parse_paths_with_spaces_and_single_quotes():
    """Filenames containing spaces and single quotes are parsed cleanly."""
    diff_text = (
        "diff --git a/src/my cool 'module' with spaces.py b/src/my cool 'module' with spaces.py\n"
        "new file mode 100644\n"
        "index 0000000..1111111\n"
        "--- /dev/null\n"
        "+++ b/src/my cool 'module' with spaces.py\n"
        "@@ -0,0 +1 @@\n"
        "+x = 1\n"
    )
    chunks = parse_unified_diff(diff_text)
    assert len(chunks) == 1
    assert chunks[0].file_path == "src/my cool 'module' with spaces.py"
    assert chunks[0].added_lines == [(1, "x = 1")]


def test_get_staged_diff_no_staged_changes_returns_empty_list(tmp_path: Path):
    """get_staged_diff returns [] when repository has no staged changes."""
    _init_git_repo(tmp_path)
    (tmp_path / "README.md").write_text("# Init\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=tmp_path, check=True, capture_output=True)

    # Unstaged modification should not appear
    (tmp_path / "README.md").write_text("# Modified unstaged\n", encoding="utf-8")
    chunks = get_staged_diff(cwd=tmp_path)
    assert chunks == []


def test_get_staged_diff_non_git_directory_raises_error(tmp_path: Path):
    """get_staged_diff raises GitDiffError cleanly when run outside a git repository."""
    with pytest.raises(GitDiffError, match="Not a git repository"):
        get_staged_diff(cwd=tmp_path)


def test_get_staged_diff_real_git_repo_integration(tmp_path: Path):
    """Real git repository integration test for additions, deletions, renames, and binary assets."""
    _init_git_repo(tmp_path)
    (tmp_path / "keep.py").write_text("a = 1\nb = 2\nc = 3\n", encoding="utf-8")
    (tmp_path / "remove.py").write_text("SECRET = 'old'\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "initial"], cwd=tmp_path, check=True, capture_output=True)

    # Stage modification, deletion, and binary file
    (tmp_path / "keep.py").write_text("a = 1\nb = 20\nc = 3\nd = 4\n", encoding="utf-8")
    (tmp_path / "icon.bin").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
    subprocess.run(["git", "add", "keep.py", "icon.bin"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "rm", "remove.py"], cwd=tmp_path, check=True, capture_output=True)

    chunks = get_staged_diff(cwd=tmp_path)
    by_path = {c.file_path: c for c in chunks}

    assert "keep.py" in by_path
    assert by_path["keep.py"].added_lines == [(2, "b = 20"), (4, "d = 4")]

    assert "remove.py" in by_path
    assert by_path["remove.py"].is_deleted is True
    assert by_path["remove.py"].added_lines == []

    assert "icon.bin" in by_path
    assert by_path["icon.bin"].is_binary is True
    assert by_path["icon.bin"].added_lines == []


def test_unquote_git_path_single_pass_escapes():
    """_unquote_git_path decodes C-escapes in a single pass without double-unescaping backslashes."""
    assert _unquote_git_path('"foo\\\\nbar.py"') == "foo\\nbar.py"
    assert _unquote_git_path('"foo\\nbar.py"') == "foo\nbar.py"
    assert _unquote_git_path('"foo\\tbar.py"') == "foo\tbar.py"
    assert _unquote_git_path('"foo\\"bar.py"') == 'foo"bar.py'
    assert _unquote_git_path('"caf\\303\\251.py"') == "café.py"
    assert _unquote_git_path("plain/path.py") == "plain/path.py"


def test_parse_hunk_metadata_injection_and_line_separators_do_not_bypass():
    """Metadata strings after non-LF separators or inside hunks must not corrupt is_deleted or line numbers."""
    # Direct parse_unified_diff: \u2028, \x0c, and lone \r inside staged lines do not split diff records
    diff_text = (
        "diff --git a/app.py b/app.py\n"
        "index 1111111..2222222 100644\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,0 +1,4 @@\n"
        "+x = 'a\u2028deleted file mode 100644'\n"
        "+y = 'b\x0c@@ -1,1 +99,1 @@\x0c+SPOOF'\n"
        "+z = 'c\rdeleted file mode 100644'\n"
        "+AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'\n"
    )
    chunks = parse_unified_diff(diff_text)
    assert len(chunks) == 1
    assert chunks[0].is_deleted is False
    assert chunks[0].is_binary is False
    assert chunks[0].added_lines == [
        (1, "x = 'a\u2028deleted file mode 100644'"),
        (2, "y = 'b\x0c@@ -1,1 +99,1 @@\x0c+SPOOF'"),
        (3, "z = 'c\rdeleted file mode 100644'"),
        (4, "AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'"),
    ]

    # Malformed metadata lines appearing while inside an active hunk are ignored,
    # and a line starting with "+++ /dev/null" inside a hunk is treated as added text "++ /dev/null"
    malformed_diff = (
        "diff --git a/sec.py b/sec.py\n"
        "--- a/sec.py\n"
        "+++ b/sec.py\n"
        "@@ -0,0 +1,3 @@\n"
        "+first = 1\n"
        "deleted file mode 100644\n"
        "new file mode 100644\n"
        "similarity index 100%\n"
        "rename from other.py\n"
        "rename to spoof.py\n"
        "Binary files a/sec.py and b/sec.py differ\n"
        "+++ /dev/null\n"
        "+AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'\n"
    )
    malformed_chunks = parse_unified_diff(malformed_diff)
    assert len(malformed_chunks) == 1
    assert malformed_chunks[0].file_path == "sec.py"
    assert malformed_chunks[0].is_deleted is False
    assert malformed_chunks[0].is_binary is False
    assert malformed_chunks[0].added_lines == [
        (1, "first = 1"),
        (2, "++ /dev/null"),
        (3, "AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'"),
    ]


def test_get_staged_diff_preserves_lone_cr_and_formfeed_in_real_git(tmp_path: Path):
    """Real git staged files with lone CR or formfeed before metadata text do not bypass scanning."""
    _init_git_repo(tmp_path)
    (tmp_path / "app.py").write_bytes(b"a = 1\n")
    subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=tmp_path, check=True, capture_output=True)

    payload = (
        b"a = 1\n"
        b"x = 'a\x0cdeleted file mode 100644'\n"
        b"y = 'b\rdeleted file mode 100644'\n"
        b"AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'\n"
    )
    (tmp_path / "app.py").write_bytes(payload)
    subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True, capture_output=True)

    chunks = get_staged_diff(cwd=tmp_path)
    assert len(chunks) == 1
    assert chunks[0].is_deleted is False
    assert chunks[0].added_lines[-1] == (4, "AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'")


def test_parse_binary_files_with_and_in_filename(tmp_path: Path):
    """Binary diff lines containing ' and ' (and C-escapes) resolve exact file paths."""
    cases = [
        (
            "diff --git a/assets/new and improved.png b/assets/new and improved.png\n"
            "new file mode 100644\n"
            "Binary files /dev/null and b/assets/new and improved.png differ\n",
            "assets/new and improved.png",
            False,
        ),
        (
            "diff --git a/x and y.png b/x and y.png\n"
            "Binary files a/x and y.png and b/x and y.png differ\n",
            "x and y.png",
            False,
        ),
        (
            "diff --git a/x and b/y.png b/x and b/y.png\n"
            "Binary files a/x and b/y.png and b/x and b/y.png differ\n",
            "x and b/y.png",
            False,
        ),
        (
            'diff --git a/old.png "b/foo and bar\\t1.png"\n'
            'Binary files a/old.png and "b/foo and bar\\t1.png" differ\n',
            "foo and bar\t1.png",
            False,
        ),
        (
            "diff --git a/a and b.png b/a and b.png\n"
            "deleted file mode 100644\n"
            "Binary files a/a and b.png and /dev/null differ\n",
            "a and b.png",
            True,
        ),
    ]
    for diff_text, expected_path, expected_deleted in cases:
        chunks = parse_unified_diff(diff_text)
        assert len(chunks) == 1
        assert chunks[0].is_binary is True
        assert chunks[0].is_deleted is expected_deleted
        assert chunks[0].file_path == expected_path

    # Real git integration check for binary file with " and " in path
    _init_git_repo(tmp_path)
    img = tmp_path / "assets" / "new and improved.png"
    img.parent.mkdir(parents=True)
    img.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00")
    subprocess.run(["git", "add", str(img)], cwd=tmp_path, check=True, capture_output=True)

    chunks = get_staged_diff(cwd=tmp_path)
    assert len(chunks) == 1
    assert chunks[0].is_binary is True
    assert chunks[0].file_path == "assets/new and improved.png"


def test_extract_paths_from_diff_header_c_escapes_and_octal():
    """Empty/mode-only diffs with quoted C-escaped headers decode escapes accurately."""
    tab_diff = (
        'diff --git "a/dir/foo\\tbar.py" "b/dir/foo\\tbar.py"\n'
        "new file mode 100644\n"
        "index 0000000..e69de29\n"
    )
    nl_diff = (
        'diff --git "a/dir/foo\\nbar.py" "b/dir/foo\\nbar.py"\n'
        "new file mode 100644\n"
        "index 0000000..e69de29\n"
    )
    octal_diff = (
        'diff --git "a/caf\\303\\251.py" "b/caf\\303\\251.py"\n'
        "new file mode 100644\n"
        "index 0000000..e69de29\n"
    )
    assert parse_unified_diff(tab_diff)[0].file_path == "dir/foo\tbar.py"
    assert parse_unified_diff(nl_diff)[0].file_path == "dir/foo\nbar.py"
    assert parse_unified_diff(octal_diff)[0].file_path == "café.py"
