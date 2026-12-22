"""Tests for read-only repository evidence tools."""

import os
from pathlib import Path

import pytest

from opencrs.tools.repository import RepositoryAccessError, RepositoryEvidence


def test_source_access_requires_authorization(tmp_path: Path) -> None:
    with pytest.raises(RepositoryAccessError, match="not authorized"):
        RepositoryEvidence(tmp_path, allow_source_sharing=False)


def test_repository_tools_read_and_track_bounded_evidence(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("first\nneedle\nthird\n", encoding="utf-8")
    with RepositoryEvidence(tmp_path, allow_source_sharing=True) as repo:
        assert repo.list_files().splitlines()[0] == "app.py"
        assert repo.list_files().splitlines()[0] == "app.py"
        assert repo.read_file("app.py", 2, 3) == "2: needle\n3: third"
        assert "app.py:2: needle" in repo.search_code("needle")
        assert repo.contains_evidence("app.py", 2, 3)
        assert not repo.contains_evidence("app.py", 1, 3)
        with pytest.raises(RepositoryAccessError, match="Line range"):
            repo.read_file("app.py", 1, 101)


def test_evidence_snapshot_preserves_only_collected_bounded_ranges(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("line\n" * 110, encoding="utf-8")
    with RepositoryEvidence(tmp_path, allow_source_sharing=True) as repo:
        repo.read_file("app.py", 1, 100)
        repo.read_file("app.py", 101, 102)
        repo.read_file("app.py", 105, 105)
        assert repo.evidence_ranges() == [
            ("app.py", 1, 100), ("app.py", 101, 102), ("app.py", 105, 105),
        ]


def test_list_and_search_use_read_checks_and_recheck_changed_files(tmp_path: Path) -> None:
    path = tmp_path / "app.py"
    path.write_text("needle\n", encoding="utf-8")
    with RepositoryEvidence(tmp_path, allow_source_sharing=True) as repo:
        assert "app.py" in repo.list_files().splitlines()
        assert "app.py:1: needle" in repo.search_code("needle")
        assert repo.read_file("app.py", 1, 1) == "1: needle"
        path.write_text('api_key = "private-value-1234"\n', encoding="utf-8")
        with pytest.raises(RepositoryAccessError, match="credentials"):
            repo.read_file("app.py", 1, 1)
        assert "app.py" not in repo.list_files().splitlines()
        assert "app.py:" not in repo.search_code("needle")


def test_excluded_dependency_directories_cannot_be_read_directly(tmp_path: Path) -> None:
    dependency = tmp_path / "node_modules" / "module"
    dependency.mkdir(parents=True)
    (dependency / "index.js").write_text("needle\n", encoding="utf-8")
    with RepositoryEvidence(tmp_path, allow_source_sharing=True) as repo:
        assert "node_modules" not in repo.list_files()
        assert "node_modules" not in repo.search_code("needle")
        with pytest.raises(RepositoryAccessError, match="Path is not allowed"):
            repo.read_file("node_modules/module/index.js", 1, 1)


def test_blocks_traversal_symlinks_credentials_and_binary(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("outside secret", encoding="utf-8")
    (repo_dir / "link.py").symlink_to(outside)
    (repo_dir / "linked_dir").symlink_to(tmp_path, target_is_directory=True)
    (repo_dir / ".env").write_text("password=secret", encoding="utf-8")
    (repo_dir / "credentials.json").write_text("credentials", encoding="utf-8")
    (repo_dir / "id_rsa").write_text("private", encoding="utf-8")
    (repo_dir / "settings.py").write_text('api_key = "private-value-1234"', encoding="utf-8")
    (repo_dir / "config.yaml").write_text("github_token: secretvalue123\n", encoding="utf-8")
    (repo_dir / "binary.py").write_bytes(b"abc\x00def")
    (repo_dir / "key.py").write_text("-----BEGIN PRIVATE KEY-----\nabc", encoding="utf-8")
    (repo_dir / ".git").mkdir()
    (repo_dir / ".git" / "config").write_text("git internals", encoding="utf-8")
    os.link(outside, repo_dir / "hardlink.py")

    with RepositoryEvidence(repo_dir, allow_source_sharing=True) as repo:
        for path in [
            "../outside.py", str(outside), "link.py", "linked_dir/outside.py", ".env",
            "credentials.json", "id_rsa", "settings.py", "binary.py", "key.py",
            "config.yaml", ".git/config", "hardlink.py",
        ]:
            with pytest.raises(RepositoryAccessError):
                repo.read_file(path, 1, 1)
        listing = repo.list_files()
        assert all(name not in listing.splitlines() for name in (
            ".env", ".git", "link.py", "credentials.json", "settings.py", "binary.py",
            "key.py", "hardlink.py", "config.yaml"
        ))
        result = repo.search_code("private")
        assert "private-value" not in result
        assert "PRIVATE KEY" not in result
        assert "files skipped" in result
