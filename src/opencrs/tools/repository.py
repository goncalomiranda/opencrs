"""Bounded, read-only repository access for investigations."""

import os
import re
import stat
from pathlib import Path, PurePosixPath
from threading import Lock
from typing import Self


class RepositoryAccessError(ValueError):
    """A repository operation was refused or could not be completed."""


_EXTENSIONS = {
    ".c", ".cc", ".cpp", ".cs", ".css", ".go", ".h", ".hpp", ".html",
    ".java", ".js", ".json", ".jsx", ".kt", ".lock", ".md", ".php", ".py",
    ".rb", ".rs", ".sh", ".sql", ".toml", ".ts", ".tsx", ".txt", ".xml",
    ".yaml", ".yml",
}
_NAMES = {"dockerfile", "makefile", "gemfile", "go.mod", "go.sum"}
_EXCLUDED_DIRS = {"node_modules", "__pycache__", "dist", "build", "vendor"}
_SENSITIVE_NAME = re.compile(
    r"(?i)(secret|credential|password|passwd|private|token|(^|[._-])id[_-]?(rsa|ed25519|ecdsa))"
)
_SENSITIVE_CONTENT = re.compile(
    r"(?i)(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|"
    r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|"
    r"\b(?:ghp_|github_pat_|sk_live_)[A-Za-z0-9_-]{16,}\b|"
    r"\bBearer\s+[A-Za-z0-9._~+/-]{16,}|"
    r"""["']?(?:api[_-]?key|private[_-]?key|secret(?:[_-]?(?:access[_-]?)?key)?|password|passwd|"""
    r"""(?:access|auth|refresh)[_-]?token|token)["']?"""
    r"""\s*[:=]\s*(?:["'][^"'$\s]+|[A-Za-z0-9/+_.-]{8,})|"""
    r"""https?://[^/\s:@]+:[^/\s@]+@)"""
)
_MAX_FILE_BYTES = 256_000
_MAX_ENTRIES = 3_000
_MAX_FILES = 500
_MAX_OUTPUT = 12_000


def contains_sensitive_content(text: str) -> bool:
    """Detect common credential and private-key forms before sharing text."""
    return bool(_SENSITIVE_CONTENT.search(text))


class RepositoryEvidence:
    """Constrain all operations to regular, non-secret text files beneath a directory."""

    def __init__(self, repo: Path, *, allow_source_sharing: bool) -> None:
        if not allow_source_sharing:
            raise RepositoryAccessError("Source sharing was not authorized")
        if (
            not all(hasattr(os, name) for name in ("O_NOFOLLOW", "O_DIRECTORY"))
            or os.open not in os.supports_dir_fd
            or os.scandir not in os.supports_fd
        ):
            raise RepositoryAccessError("Safe repository access is unavailable on this platform")
        try:
            root = repo.resolve(strict=True)
            self._root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except (OSError, RuntimeError) as exc:
            raise RepositoryAccessError("Repository must be an accessible directory") from exc
        self._evidence: dict[str, set[int]] = {}
        self._lock = Lock()

    def close(self) -> None:
        os.close(self._root_fd)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    @staticmethod
    def _allowed_name(name: str) -> bool:
        return (
            bool(name) and name.isprintable() and not name.startswith(".")
            and not _SENSITIVE_NAME.search(name)
        )

    @classmethod
    def _parts(cls, path: str) -> tuple[str, ...]:
        parsed = PurePosixPath(path)
        if parsed.is_absolute() or not parsed.parts or any(
            part in (".", "..") or not cls._allowed_name(part) for part in parsed.parts
        ) or any(part.lower() in _EXCLUDED_DIRS for part in parsed.parts[:-1]):
            raise RepositoryAccessError("Path is not allowed")
        name = parsed.name.lower()
        if Path(name).suffix not in _EXTENSIONS and name not in _NAMES:
            raise RepositoryAccessError("File type is not allowed")
        return parsed.parts

    def _open_file(self, parts: tuple[str, ...]) -> int:
        fd = os.dup(self._root_fd)
        try:
            for part in parts[:-1]:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = child
            return os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        except OSError as exc:
            raise RepositoryAccessError("File is unavailable or access is denied") from exc
        finally:
            os.close(fd)

    def _read(self, path: str) -> list[str]:
        parts = self._parts(path)
        fd = self._open_file(parts)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_FILE_BYTES or info.st_nlink > 1:
                raise RepositoryAccessError("File is not a permitted bounded regular file")
            with os.fdopen(fd, "rb") as stream:
                fd = -1
                content = stream.read(_MAX_FILE_BYTES + 1)
            if len(content) > _MAX_FILE_BYTES:
                raise RepositoryAccessError("File is too large")
            try:
                text = content.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise RepositoryAccessError("Binary or non-UTF-8 files are not allowed") from exc
            if any(ord(ch) < 32 and ch not in "\n\r\t" for ch in text):
                raise RepositoryAccessError("Binary files are not allowed")
            if contains_sensitive_content(text):
                raise RepositoryAccessError("File may contain credentials or private keys")
            return text.splitlines()
        finally:
            if fd >= 0:
                os.close(fd)

    def _files(self) -> tuple[list[str], bool]:
        files: list[str] = []
        entries_seen = 0
        truncated = False

        def walk(directory_fd: int, prefix: str, depth: int) -> None:
            nonlocal entries_seen, truncated
            if depth > 64:
                truncated = True
                return
            try:
                with os.scandir(directory_fd) as entries:
                    for entry in entries:
                        entries_seen += 1
                        if entries_seen > _MAX_ENTRIES or len(files) >= _MAX_FILES:
                            truncated = True
                            return
                        if not self._allowed_name(entry.name):
                            continue
                        if entry.name.lower() in _EXCLUDED_DIRS:
                            continue
                        path = f"{prefix}/{entry.name}" if prefix else entry.name
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                child = os.open(
                                    entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                    dir_fd=directory_fd,
                                )
                                try:
                                    walk(child, path, depth + 1)
                                finally:
                                    os.close(child)
                                if truncated:
                                    return
                            elif entry.is_file(follow_symlinks=False):
                                try:
                                    self._parts(path)
                                except RepositoryAccessError:
                                    continue
                                files.append(path)
                        except OSError as exc:
                            raise RepositoryAccessError("Could not safely list repository") from exc
            except OSError as exc:
                raise RepositoryAccessError("Could not safely list repository") from exc

        try:
            root_fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=self._root_fd)
        except OSError as exc:
            raise RepositoryAccessError("Could not safely list repository") from exc
        try:
            walk(root_fd, "", 0)
        finally:
            os.close(root_fd)
        return sorted(files), truncated

    def list_files(self) -> str:
        paths, truncated = self._files()
        output: list[str] = []
        size = 0
        skipped = 0
        for path in paths:
            try:
                self._read(path)
            except RepositoryAccessError:
                skipped += 1
                continue
            if size + len(path) + 1 > _MAX_OUTPUT:
                truncated = True
                break
            output.append(path)
            size += len(path) + 1
        output.append(
            "[Listing excludes hidden, sensitive, unsupported and build/dependency paths"
            + f"; {skipped} files skipped"
            + ("; truncated" if truncated else "") + "]"
        )
        return "\n".join(output)

    def _record(self, path: str, numbers: list[int]) -> None:
        with self._lock:
            self._evidence.setdefault(path, set()).update(numbers)

    def contains_evidence(self, path: str, start: int, end: int) -> bool:
        with self._lock:
            return set(range(start, end + 1)).issubset(self._evidence.get(path, set()))

    def evidence_ranges(self) -> list[tuple[str, int, int]]:
        """Snapshot collected line ranges without including file contents."""
        with self._lock:
            snapshot = {path: sorted(lines) for path, lines in self._evidence.items()}
        ranges: list[tuple[str, int, int]] = []
        for path, numbers in sorted(snapshot.items()):
            if not numbers:
                continue
            start = end = numbers[0]
            for number in numbers[1:]:
                if number == end + 1 and number - start < 100:
                    end = number
                else:
                    ranges.append((path, start, end))
                    start = end = number
            ranges.append((path, start, end))
        return ranges

    def read_file(self, path: str, start_line: int, end_line: int) -> str:
        if start_line < 1 or end_line < start_line or end_line - start_line >= 100:
            raise RepositoryAccessError("Line range must contain between 1 and 100 lines")
        lines = self._read(path)
        output: list[str] = []
        numbers: list[int] = []
        for number in range(start_line, min(end_line, len(lines)) + 1):
            text = lines[number - 1]
            line = f"{number}: {text[:500]}" + (" [line truncated]" if len(text) > 500 else "")
            if sum(len(item) + 1 for item in output) + len(line) > _MAX_OUTPUT:
                output.append("[Read truncated]")
                break
            output.append(line)
            numbers.append(number)
        self._record(path, numbers)
        return "\n".join(output) if output else "No lines in the requested range."

    def search_code(self, query: str) -> str:
        if not query or len(query) > 128 or "\n" in query or "\r" in query:
            raise RepositoryAccessError("Search query must be 1 to 128 characters on one line")
        paths, truncated = self._files()
        output: list[str] = []
        skipped = 0
        for path in paths:
            try:
                lines = self._read(path)
            except RepositoryAccessError:
                skipped += 1
                continue
            for number, line in enumerate(lines, 1):
                offset = line.casefold().find(query.casefold())
                if offset >= 0:
                    start = max(0, offset - 100)
                    snippet = line[start:start + 500]
                    item = f"{path}:{number}: {snippet}"
                    if start or start + 500 < len(line):
                        item += " [line truncated]"
                    if len(output) >= 50 or sum(len(s) + 1 for s in output) + len(item) > _MAX_OUTPUT:
                        return "\n".join(output + ["[Search truncated]"])
                    output.append(item)
                    self._record(path, [number])
        output.append(
            f"[Search complete; excluded paths not searched; {skipped} files skipped; "
            f"listing truncated: {truncated}]"
        )
        return "\n".join(output)
