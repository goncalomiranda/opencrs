"""Common scanner interface and result types."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class ScannerError(Exception):
    """A scan could not be completed."""


class NoPackagesError(ScannerError):
    """The scanner did not detect any packages."""


@dataclass(frozen=True)
class ScanResult:
    """A completed scan and its original SARIF response."""

    raw_sarif: bytes
    sarif: dict[str, Any]
    has_findings: bool


class Scanner(ABC):
    """Interface implemented by security scanners."""

    @abstractmethod
    def scan(self, repo: Path) -> ScanResult:
        """Scan a local repository."""
