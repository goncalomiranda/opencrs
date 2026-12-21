"""OSV-Scanner v2 CLI integration."""

import json
import math
import subprocess
from pathlib import Path

from opencrs.scanners.base import NoPackagesError, Scanner, ScannerError, ScanResult


class OSVScanner(Scanner):
    """Scan local dependencies using an externally installed OSV-Scanner."""

    def __init__(self, timeout: float = 300) -> None:
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("Scanner timeout must be a positive finite number")
        self.timeout = timeout

    def scan(self, repo: Path) -> ScanResult:
        if not repo.is_dir():
            raise ScannerError(f"Repository is not a directory: {repo}")

        try:
            completed = subprocess.run(
                [
                    "osv-scanner",
                    "scan",
                    "source",
                    "--recursive",
                    "--format=json",
                    "--no-resolve",
                    str(repo.resolve()),
                ],
                capture_output=True,
                timeout=self.timeout,
                check=False,
            )
        except FileNotFoundError as exc:
            raise ScannerError("OSV-Scanner executable not found on PATH") from exc
        except subprocess.TimeoutExpired as exc:
            raise ScannerError(f"OSV-Scanner timed out after {self.timeout:g} seconds") from exc
        except OSError as exc:
            raise ScannerError(f"Could not execute OSV-Scanner: {exc}") from exc

        if completed.returncode == 128:
            raise NoPackagesError("OSV-Scanner detected no packages; scan is not clean")
        if completed.returncode not in (0, 1):
            raise ScannerError(f"OSV-Scanner failed with exit code {completed.returncode}")

        try:
            data = json.loads(completed.stdout)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ScannerError("OSV-Scanner returned malformed JSON") from exc
        if not isinstance(data, dict):
            raise ScannerError("OSV-Scanner returned JSON that is not an object")

        return ScanResult(
            raw_json=completed.stdout,
            data=data,
            has_findings=completed.returncode == 1,
        )
