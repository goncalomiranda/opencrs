"""OSV-Scanner v2 CLI integration."""

import math
import subprocess
from pathlib import Path

from opencrs.sarif import SarifError, parse_sarif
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
                    "--format=sarif",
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
            sarif = parse_sarif(completed.stdout)
        except SarifError as exc:
            raise ScannerError(f"OSV-Scanner returned invalid SARIF: {exc}") from exc

        return ScanResult(
            raw_sarif=completed.stdout,
            sarif=sarif,
            has_findings=completed.returncode == 1,
        )
