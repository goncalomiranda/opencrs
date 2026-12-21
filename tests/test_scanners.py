"""Tests for the OSV-Scanner adapter and CLI."""

import subprocess
from pathlib import Path
from unittest import mock

import pytest
from typer.testing import CliRunner

from opencrs.cli import app
from opencrs.scanners.base import NoPackagesError, ScannerError
from opencrs.scanners.osv import OSVScanner


@pytest.mark.parametrize("exit_code", [0, 1])
@mock.patch("opencrs.scanners.osv.subprocess.run")
def test_scan_completed(
    run: mock.Mock, exit_code: int, tmp_path: Path
) -> None:
    raw = b'{\r\n  "results": []\r\n}\r\n'
    run.return_value = subprocess.CompletedProcess([], exit_code, stdout=raw, stderr=b"")

    result = OSVScanner(timeout=12).scan(tmp_path)

    assert result.raw_json == raw
    assert result.data == {"results": []}
    assert result.has_findings is (exit_code == 1)
    run.assert_called_once_with(
        [
            "osv-scanner", "scan", "source", "--recursive", "--format=json",
            "--no-resolve", str(tmp_path.resolve()),
        ],
        capture_output=True, timeout=12, check=False,
    )


@pytest.mark.parametrize(
    ("exit_code", "error", "message"),
    [(127, ScannerError, "127"), (128, NoPackagesError, "no packages"),
     (2, ScannerError, "exit code 2"), (-9, ScannerError, "exit code -9")],
)
@mock.patch("opencrs.scanners.osv.subprocess.run")
def test_scan_exit_errors(
    run: mock.Mock, exit_code: int, error: type[ScannerError], message: str, tmp_path: Path
) -> None:
    run.return_value = subprocess.CompletedProcess([], exit_code, stdout=b"", stderr=b"details")
    with pytest.raises(error, match=message):
        OSVScanner().scan(tmp_path)


@pytest.mark.parametrize("output", [b"{bad", b"[]", b"null", b"\xff"])
@mock.patch("opencrs.scanners.osv.subprocess.run")
def test_scan_bad_json(run: mock.Mock, output: bytes, tmp_path: Path) -> None:
    run.return_value = subprocess.CompletedProcess([], 0, stdout=output, stderr=b"")
    with pytest.raises(ScannerError, match="JSON"):
        OSVScanner().scan(tmp_path)


@mock.patch("opencrs.scanners.osv.subprocess.run")
def test_invalid_repo_does_not_run_scanner(run: mock.Mock, tmp_path: Path) -> None:
    with pytest.raises(ScannerError, match="not a directory"):
        OSVScanner().scan(tmp_path / "missing")
    run.assert_not_called()
    file_path = tmp_path / "file"
    file_path.touch()
    with pytest.raises(ScannerError, match="not a directory"):
        OSVScanner().scan(file_path)
    run.assert_not_called()


@pytest.mark.parametrize(
    ("error", "message"),
    [(FileNotFoundError(), "not found"), (PermissionError("denied"), "Could not execute"),
     (subprocess.TimeoutExpired("osv-scanner", 10), "timed out")],
)
@mock.patch("opencrs.scanners.osv.subprocess.run")
def test_execution_errors(
    run: mock.Mock, error: Exception, message: str, tmp_path: Path
) -> None:
    run.side_effect = error
    with pytest.raises(ScannerError, match=message):
        OSVScanner(timeout=10).scan(tmp_path)


@pytest.mark.parametrize("timeout", [0, -1, float("nan"), float("inf")])
def test_invalid_timeout(timeout: float) -> None:
    with pytest.raises(ValueError, match="timeout"):
        OSVScanner(timeout=timeout)


@pytest.mark.parametrize("exit_code", [0, 1])
@mock.patch("opencrs.scanners.osv.subprocess.run")
def test_scan_cli_saves_raw_output_without_api_key(
    run: mock.Mock, exit_code: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("NVIDIA_API_KEY", raising=False)
    raw = b'{ "results": [], "detail": "private vulnerability details" }\r\n'
    run.return_value = subprocess.CompletedProcess([], exit_code, stdout=raw, stderr=b"")
    output = tmp_path / "findings.json"
    result = CliRunner().invoke(
        app, ["scan", "--repo", str(tmp_path), "--output", str(output), "--timeout", "42"]
    )
    assert result.exit_code == exit_code
    assert output.read_bytes() == raw
    assert "with findings" in result.stdout if exit_code else "without findings" in result.stdout
    assert "private vulnerability details" not in result.output
    assert run.call_args.kwargs["timeout"] == 42


@pytest.mark.parametrize("exit_code", [127, 128])
@mock.patch("opencrs.scanners.osv.subprocess.run")
def test_scan_cli_failure_does_not_overwrite_output(
    run: mock.Mock, exit_code: int, tmp_path: Path
) -> None:
    output = tmp_path / "findings.json"
    output.write_text("previous", encoding="utf-8")
    run.return_value = subprocess.CompletedProcess([], exit_code, stdout=b"", stderr=b"details")
    result = CliRunner().invoke(app, ["scan", "--repo", str(tmp_path), "--output", str(output)])
    assert result.exit_code == 2
    assert output.read_text(encoding="utf-8") == "previous"
    assert "no packages" in result.output if exit_code == 128 else "127" in result.output
    assert "details" not in result.output


@mock.patch("opencrs.scanners.osv.subprocess.run")
def test_scan_cli_reports_write_failure(run: mock.Mock, tmp_path: Path) -> None:
    run.return_value = subprocess.CompletedProcess([], 0, stdout=b"{}", stderr=b"")
    result = CliRunner().invoke(
        app, ["scan", "--repo", str(tmp_path), "--output", str(tmp_path / "missing" / "out.json")]
    )
    assert result.exit_code == 2
    assert "Scan failed" in result.output
