"""Tests for reading and validating SARIF reports."""

import json
from pathlib import Path

import pytest

from opencrs.sarif import SarifError, parse_sarif, read_sarif


def test_read_sarif_preserves_standard_fields(tmp_path: Path) -> None:
    report = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "scanner", "rules": [{"id": "rule-1"}]}},
            "results": [{"ruleId": "rule-1", "message": {"text": "finding"}}],
        }],
    }
    path = tmp_path / "report.sarif"
    path.write_text(json.dumps(report), encoding="utf-8")
    assert read_sarif(path) == report


@pytest.mark.parametrize(
    "report",
    [
        {},
        {"version": "2.0.0", "runs": []},
        {"version": "2.1.0", "runs": {}},
        {"version": "2.1.0", "runs": [{"results": []}]},
        {"version": "2.1.0", "runs": [{"tool": {"driver": {}}, "results": []}]},
        {
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "scanner"}}, "results": [{"ruleId": "x"}]}],
        },
        {"version": "2.1.0", "runs": [], "unexpected": True},
    ],
)
def test_rejects_invalid_sarif_schema(report: dict[str, object]) -> None:
    with pytest.raises(SarifError, match="SARIF 2.1.0 schema"):
        parse_sarif(json.dumps(report).encode())


@pytest.mark.parametrize("content", [b"{", b"\xff", b"null", b"[]"])
def test_rejects_invalid_json_or_non_object(content: bytes) -> None:
    with pytest.raises(SarifError):
        parse_sarif(content)


def test_read_missing_file_reports_error(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        read_sarif(tmp_path / "missing.sarif")
