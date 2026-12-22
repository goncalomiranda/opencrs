"""Read and validate SARIF 2.1.0 reports."""

import json
from functools import lru_cache
from importlib.resources import files
from pathlib import Path
from typing import Any

from jsonschema import Draft7Validator


class SarifError(ValueError):
    """A report is not valid SARIF 2.1.0."""


@lru_cache(maxsize=1)
def _validator() -> Draft7Validator:
    schema_file = files("opencrs").joinpath("schemas", "sarif-schema-2.1.0.json")
    schema = json.loads(schema_file.read_text(encoding="utf-8"))
    return Draft7Validator(schema)


def parse_sarif(content: bytes) -> dict[str, Any]:
    """Parse SARIF JSON bytes and validate them against the SARIF 2.1.0 schema."""
    try:
        report = json.loads(content)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise SarifError("Malformed SARIF JSON") from exc

    if not isinstance(report, dict) or not _validator().is_valid(report):
        raise SarifError("Report does not conform to the SARIF 2.1.0 schema")
    return report


def read_sarif(path: Path) -> dict[str, Any]:
    """Read and validate a SARIF report from disk."""
    return parse_sarif(path.read_bytes())
