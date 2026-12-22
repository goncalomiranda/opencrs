"""Select and investigate individual SARIF findings."""

from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Any

from langchain_core.language_models import BaseChatModel

from opencrs.agents.investigator import investigate_finding
from opencrs.models.assessment import Assessment
from opencrs.tools.repository import RepositoryEvidence


def findings(report: dict[str, Any], limit: int) -> Iterator[tuple[str, dict[str, Any]]]:
    """Yield bounded, individual SARIF results with their matching rule metadata."""
    count = 0
    for run_index, run in enumerate(report["runs"]):
        rules = run.get("tool", {}).get("driver", {}).get("rules", [])
        for result_index, result in enumerate(run.get("results", [])):
            if count >= limit:
                return
            reference = f"run:{run_index}/result:{result_index}"
            rule_id = result.get("ruleId")
            rule: dict[str, Any] = next(
                (item for item in rules if item.get("id") == rule_id), {}
            )
            if not rule and isinstance(result.get("ruleIndex"), int):
                index = result["ruleIndex"]
                if 0 <= index < len(rules):
                    rule = rules[index]
            locations = []
            for location in result.get("locations", [])[:10]:
                physical = location.get("physicalLocation", {})
                locations.append({
                    "uri": physical.get("artifactLocation", {}).get("uri"),
                    "startLine": physical.get("region", {}).get("startLine"),
                })
            item = {
                "ruleId": rule_id,
                "message": str(result.get("message", {}).get("text", ""))[:4000],
                "locations": locations,
                "rule": {
                    "id": rule.get("id"),
                    "name": rule.get("name"),
                    "description": str(rule.get("shortDescription", {}).get("text", ""))[:4000],
                    "details": str(rule.get("fullDescription", {}).get("text", ""))[:4000],
                    "help": str(
                        rule.get("help", {}).get("text")
                        or rule.get("help", {}).get("markdown", "")
                    )[:4000],
                },
            }
            yield reference, item
            count += 1


def investigate_findings(
    selected: Iterable[tuple[str, dict[str, Any]]],
    repo: Path,
    model: BaseChatModel,
    *,
    allow_source_sharing: bool,
    max_iterations: int,
    max_tool_calls: int,
    debug: Callable[[str], None] | None = None,
) -> Iterator[Assessment]:
    """Investigate each finding with its own repository evidence context."""
    for reference, finding in selected:
        with RepositoryEvidence(repo, allow_source_sharing=allow_source_sharing) as repository:
            assessment = investigate_finding(
                reference, finding, repository, model,
                max_iterations=max_iterations, max_tool_calls=max_tool_calls, debug=debug,
            )
        yield assessment
