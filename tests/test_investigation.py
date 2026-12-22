"""Mocked agent and CLI investigation tests."""

import json
from pathlib import Path
from threading import Event
from typing import Any
from unittest import mock

import pytest
from langchain.agents import create_agent
from langchain.agents.structured_output import StructuredOutputValidationError
from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_openai import ChatOpenAI
from pydantic import Field, ValidationError
from typer.testing import CliRunner

from opencrs.agents.investigator import InvestigationError, investigate_finding
from opencrs.cli import app
from opencrs.models.assessment import Assessment
from opencrs.tools.repository import RepositoryEvidence
from opencrs.workflows.investigation import findings, investigate_findings


class ToolChatModel(FakeMessagesListChatModel):
    """A fake model that supports the agent's tool binding."""

    def bind_tools(self, tools: Any, **kwargs: Any) -> Any:
        return self


class PhaseAwareModel(ToolChatModel):
    bindings: list[list[str]] = Field(default_factory=list)
    received: list[list[BaseMessage]] = Field(default_factory=list)

    def bind_tools(self, tools: Any, **kwargs: Any) -> Any:
        self.bindings.append([
            item.get("name", item.get("function", {}).get("name", ""))
            if isinstance(item, dict) else getattr(item, "name", getattr(item, "__name__", ""))
            for item in tools
        ])
        return self

    def _generate(self, messages: list[BaseMessage], **kwargs: Any) -> ChatResult:
        self.received.append(messages)
        if "read_file" in self.bindings[-1]:
            response = call("read_file", {"path": "app.py", "start_line": 1, "end_line": 1}, "1")
        else:
            response = call("Assessment", assessment(), "final")
        return ChatResult(generations=[ChatGeneration(message=response)])


def call(name: str, args: dict[str, Any], call_id: str) -> AIMessage:
    return AIMessage(content="", tool_calls=[{"name": name, "args": args, "id": call_id}])


def assessment(**overrides: Any) -> dict[str, Any]:
    result: dict[str, Any] = {
        "finding_reference": "run:0/result:0",
        "applicability": "likely applicable",
        "confidence": "medium",
        "summary": "The dependency is present.",
        "evidence": [{"path": "app.py", "start_line": 1, "end_line": 1}],
        "recommended_remediation": "Update the dependency.",
        "remaining_uncertainties": [],
    }
    return result | overrides


def run_agent(tmp_path: Path, responses: list[AIMessage], **kwargs: Any) -> Assessment:
    (tmp_path / "app.py").write_text("import vulnerable_lib\n", encoding="utf-8")
    model = ToolChatModel(responses=responses)
    with RepositoryEvidence(tmp_path, allow_source_sharing=True) as repo:
        return investigate_finding(
            "run:0/result:0", {"message": "finding"}, repo, model,
            max_iterations=kwargs.get("max_iterations", 5),
            max_tool_calls=kwargs.get("max_tool_calls", 5),
            debug=kwargs.get("debug"),
        )


def test_agent_iteratively_calls_tools_and_validates_evidence(tmp_path: Path) -> None:
    result = run_agent(tmp_path, [
        call("list_files", {}, "1"),
        call("search_code", {"query": "vulnerable_lib"}, "2"),
        call("read_file", {"path": "app.py", "start_line": 1, "end_line": 1}, "3"),
        call("finish_collection", {}, "4"),
        call("Assessment", assessment(), "5"),
    ], max_iterations=6)
    assert result.applicability == "likely applicable"
    assert result.evidence[0].path == "app.py"


def test_assessment_runs_after_evidence_budget_exhaustion(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("import vulnerable_lib\n", encoding="utf-8")
    model = PhaseAwareModel(responses=[])
    with RepositoryEvidence(tmp_path, allow_source_sharing=True) as repository:
        result = investigate_finding(
            "run:0/result:0", {"message": "finding marker"}, repository, model,
            max_iterations=2, max_tool_calls=4,
        )
    assert result.applicability == "likely applicable"
    assert len(model.received) == 2
    assert "read_file" in model.bindings[0]
    assert "read_file" not in model.bindings[-1]
    assert "Assessment" in model.bindings[-1]
    final_context = str(model.received[-1])
    assert "finding marker" in final_context
    assert "import vulnerable_lib" in final_context
    assert "Remaining total model calls including this call: 2" in str(model.received[0])
    assert "Remaining total model calls including this call: 1" in final_context


def test_sixteen_iteration_budget_reserves_final_assessment(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("vulnerable_lib\n" * 12, encoding="utf-8")
    responses = [
        call("read_file", {"path": "app.py", "start_line": i, "end_line": i}, str(i))
        for i in range(1, 13)
    ] + [call("Assessment", assessment(
        evidence=[{"path": "app.py", "start_line": 1, "end_line": 12}]
    ), "final")]
    model = ToolChatModel(responses=responses)
    messages: list[str] = []
    with RepositoryEvidence(tmp_path, allow_source_sharing=True) as repository, \
         mock.patch.object(model, "_generate", wraps=model._generate) as generate:
        result = investigate_finding(
            "run:0/result:0", {"message": "finding marker"}, repository, model,
            max_iterations=16, max_tool_calls=24, debug=messages.append,
        )
    assert result.applicability == "likely applicable"
    assert generate.call_count == 13
    assert "phase=assessment reason=collection_budget_exhausted" in "\n".join(messages)
    final_messages = str(generate.call_args.args[0])
    assert "finding marker" in final_messages
    assert all(f"{number}: vulnerable_lib" in final_messages for number in range(1, 13))


def test_tool_budget_transitions_to_assessment_with_one_agent(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("import vulnerable_lib\n", encoding="utf-8")
    model = ToolChatModel(responses=[
        call("read_file", {"path": "app.py", "start_line": 1, "end_line": 1}, "1"),
        call("Assessment", assessment(), "2"),
    ])
    messages: list[str] = []
    with RepositoryEvidence(tmp_path, allow_source_sharing=True) as repository, \
         mock.patch("opencrs.agents.investigator.create_agent", wraps=create_agent) as create:
        result = investigate_finding(
            "run:0/result:0", {}, repository, model,
            max_iterations=4, max_tool_calls=1, debug=messages.append,
        )
    assert result.applicability == "likely applicable"
    assert create.call_count == 1
    assert "phase=assessment reason=tool_budget_exhausted" in "\n".join(messages)


def test_finish_collection_transitions_with_insufficient_evidence(tmp_path: Path) -> None:
    messages: list[str] = []
    result = run_agent(tmp_path, [
        call("finish_collection", {}, "1"),
        call("Assessment", assessment(
            applicability="inconclusive", evidence=[], remaining_uncertainties=["No evidence"]
        ), "2"),
    ], debug=messages.append)
    assert result.applicability == "inconclusive"
    assert result.evidence == []
    assert "phase=assessment reason=agent_finished" in "\n".join(messages)


def test_missing_evidence_cannot_be_treated_as_a_conclusion(tmp_path: Path) -> None:
    model = PhaseAwareModel(responses=[])
    with RepositoryEvidence(tmp_path, allow_source_sharing=True) as repository:
        result = investigate_finding(
            "run:0/result:0", {}, repository, model,
            max_iterations=1, max_tool_calls=2,
        )
    assert len(model.received) == 1
    assert result.applicability == "inconclusive"
    assert result.evidence == []
    assert "uncollected evidence" in result.remaining_uncertainties[0]


def test_evidence_free_conclusion_returns_inconclusive(tmp_path: Path) -> None:
    result = run_agent(tmp_path, [
        call("Assessment", assessment(evidence=[]), "final"),
    ], max_iterations=1)
    assert result.applicability == "inconclusive"
    assert result.evidence == []
    assert "requires collected repository evidence" in result.remaining_uncertainties[0]


def test_unproductive_searches_transition_without_extra_collection(tmp_path: Path) -> None:
    messages: list[str] = []
    result = run_agent(tmp_path, [
        call("search_code", {"query": "absent-one"}, "1"),
        call("search_code", {"query": "absent-two"}, "2"),
        call("Assessment", assessment(
            applicability="inconclusive", evidence=[], remaining_uncertainties=["No evidence"]
        ), "3"),
    ], max_iterations=8, debug=messages.append)
    output = "\n".join(messages)
    assert result.applicability == "inconclusive"
    assert "phase=assessment reason=no_new_evidence" in output
    assert output.count("tool=search_code") == 2
    assert output.count("result_count=0") == 2
    assert "absent-one" not in output


def test_identical_request_is_not_executed_twice(tmp_path: Path) -> None:
    model = ToolChatModel(responses=[
        call("search_code", {"query": "needle"}, "1"),
        call("search_code", {"query": "needle"}, "2"),
        call("Assessment", assessment(
            applicability="inconclusive", evidence=[], remaining_uncertainties=["No evidence"]
        ), "3"),
    ])
    messages: list[str] = []
    with RepositoryEvidence(tmp_path, allow_source_sharing=True) as repository, \
         mock.patch.object(repository, "search_code", wraps=repository.search_code) as search:
        result = investigate_finding(
            "run:0/result:0", {}, repository, model,
            max_iterations=8, max_tool_calls=4, debug=messages.append,
        )
    assert result.applicability == "inconclusive"
    search.assert_called_once()
    assert "phase=assessment reason=repeated_requests" in "\n".join(messages)
    assert "remaining_tool_calls=3" in "\n".join(messages)


def test_assessment_cannot_execute_repository_tools(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("import vulnerable_lib\n", encoding="utf-8")
    model = ToolChatModel(responses=[
        call("read_file", {"path": "app.py", "start_line": 1, "end_line": 1}, "1"),
        call("finish_collection", {}, "2"),
        call("read_file", {"path": "app.py", "start_line": 1, "end_line": 1}, "3"),
        call("Assessment", assessment(), "4"),
    ])
    messages: list[str] = []
    with RepositoryEvidence(tmp_path, allow_source_sharing=True) as repository, \
         mock.patch.object(repository, "read_file", wraps=repository.read_file) as read:
        result = investigate_finding(
            "run:0/result:0", {}, repository, model,
            max_iterations=5, max_tool_calls=5, debug=messages.append,
        )
    assert result.applicability == "likely applicable"
    read.assert_called_once()
    assert "status=denied reason=assessment_phase" in "\n".join(messages)


@pytest.mark.parametrize(
    "changes",
    [
        {"applicability": "not applicable"},
        {"confidence": "certain"},
        {"evidence": []},
        {"evidence": [{"path": "app.py", "start_line": 2, "end_line": 1}]},
        {"applicability": "inconclusive", "evidence": [], "remaining_uncertainties": []},
    ],
)
def test_invalid_assessment_rejected(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        Assessment.model_validate(assessment(**changes))


def test_inconclusive_without_evidence_is_allowed() -> None:
    result = Assessment.model_validate(assessment(
        applicability="inconclusive", evidence=[], remaining_uncertainties=["No evidence found"]
    ))
    assert result.applicability == "inconclusive"


@pytest.mark.parametrize(
    "changes",
    [
        {"evidence": [{"path": "app.py", "start_line": 2, "end_line": 2}]},
        {"finding_reference": "run:0/result:9"},
    ],
)
def test_agent_rejects_uncollected_evidence_or_wrong_finding(
    tmp_path: Path, changes: dict[str, Any]
) -> None:
    with pytest.raises(InvestigationError):
        run_agent(tmp_path, [
            call("read_file", {"path": "app.py", "start_line": 1, "end_line": 1}, "1"),
            call("finish_collection", {}, "2"),
            call("Assessment", assessment(**changes), "3"),
        ])


def test_agent_stops_when_model_budget_exhausted(tmp_path: Path) -> None:
    result = run_agent(
        tmp_path, [call("read_file", {"path": "app.py", "start_line": 1, "end_line": 1}, "1")],
        max_iterations=1,
    )
    assert result.applicability == "inconclusive"
    assert result.evidence == []
    assert "assessment budget" in result.remaining_uncertainties[0]


def test_agent_stops_when_tool_budget_exhausted(tmp_path: Path) -> None:
    result = run_agent(
        tmp_path, [
            call("list_files", {}, "1"),
            call("Assessment", assessment(
                applicability="inconclusive", evidence=[], remaining_uncertainties=["No evidence"]
            ), "2"),
        ],
        max_tool_calls=1,
    )
    assert result.applicability == "inconclusive"
    assert result.remaining_uncertainties == ["No evidence"]


def test_agent_rejects_invalid_structured_response(tmp_path: Path) -> None:
    with pytest.raises(StructuredOutputValidationError):
        run_agent(tmp_path, [call("Assessment", assessment(confidence="certain"), "1")])


def test_parallel_tool_calls_cannot_exceed_budget(tmp_path: Path) -> None:
    response = AIMessage(content="", tool_calls=[
        {"name": "list_files", "args": {}, "id": "1"},
        {"name": "read_file", "args": {"path": "app.py", "start_line": 1, "end_line": 1}, "id": "2"},
    ])
    messages: list[str] = []
    result = run_agent(tmp_path, [response], max_tool_calls=1, debug=messages.append)
    assert result.applicability == "inconclusive"
    assert "status=budget_exhausted" in "\n".join(messages)


def test_parallel_budget_exhaustion_preserves_in_flight_evidence(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("import vulnerable_lib\n", encoding="utf-8")
    release = Event()
    response = AIMessage(content="", tool_calls=[
        {"name": "read_file", "args": {"path": "app.py", "start_line": 1, "end_line": 1}, "id": "1"},
        {"name": "read_file", "args": {"path": "app.py", "start_line": 1, "end_line": 2}, "id": "2"},
    ])
    with RepositoryEvidence(tmp_path, allow_source_sharing=True) as repository:
        original_read = repository.read_file

        def delayed_read(path: str, start_line: int, end_line: int) -> str:
            assert release.wait(timeout=5)
            return original_read(path, start_line, end_line)

        def debug(message: str) -> None:
            if "status=budget_exhausted" in message:
                release.set()

        with mock.patch.object(repository, "read_file", side_effect=delayed_read):
            result = investigate_finding(
                "run:0/result:0", {}, repository, ToolChatModel(responses=[response]),
                max_iterations=2, max_tool_calls=1, debug=debug,
            )
    assert result.applicability == "inconclusive"
    assert result.evidence[0].path == "app.py"


def test_debug_reports_repeated_calls_and_sanitizes_arguments(tmp_path: Path) -> None:
    messages: list[str] = []
    responses = [
        AIMessage(
            content="private response",
            tool_calls=[{"name": "search_code", "args": {"query": "private-query"}, "id": "1"}],
            response_metadata={"finish_reason": "tool_calls"},
            usage_metadata={"input_tokens": 30, "output_tokens": 5, "total_tokens": 35},
        ),
        call("search_code", {"query": "private-query"}, "2"),
        call("Assessment", assessment(
            applicability="inconclusive", evidence=[], remaining_uncertainties=["No evidence"]
        ), "3"),
    ]
    result = run_agent(tmp_path, responses, debug=messages.append)
    output = "\n".join(messages)
    assert result.applicability == "inconclusive"
    for expected in (
        "run:0/result:0", "iteration=1", "finish=tool_calls", "duration=",
        "tool=search_code", "query=<redacted>", "status=success", "repeated_tool_request=true",
        "phase=assessment reason=repeated_requests",
        "input_tokens=30", "output_tokens=5", "remaining_iterations=", "termination=completed",
    ):
        assert expected in output
    assert "private-query" not in output
    assert "private response" not in output
    assert "vulnerable_lib" not in output


def test_debug_identifies_reused_call_when_agent_skips_tool_execution(tmp_path: Path) -> None:
    messages: list[str] = []
    response = call("read_file", {"path": "app.py", "start_line": 1, "end_line": 1}, "same-id")
    result = run_agent(
        tmp_path, [response], max_iterations=16, max_tool_calls=24, debug=messages.append,
    )
    output = "\n".join(messages)
    assert result.applicability == "inconclusive"
    assert "iteration=2 " in output
    assert "repeated_tool_request=true" in output
    assert "reused_tool_call_id=true" in output
    assert "reused_message_id=true" in output
    assert output.count("status=success result_count=1") == 1
    assert "phase=assessment reason=repeated_requests" in output
    assert "termination=assessment_budget_exhausted" in output
    assert "app.py" not in output


def test_debug_reports_structured_validation_failure_without_values(tmp_path: Path) -> None:
    messages: list[str] = []
    with pytest.raises(StructuredOutputValidationError):
        run_agent(
            tmp_path,
            [call("Assessment", assessment(confidence="private-secret-value"), "1")],
            debug=messages.append,
        )
    output = "\n".join(messages)
    assert "structured_validation=failed" in output
    assert "retry=false" in output
    assert "termination=structured_output_error" in output
    assert "private-secret-value" not in output


def test_debug_reports_blocked_tool_and_missing_metadata(tmp_path: Path) -> None:
    messages: list[str] = []
    result = run_agent(
        tmp_path,
        [
            call("read_file", {"path": "../private-secret.py", "start_line": 1, "end_line": 1}, "1"),
            call("list_files", {}, "2"),
        ],
        max_tool_calls=1, debug=messages.append,
    )
    output = "\n".join(messages)
    assert result.applicability == "inconclusive"
    assert result.evidence == []
    assert "path=<redacted>" in output
    assert "status=denied" in output
    assert "reason=path_not_allowed" in output
    assert "phase=assessment reason=tool_budget_exhausted" in output
    assert "finish=unavailable" in output
    assert "token_usage=unavailable" in output
    assert "termination=assessment_budget_exhausted" in output
    assert "private-secret" not in output


def test_debug_ignores_unrecognized_provider_metadata(tmp_path: Path) -> None:
    messages: list[str] = []
    response = call("Assessment", assessment(
        applicability="inconclusive", evidence=[], remaining_uncertainties=["No evidence"]
    ), "1")
    response.response_metadata = {"finish_reason": ["secret"], "token_usage": "secret"}
    result = run_agent(tmp_path, [response], debug=messages.append)
    assert result.applicability == "inconclusive"
    assert "finish=unavailable" in "\n".join(messages)
    assert "secret" not in "\n".join(messages)


def test_openai_compatible_tool_call_responses(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("import vulnerable_lib\n", encoding="utf-8")
    model = ChatOpenAI(model="nvidia/test-model", api_key="test-key")
    responses = []
    for name, args in [
        ("read_file", {"path": "app.py", "start_line": 1, "end_line": 1}),
        ("Assessment", assessment()),
    ]:
        responses.append({
            "id": "test-response", "model": "nvidia/test-model",
            "choices": [{
                "index": 0, "finish_reason": "tool_calls",
                "message": {"role": "assistant", "content": None, "tool_calls": [{
                    "id": f"call-{name}", "type": "function",
                    "function": {"name": name, "arguments": json.dumps(args)},
                }]},
            }],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        })
    raw = mock.Mock()
    raw.parse.side_effect = responses
    model.client = mock.Mock()
    model.client.with_raw_response.create.return_value = raw
    messages: list[str] = []
    with RepositoryEvidence(tmp_path, allow_source_sharing=True) as repository:
        result = investigate_finding(
            "run:0/result:0", {}, repository, model,
            max_iterations=2, max_tool_calls=2, debug=messages.append,
        )
    assert result.applicability == "likely applicable"
    requests = model.client.with_raw_response.create.call_args_list
    assert len(requests) == 2
    assert {item["function"]["name"] for item in requests[0].kwargs["tools"]} == {
        "read_file", "list_files", "search_code", "finish_collection"
    }
    assert {item["function"]["name"] for item in requests[1].kwargs["tools"]} == {"Assessment"}
    assert "finish=tool_calls" in "\n".join(messages)
    assert "input_tokens=10" in "\n".join(messages)


def test_workflow_continues_after_one_finding_exhausts_budget(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("import vulnerable_lib\n", encoding="utf-8")
    model = ToolChatModel(responses=[
        call("read_file", {"path": "app.py", "start_line": 1, "end_line": 1}, "1"),
        call("read_file", {"path": "app.py", "start_line": 1, "end_line": 1}, "2"),
        call("finish_collection", {}, "3"),
        call("Assessment", assessment(
            finding_reference="run:0/result:1",
            applicability="inconclusive", evidence=[], remaining_uncertainties=["Needs review"],
        ), "4"),
    ])
    results = list(investigate_findings(
        [("run:0/result:0", {}), ("run:0/result:1", {})], tmp_path, model,
        allow_source_sharing=True, max_iterations=2, max_tool_calls=2,
    ))
    assert [result.finding_reference for result in results] == [
        "run:0/result:0", "run:0/result:1"
    ]
    assert results[0].applicability == "inconclusive"
    assert results[0].evidence[0].path == "app.py"
    assert results[1].remaining_uncertainties == ["Needs review"]


def test_finding_with_credentials_is_not_sent_to_model(tmp_path: Path) -> None:
    model = ToolChatModel(responses=[call("list_files", {}, "1")])
    with RepositoryEvidence(tmp_path, allow_source_sharing=True) as repo, \
         pytest.raises(InvestigationError, match="credentials"):
        investigate_finding(
            "run:0/result:0", {"message": 'password="private123"'}, repo, model,
            max_iterations=2, max_tool_calls=2,
        )
    assert model.i == 0


def test_blocked_file_cannot_be_cited_as_evidence(tmp_path: Path) -> None:
    result = run_agent(tmp_path, [
        call("read_file", {"path": "../app.py", "start_line": 1, "end_line": 1}, "1"),
        call("finish_collection", {}, "finish"),
        call("Assessment", assessment(
            evidence=[{"path": "../app.py", "start_line": 1, "end_line": 1}]
        ), "2"),
    ])
    assert result.applicability == "inconclusive"
    assert result.evidence == []
    assert "uncollected evidence" in result.remaining_uncertainties[0]


def test_selects_individual_findings_and_matches_rules() -> None:
    report = {"runs": [{"tool": {"driver": {"rules": [
        {"id": "v1", "shortDescription": {"text": "issue"}}
    ]}}, "results": [
        {"ruleId": "v1", "message": {"text": "first"}},
        {"ruleId": "v2", "message": {"text": "second"}},
    ]}]}
    selected = list(findings(report, 1))
    assert len(selected) == 1
    assert selected[0][0] == "run:0/result:0"
    assert selected[0][1]["rule"]["description"] == "issue"


def test_workflow_isolates_evidence_between_findings(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("import vulnerable_lib\n", encoding="utf-8")
    references = ["run:0/result:0", "run:0/result:1"]
    returned = Assessment.model_validate(assessment())
    model = ToolChatModel(responses=[call("list_files", {}, "1")])

    def fake_investigate(reference: str, finding: Any, repo: RepositoryEvidence,
                         model: Any, **kwargs: Any) -> Assessment:
        assert not repo.contains_evidence("app.py", 1, 1)
        repo.read_file("app.py", 1, 1)
        return returned

    with mock.patch(
        "opencrs.workflows.investigation.investigate_finding", side_effect=fake_investigate
    ) as investigate:
        results = list(investigate_findings(
            [(reference, {}) for reference in references], tmp_path, model,
            allow_source_sharing=True, max_iterations=5, max_tool_calls=5,
        ))
    assert results == [returned, returned]
    assert investigate.call_count == 2


def test_cli_requires_consent_before_reading_input_or_loading_config(tmp_path: Path) -> None:
    with mock.patch("opencrs.cli.read_sarif") as reader, mock.patch("opencrs.cli.LLMConfig") as config:
        result = CliRunner().invoke(app, [
            "investigate", "--repo", str(tmp_path), "--input", "missing.sarif"
        ])
    assert result.exit_code == 2
    assert "--allow-source-sharing" in result.output
    reader.assert_not_called()
    config.from_env.assert_not_called()


def test_cli_investigates_at_most_requested_findings(tmp_path: Path) -> None:
    report = {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "scanner"}},
        "results": [{"message": {"text": "first"}}, {"message": {"text": "second"}}],
    }]}
    report_path = tmp_path / "report.sarif"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    inconclusive = Assessment.model_validate(assessment(
        applicability="inconclusive", evidence=[], remaining_uncertainties=["No evidence"]
    ))
    with mock.patch("opencrs.cli.LLMConfig") as config, \
         mock.patch("opencrs.cli.create_chat_model"), \
         mock.patch(
             "opencrs.workflows.investigation.investigate_finding", return_value=inconclusive
         ) as investigate:
        result = CliRunner().invoke(app, [
            "investigate", "--repo", str(tmp_path), "--input", str(report_path),
            "--allow-source-sharing", "--max-findings", "1",
        ])
    assert result.exit_code == 0, result.output
    assert "inconclusive" in result.output
    assert investigate.call_count == 1
    config.from_env.assert_called_once()


def test_cli_runs_investigation_with_mock_model(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("import vulnerable_lib\n", encoding="utf-8")
    report_path = tmp_path / "report.sarif"
    report_path.write_text(json.dumps({
        "version": "2.1.0", "runs": [{
            "tool": {"driver": {"name": "scanner"}},
            "results": [{"message": {"text": "potential dependency issue"}}],
        }],
    }), encoding="utf-8")
    fake = ToolChatModel(responses=[
        call("read_file", {"path": "app.py", "start_line": 1, "end_line": 1}, "1"),
        call("Assessment", assessment(), "2"),
    ])
    with mock.patch("opencrs.cli.LLMConfig"), \
         mock.patch("opencrs.cli.create_chat_model", return_value=fake) as create_model:
        result = CliRunner().invoke(app, [
            "investigate", "--repo", str(tmp_path), "--input", str(report_path),
            "--allow-source-sharing", "--max-findings", "1",
            "--max-iterations", "16", "--max-tool-calls", "24", "--debug",
            "--llm-timeout", "17", "--max-tokens", "200",
        ])
    assert result.exit_code == 0, result.output
    assert "likely applicable" in result.output
    assert "app.py:1-1" in result.output
    assert "finding=run:0/result:0" in result.output
    assert "termination=completed" in result.output
    assert create_model.call_args.kwargs == {"timeout": 17, "max_tokens": 200}
