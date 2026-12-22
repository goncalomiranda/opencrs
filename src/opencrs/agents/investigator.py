"""Single-finding investigations using LangChain's agent harness."""

import json
import re
import time
from collections.abc import Callable
from threading import Condition, Lock
from typing import Any

from langchain.agents import create_agent
from langchain.agents.middleware import (
    AgentMiddleware,
    wrap_model_call,
    wrap_tool_call,
)
from langchain.agents.structured_output import (
    StructuredOutputError,
    StructuredOutputValidationError,
    ToolStrategy,
)
from langchain.tools import tool
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage, SystemMessage, ToolMessage
from langsmith import tracing_context
from pydantic import ValidationError

from opencrs.agents.prompts import ASSESSMENT_PROMPT, COLLECTION_PROMPT, SYSTEM_PROMPT
from opencrs.models.assessment import Assessment, EvidenceReference
from opencrs.tools.repository import (
    RepositoryAccessError,
    RepositoryEvidence,
    contains_sensitive_content,
)


class InvestigationError(Exception):
    """An investigation could not produce a verified assessment."""


class CollectionComplete(Exception):
    """Evidence collection has finished."""


class AssessmentBudgetExceeded(Exception):
    """The total model-call budget has been exhausted."""


def _contains_sensitive_value(value: Any) -> bool:
    if isinstance(value, str):
        return contains_sensitive_content(value)
    if isinstance(value, dict):
        return any(_contains_sensitive_value(v) for v in value.values())
    if isinstance(value, list):
        return any(_contains_sensitive_value(v) for v in value)
    return False


def _denial_reason(message: str) -> str:
    return {
        "Path is not allowed": "path_not_allowed",
        "File type is not allowed": "file_type_not_allowed",
        "File is unavailable or access is denied": "file_unavailable",
        "File is not a permitted bounded regular file": "file_not_permitted",
        "File is too large": "file_too_large",
        "Binary or non-UTF-8 files are not allowed": "binary_file",
        "Binary files are not allowed": "binary_file",
        "File may contain credentials or private keys": "sensitive_content",
        "Line range must contain between 1 and 100 lines": "invalid_line_range",
        "Search query must be 1 to 128 characters on one line": "invalid_search",
        "Could not safely list repository": "listing_unavailable",
    }.get(message, "access_denied")


def _result_count(name: str, content: str) -> int:
    lines = content.splitlines()
    if name == "list_files":
        return max(0, len(lines) - 1)
    if name == "search_code":
        return sum(
            not (line.startswith("[Search complete;") or line == "[Search truncated]")
            for line in lines
        )
    if name == "read_file":
        if content == "No lines in the requested range.":
            return 0
        return sum(line != "[Read truncated]" for line in lines)
    return 0


def _insufficient_assessment(reference: str, uncertainty: str) -> Assessment:
    return Assessment(
        finding_reference=reference,
        applicability="inconclusive",
        confidence="low",
        summary="No verifiable repository evidence was collected.",
        evidence=[],
        recommended_remediation="Review the finding and repository manually.",
        remaining_uncertainties=[uncertainty],
    )


def investigate_finding(
    reference: str,
    finding: dict[str, Any],
    repository: RepositoryEvidence,
    model: BaseChatModel,
    *,
    max_iterations: int,
    max_tool_calls: int,
    debug: Callable[[str], None] | None = None,
) -> Assessment:
    """Investigate one finding and verify the resulting evidence citations."""
    safe_reference = reference if re.fullmatch(r"run:\d+/result:\d+", reference) else "<redacted>"

    def log(message: str) -> None:
        if debug is not None:
            debug(f"[investigate] finding={safe_reference} {message}")

    rule_id = finding.get("ruleId")
    if isinstance(rule_id, str) and re.fullmatch(
        r"(?:CVE-[0-9]{4}-[0-9]{4,8}|GHSA-[23456789cfghjmpqrvwx]{4}"
        r"(?:-[23456789cfghjmpqrvwx]{4}){2})",
        rule_id,
        re.IGNORECASE,
    ):
        log(f"rule_id={rule_id}")
    log(f"start remaining_iterations={max_iterations} remaining_tool_calls={max_tool_calls}")
    if max_iterations < 1 or max_tool_calls < 1:
        log("termination=invalid_input")
        raise InvestigationError("Investigation budgets must be positive")
    payload = json.dumps({"finding_reference": reference, "finding": finding}, ensure_ascii=True)
    if len(payload) > 16_000 or _contains_sensitive_value(finding):
        log("termination=invalid_input")
        raise InvestigationError("Finding is too large or may contain credentials")

    @tool
    def list_files() -> str:
        """List permitted repository files; the listing can be truncated."""
        try:
            return repository.list_files()
        except RepositoryAccessError as exc:
            return f"Repository access denied: {exc}"

    @tool
    def read_file(path: str, start_line: int, end_line: int) -> str:
        """Read up to 100 lines; path is relative and must not include a :line suffix."""
        try:
            return repository.read_file(path, start_line, end_line)
        except RepositoryAccessError as exc:
            return f"Repository access denied: {exc}"

    @tool
    def search_code(query: str) -> str:
        """Search permitted repository text for a literal query."""
        try:
            return repository.search_code(query)
        except RepositoryAccessError as exc:
            return f"Repository access denied: {exc}"

    @tool
    def finish_collection() -> str:
        """Stop collecting when the evidence is sufficient or further work is unhelpful."""
        return "Evidence collection complete."

    calls = 0
    iterations = 0
    in_flight = 0
    phase = "collection"
    collection_limit = max_iterations - max(1, max_iterations // 4)
    collection_done: str | None = None
    collected: list[dict[str, str]] = []
    stagnant: dict[str, int] = {}
    condition = Condition(Lock())
    seen_calls: set[tuple[str, str]] = set()
    seen_requests: set[tuple[str, str]] = set()
    seen_tool_ids: set[str] = set()
    seen_message_ids: set[str] = set()

    def log_model_response(message: AIMessage | None, duration: float) -> None:
        if debug is None:
            return
        finish = "unavailable"
        usage: dict[str, Any] = {}
        invalid_calls = 0
        requested_tools: list[str] = []
        repeated_request = False
        reused_tool_id = False
        reused_message_id = False
        if message is not None:
            if message.id:
                reused_message_id = message.id in seen_message_ids
                seen_message_ids.add(message.id)
            reason = message.response_metadata.get("finish_reason")
            if isinstance(reason, str) and reason in {
                "stop", "tool_calls", "length", "content_filter", "function_call",
            }:
                finish = reason
            raw_usage: object = (
                message.usage_metadata or message.response_metadata.get("token_usage")
            )
            if isinstance(raw_usage, dict):
                usage = raw_usage
            invalid_calls = len(message.invalid_tool_calls)
            for tool_call in message.tool_calls:
                name = tool_call["name"]
                requested_tools.append(
                    name if name in {
                        "list_files", "read_file", "search_code", "finish_collection", "Assessment",
                    }
                    else "unknown"
                )
                if name in {"list_files", "read_file", "search_code"}:
                    request_key = (name, json.dumps(tool_call["args"], sort_keys=True))
                    repeated_request |= request_key in seen_requests
                    seen_requests.add(request_key)
                tool_id = tool_call.get("id")
                if tool_id:
                    reused_tool_id |= tool_id in seen_tool_ids
                    seen_tool_ids.add(tool_id)
        tokens = []
        for key, legacy in (
            ("input_tokens", "prompt_tokens"), ("output_tokens", "completion_tokens"),
            ("total_tokens", "total_tokens"),
        ):
            value = usage.get(key, usage.get(legacy))
            if type(value) is int and 0 <= value <= 1_000_000_000:
                tokens.append(f"{key}={value}")
        with condition:
            remaining_calls = max_tool_calls - calls
        log(
            f"iteration={iterations} duration={duration:.3f}s finish={finish} "
            f"phase={phase} "
            f"requested_tools={','.join(requested_tools) or 'none'} "
            f"repeated_tool_request={str(repeated_request).lower()} "
            f"reused_tool_call_id={str(reused_tool_id).lower()} "
            f"reused_message_id={str(reused_message_id).lower()} "
            f"invalid_tool_calls={invalid_calls} "
            f"remaining_iterations={max_iterations - iterations} "
            f"remaining_tool_calls={remaining_calls}"
            + (" " + " ".join(tokens) if tokens else " token_usage=unavailable")
        )

    @wrap_model_call
    def observe_model(request: Any, handler: Any) -> Any:
        nonlocal iterations
        if phase == "collection":
            if collection_done is not None:
                raise CollectionComplete(collection_done)
            if calls >= max_tool_calls:
                raise CollectionComplete("tool_budget_exhausted")
            if iterations >= collection_limit:
                raise CollectionComplete("collection_budget_exhausted")
            prompt = COLLECTION_PROMPT
            request = request.override(response_format=None)
        else:
            if iterations >= max_iterations:
                raise AssessmentBudgetExceeded()
            prompt = ASSESSMENT_PROMPT
            request = request.override(tools=[])
        request = request.override(system_message=SystemMessage(content=(
            f"{SYSTEM_PROMPT}\n{prompt}\n"
            f"Remaining total model calls including this call: {max_iterations - iterations}. "
            f"Remaining collection model calls including this call: "
            f"{max(0, collection_limit - iterations) if phase == 'collection' else 0}. "
            f"Remaining repository tool calls: {max_tool_calls - calls}."
        )))
        iterations += 1
        started = time.monotonic()
        logged = False
        try:
            response = handler(request)
            message = next((item for item in response.result if isinstance(item, AIMessage)), None)
            log_model_response(message, time.monotonic() - started)
            logged = True
            if phase == "collection" and message is not None:
                requests = message.tool_calls
                if any(item["name"] == "Assessment" for item in requests):
                    raise CollectionComplete("assessment_requested")
                if requests and all(
                    item["name"] in {"list_files", "read_file", "search_code"}
                    and (item["name"], json.dumps(item["args"], sort_keys=True)) in seen_calls
                    for item in requests
                ):
                    raise CollectionComplete("repeated_requests")
            return response
        except StructuredOutputError as exc:
            log_model_response(exc.ai_message, time.monotonic() - started)
            log("structured_validation=failed retry=false")
            logged = True
            raise
        finally:
            if not logged:
                log_model_response(None, time.monotonic() - started)

    @wrap_tool_call
    def limit_tool_calls(request: Any, handler: Any) -> Any:
        nonlocal calls, in_flight, collection_done
        name = request.tool_call.get("name")
        safe_name = (
            name if name in {"list_files", "read_file", "search_code", "finish_collection"}
            else "unknown"
        )
        args = request.tool_call.get("args", {})
        safe_args: list[str] = []
        for key in ("path", "query"):
            if key in args:
                safe_args.append(f"{key}=<redacted>")
        for key in ("start_line", "end_line"):
            value = args.get(key)
            if type(value) is int and 0 <= value <= 10_000_000:
                safe_args.append(f"{key}={value}")
        call_key = (safe_name, json.dumps(args, sort_keys=True))
        with condition:
            repeated = call_key in seen_calls
            details = (
                f"iteration={iterations} tool={safe_name} {' '.join(safe_args)} "
                f"repeated={str(repeated).lower()}"
            )
            tool_id = request.tool_call.get("id") or ""
            if phase != "collection":
                log(f"{details} status=denied reason=assessment_phase result_count=0")
                return ToolMessage(
                    content="Repository tools are unavailable during assessment.",
                    tool_call_id=tool_id, status="error",
                )
            if safe_name == "finish_collection":
                collection_done = "agent_finished"
                log(f"{details} status=success")
                return ToolMessage(content="Evidence collection complete.", tool_call_id=tool_id)
            if repeated:
                log(
                    f"{details} status=duplicate result_count=0 "
                    f"remaining_tool_calls={max_tool_calls - calls}"
                )
                return ToolMessage(
                    content="Repeated request; no new evidence was collected.",
                    tool_call_id=tool_id,
                )
            if calls >= max_tool_calls:
                log(f"{details} status=budget_exhausted result_count=0 remaining_tool_calls=0")
                return ToolMessage(
                    content="Repository tool budget exhausted.", tool_call_id=tool_id, status="error",
                )
            seen_calls.add(call_key)
            calls += 1
            in_flight += 1
            before = repository.evidence_ranges()
        status = "error"
        result_count = 0
        reason = ""
        try:
            response = handler(request)
            if isinstance(response, ToolMessage):
                if response.status == "error":
                    status = "error"
                elif isinstance(response.content, str) and response.content.startswith(
                    "Repository access denied:"
                ):
                    status = "denied"
                    reason = _denial_reason(response.content.removeprefix(
                        "Repository access denied: "
                    ))
                else:
                    status = "success"
                if isinstance(response.content, str):
                    if status == "success":
                        result_count = _result_count(safe_name, response.content)
                    with condition:
                        collected.append({"tool": safe_name, "result": response.content})
                        if status == "success" and safe_name in {"read_file", "search_code"}:
                            if repository.evidence_ranges() == before:
                                stagnant[safe_name] = stagnant.get(safe_name, 0) + 1
                            else:
                                stagnant[safe_name] = 0
                            if stagnant[safe_name] >= 2 and collection_done is None:
                                collection_done = "no_new_evidence"
            else:
                status = "success"
            return response
        finally:
            with condition:
                remaining = max_tool_calls - calls
            try:
                log(
                    f"{details} status={status} result_count={result_count}"
                    + (f" reason={reason}" if reason else "")
                    + f" remaining_tool_calls={remaining}"
                )
            finally:
                with condition:
                    in_flight -= 1
                    condition.notify_all()

    middleware: list[AgentMiddleware[Any, Any, Any]] = [
        observe_model,
        limit_tool_calls,
    ]
    agent = create_agent(
        model=model,
        tools=[list_files, read_file, search_code, finish_collection],
        system_prompt=SYSTEM_PROMPT,
        response_format=ToolStrategy(Assessment, handle_errors=False),
        middleware=middleware,
    )
    termination = "error"
    try:
        with tracing_context(enabled=False):
            if collection_limit:
                try:
                    agent.invoke(
                        {"messages": [{"role": "user", "content": payload}]},
                        config={"recursion_limit": max_iterations * 5 + 10},
                    )
                    collection_reason = "collection_finished"
                except CollectionComplete as exc:
                    collection_reason = str(exc)
            else:
                collection_reason = "collection_budget_exhausted"
            with condition:
                while in_flight:
                    condition.wait()
                tool_results = list(collected)
            phase = "assessment"
            log(
                f"phase=assessment reason={collection_reason} "
                f"remaining_iterations={max_iterations - iterations}"
            )
            final_payload = json.dumps({
                "finding_reference": reference,
                "finding": finding,
                "collected_evidence": tool_results,
                "collection_termination": collection_reason,
            }, ensure_ascii=True)
            result = agent.invoke(
                {"messages": [{"role": "user", "content": final_payload}]},
                config={"recursion_limit": max_iterations * 5 + 10},
            )
        assessment = result.get("structured_response")
        if not isinstance(assessment, Assessment):
            log("structured_validation=failed reason=missing_assessment retry=false")
            raise InvestigationError("Agent did not return a valid structured assessment")
        if assessment.finding_reference != reference:
            log("structured_validation=failed reason=wrong_finding retry=false")
            raise InvestigationError("Assessment references the wrong finding")
        if not repository.evidence_ranges() and assessment.evidence:
            log("structured_validation=failed reason=uncollected_evidence retry=false")
            termination = "insufficient_evidence"
            return _insufficient_assessment(
                reference, "The assessment cited uncollected evidence and could not be accepted."
            )
        for evidence in assessment.evidence:
            if not repository.contains_evidence(evidence.path, evidence.start_line, evidence.end_line):
                log("structured_validation=failed reason=uncollected_evidence retry=false")
                raise InvestigationError("Assessment cites evidence that was not collected")
        termination = "completed"
        return assessment
    except AssessmentBudgetExceeded:
        termination = "assessment_budget_exhausted"
        with condition:
            while in_flight:
                condition.wait()
        ranges = repository.evidence_ranges()
        uncertainties = [
            "The assessment budget was exhausted before a verified assessment was produced."
        ]
        if any(len(path) > 1000 for path, _, _ in ranges):
            uncertainties.append("Some collected evidence paths exceed the assessment limit.")
        return Assessment(
            finding_reference=reference,
            applicability="inconclusive",
            confidence="low",
            summary="Investigation stopped because the assessment budget was exhausted.",
            evidence=[
                EvidenceReference(path=path, start_line=start, end_line=end)
                for path, start, end in ranges if len(path) <= 1000
            ],
            recommended_remediation="Review the finding and collected evidence manually.",
            remaining_uncertainties=uncertainties,
        )
    except StructuredOutputError as exc:
        if isinstance(exc, StructuredOutputValidationError) and not repository.evidence_ranges():
            attempts = [
                call["args"] for call in exc.ai_message.tool_calls if call["name"] == "Assessment"
            ]
            if len(attempts) == 1 and attempts[0].get("finding_reference") == reference:
                try:
                    Assessment.model_validate(attempts[0])
                except ValidationError as validation_error:
                    errors = validation_error.errors(include_input=False)
                    if (
                        len(errors) == 1
                        and errors[0]["type"] == "value_error"
                        and str(errors[0].get("ctx", {}).get("error"))
                        == "A conclusion requires repository evidence"
                    ):
                        termination = "insufficient_evidence"
                        return _insufficient_assessment(
                            reference, "A conclusion requires collected repository evidence."
                        )
        termination = "structured_output_error"
        raise
    except InvestigationError:
        termination = "invalid_assessment"
        raise
    finally:
        log(
            f"termination={termination} remaining_iterations={max_iterations - iterations} "
            f"remaining_tool_calls={max_tool_calls - calls}"
        )
