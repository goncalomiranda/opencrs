"""CLI for OpenCRS using Typer."""

import math
import os
import shutil
import sys
from pathlib import Path
from typing import Optional

import typer
from dotenv import load_dotenv
from langchain.agents.structured_output import StructuredOutputError
from openai import APIError
from pydantic import ValidationError

from opencrs import __version__
from opencrs.agents.investigator import InvestigationError
from opencrs.config import LLMConfig
from opencrs.llm import LLMClient, create_chat_model
from opencrs.sarif import SarifError, read_sarif
from opencrs.scanners.base import ScannerError
from opencrs.scanners.osv import OSVScanner
from opencrs.tools.repository import RepositoryAccessError
from opencrs.workflows.investigation import findings, investigate_findings

app = typer.Typer(help="OpenCRS: AI-powered application security assessment CLI")


def _safe_terminal(text: str) -> str:
    return "".join(char if char.isprintable() else " " for char in text)


@app.callback(invoke_without_command=True)
def version_callback(
    version: bool = typer.Option(
        None,
        "--version",
        "-v",
        help="Show version and exit.",
    ),
) -> None:
    """Handle version flag."""
    if version:
        typer.echo(f"opencrs {__version__}")
        raise typer.Exit()


@app.command()
def doctor(verbose: bool = typer.Option(False, "--verbose", "-v", help="Verbose output")) -> None:
    """Check configuration and LLM connectivity.
    
    This command verifies that:
    1. Required environment variables are set
    2. LLM API is reachable and responding
    
    Args:
        verbose: Enable verbose output.
    """
    # Load .env file first
    load_dotenv()
    
    checks_passed = 0
    checks_failed = 0
    
    typer.echo("🔍 OpenCRS Configuration Doctor")
    typer.echo("=" * 50)
    
    # Check 1: Environment variables
    typer.echo("\n1️⃣  Checking environment variables...")
    api_key_set = bool(os.getenv("NVIDIA_API_KEY"))
    if api_key_set:
        typer.echo("   ✓ NVIDIA_API_KEY is set")
        checks_passed += 1
    else:
        typer.secho("   ✗ NVIDIA_API_KEY is not set", fg="red")
        checks_failed += 1
    
    base_url = os.getenv("LLM_BASE_URL", "https://integrate.api.nvidia.com/v1")
    model = os.getenv("LLM_MODEL", "nvidia/nemotron-3.5-lightning-30b-a3b")
    
    if verbose:
        typer.echo(f"   - LLM_BASE_URL: {base_url}")
        typer.echo(f"   - LLM_MODEL: {model}")

    typer.echo("\n   Checking OSV-Scanner availability...")
    if shutil.which("osv-scanner"):
        typer.echo("   ✓ OSV-Scanner is available")
        checks_passed += 1
    else:
        typer.secho("   ✗ OSV-Scanner not found on PATH", fg="red")
        checks_failed += 1
    
    # Check 2: Configuration loading
    typer.echo("\n2️⃣  Loading configuration...")
    try:
        config = LLMConfig.from_env()
        typer.echo("   ✓ Configuration loaded successfully")
        checks_passed += 1
    except ValueError as e:
        typer.secho(f"   ✗ Configuration error: {str(e)}", fg="red")
        checks_failed += 1
        typer.echo("\n" + "=" * 50)
        typer.secho(
            f"✗ Configuration failed",
            fg="red",
        )
        raise typer.Exit(code=1)
    
    # Check 3: LLM connectivity
    typer.echo("\n3️⃣  Testing LLM connectivity...")
    try:
        client = LLMClient(config)
        response = client.test_connectivity()
        typer.echo(f"   ✓ LLM responded: {response}")
        checks_passed += 1
    except Exception as e:
        typer.secho(f"   ✗ LLM connectivity failed: {str(e)}", fg="red")
        checks_failed += 1
    
    # Summary
    typer.echo("\n" + "=" * 50)
    if checks_failed == 0:
        typer.secho(
            f"✓ All {checks_passed} checks passed!",
            fg="green",
        )
        raise typer.Exit(code=0)
    else:
        typer.secho(
            f"✗ {checks_failed} check(s) failed, {checks_passed} passed",
            fg="red",
        )
        raise typer.Exit(code=1)


@app.command()
def scan(
    repo: Path = typer.Option(..., "--repo", help="Local repository directory to scan."),
    output: Path = typer.Option(..., "--output", help="Path to save the scanner SARIF report."),
    timeout: float = typer.Option(
        300.0, "--timeout", min=0.001, help="Scanner timeout in seconds."
    ),
) -> None:
    """Scan repository dependencies with OSV-Scanner."""
    try:
        result = OSVScanner(timeout=timeout).scan(repo)
        output.write_bytes(result.raw_sarif)
    except (ScannerError, OSError, ValueError) as exc:
        typer.secho(f"Scan failed: {exc}", fg="red", err=True)
        raise typer.Exit(code=2) from exc

    if result.has_findings:
        typer.echo(f"Scan completed with findings. SARIF saved to {output}")
        raise typer.Exit(code=1)
    typer.echo(f"Scan completed without findings. SARIF saved to {output}")


@app.command()
def investigate(
    repo: Path = typer.Option(..., "--repo", help="Authorized repository directory."),
    input_path: Path = typer.Option(..., "--input", help="SARIF 2.1.0 report to investigate."),
    max_findings: int = typer.Option(3, "--max-findings", min=1),
    max_iterations: int = typer.Option(8, "--max-iterations", min=1),
    max_tool_calls: int = typer.Option(12, "--max-tool-calls", min=1),
    llm_timeout: float = typer.Option(60.0, "--llm-timeout", min=0.001),
    max_tokens: int = typer.Option(1024, "--max-tokens", min=1),
    debug: bool = typer.Option(False, "--debug", help="Show sanitized investigation diagnostics."),
    allow_source_sharing: bool = typer.Option(
        False, "--allow-source-sharing",
        help="Authorize sending selected finding and repository content to the configured LLM.",
    ),
) -> None:
    """Investigate SARIF findings using an authorized external LLM."""
    if not allow_source_sharing:
        typer.secho(
            "Investigation requires --allow-source-sharing to send data to the LLM.",
            fg="red", err=True,
        )
        raise typer.Exit(code=2)
    if not math.isfinite(llm_timeout):
        typer.secho("LLM timeout must be finite", fg="red", err=True)
        raise typer.Exit(code=2)
    try:
        report = read_sarif(input_path)
        selected = list(findings(report, max_findings))
        if not selected:
            typer.echo("No SARIF findings to investigate.")
            return
        config = LLMConfig.from_env()
        model = create_chat_model(config, timeout=llm_timeout, max_tokens=max_tokens)
        for assessment in investigate_findings(
            selected, repo, model, allow_source_sharing=allow_source_sharing,
            max_iterations=max_iterations, max_tool_calls=max_tool_calls,
            debug=(lambda message: typer.echo(message, err=True)) if debug else None,
        ):
            typer.echo(
                f"\n{_safe_terminal(assessment.finding_reference)}: {assessment.applicability}"
            )
            typer.echo(f"Confidence: {assessment.confidence}")
            typer.echo(f"Summary: {_safe_terminal(assessment.summary)}")
            typer.echo("Evidence:")
            if not assessment.evidence:
                typer.echo("  None collected.")
            for evidence in assessment.evidence:
                typer.echo(
                    f"  {_safe_terminal(evidence.path)}:{evidence.start_line}-{evidence.end_line}"
                )
            typer.echo(
                f"Recommended remediation: {_safe_terminal(assessment.recommended_remediation)}"
            )
            for uncertainty in assessment.remaining_uncertainties:
                typer.echo(f"Uncertainty: {_safe_terminal(uncertainty)}")
    except (ValidationError, StructuredOutputError) as exc:
        typer.secho("Investigation failed: invalid structured assessment", fg="red", err=True)
        raise typer.Exit(code=2) from exc
    except (OSError, SarifError, RepositoryAccessError, InvestigationError) as exc:
        typer.secho(f"Investigation failed: {exc}", fg="red", err=True)
        raise typer.Exit(code=2) from exc
    except ValueError as exc:
        typer.secho("Investigation failed: invalid configuration or input", fg="red", err=True)
        raise typer.Exit(code=2) from exc
    except APIError as exc:
        typer.secho(
            f"Investigation failed: LLM provider error ({type(exc).__name__})",
            fg="red", err=True,
        )
        raise typer.Exit(code=2) from exc


if __name__ == "__main__":
    app()
