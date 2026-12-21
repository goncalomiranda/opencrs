"""CLI for OpenCRS using Typer."""

import os
import shutil
import sys
from pathlib import Path
from typing import Optional

import typer
from dotenv import load_dotenv

from opencrs import __version__
from opencrs.config import LLMConfig
from opencrs.llm import LLMClient
from opencrs.scanners.base import ScannerError
from opencrs.scanners.osv import OSVScanner

app = typer.Typer(help="OpenCRS: AI-powered application security assessment CLI")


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
    output: Path = typer.Option(..., "--output", help="Path to save the scanner JSON response."),
    timeout: float = typer.Option(
        300.0, "--timeout", min=0.001, help="Scanner timeout in seconds."
    ),
) -> None:
    """Scan repository dependencies with OSV-Scanner."""
    try:
        result = OSVScanner(timeout=timeout).scan(repo)
        output.write_bytes(result.raw_json)
    except (ScannerError, OSError, ValueError) as exc:
        typer.secho(f"Scan failed: {exc}", fg="red", err=True)
        raise typer.Exit(code=2) from exc

    if result.has_findings:
        typer.echo(f"Scan completed with findings. JSON saved to {output}")
        raise typer.Exit(code=1)
    typer.echo(f"Scan completed without findings. JSON saved to {output}")


if __name__ == "__main__":
    app()
