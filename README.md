# OpenCRS

An open-source AI-powered application security assessment CLI.

## Overview

OpenCRS is a modular, provider-agnostic security assessment framework that leverages LLMs to help identify and analyze potential security vulnerabilities in applications.

**Current Status:** Early-stage bootstrap (v0.1.0) — LLM connectivity and dependency scanning.

## Features

- 🔧 **Minimal Bootstrap**: Project initialization with LLM connectivity
- 🤖 **LLM Integration**: OpenAI-compatible SDK support (NVIDIA NIM)
- ⚙️ **Configuration Management**: Environment-based configuration with Pydantic
- 🩺 **Doctor Command**: Verify configuration and LLM connectivity
- 🔍 **Dependency Scanning**: Scan local repositories with OSV-Scanner v2
- 🧭 **Investigation**: Investigate SARIF findings with bounded, read-only tools
- 🧪 **Testable**: Comprehensive unit tests with mocked LLM API

## Installation

### Prerequisites

- Python 3.12+
- [uv](https://github.com/astral-sh/uv) (fast Python package installer)
- [OSV-Scanner v2](https://google.github.io/osv-scanner/installation/) installed and available on `PATH`

### Setup

1. Clone the repository:
   ```bash
   git clone https://github.com/yourusername/opencrs.git
   cd opencrs
   ```

2. Create a `.env` file from the example:
   ```bash
   cp .env.example .env
   ```

3. For LLM connectivity and the doctor command, add your NVIDIA API key to `.env` (not needed for scanning):
   ```bash
   NVIDIA_API_KEY=your_nvidia_api_key_here
   ```

4. Install dependencies:
   ```bash
   uv sync
   ```

## Usage

### CLI Help

```bash
uv run opencrs --help
```

Output:
```
 Usage: opencrs [OPTIONS] COMMAND [ARGS]...

 OpenCRS: AI-powered application security assessment CLI

╭─ Options ───────────────────────────────────────────────────────────╮
│ --version  -v      Show version and exit.                           │
│ --help     -h      Show this message and exit.                      │
╰─────────────────────────────────────────────────────────────────────╯
╭─ Commands ──────────────────────────────────────────────────────────╮
│ doctor   Check configuration and LLM connectivity.                  │
│ scan     Scan repository dependencies with OSV-Scanner.             │
│ investigate  Investigate SARIF findings with an authorized LLM.     │
╰─────────────────────────────────────────────────────────────────────╯
```

### Doctor Command

The `doctor` command checks your configuration, OSV-Scanner availability on `PATH`, and LLM connectivity:

```bash
uv run opencrs doctor
```

Output (success):
```
🔍 OpenCRS Configuration Doctor
==================================================

1️⃣  Checking environment variables...
   ✓ NVIDIA_API_KEY is set

   Checking OSV-Scanner availability...
   ✓ OSV-Scanner is available

2️⃣  Loading configuration...
   ✓ Configuration loaded successfully

3️⃣  Testing LLM connectivity...
   ✓ LLM responded: OK

==================================================
✓ All 4 checks passed!
```

#### Verbose Output

```bash
uv run opencrs doctor --verbose
```

Shows:
- LLM base URL
- LLM model name
- Detailed connectivity test results

### Scan a repository

```bash
uv run opencrs scan --repo ../document-intelligence-api --output findings.sarif
```

The command recursively scans local dependency files without installing or executing
repository code. It disables transitive dependency resolution and does not run call
analysis. OSV-Scanner normally queries online services for vulnerability information;
the SARIF report may contain dependency and vulnerability details. No LLM API key is
required. The original SARIF 2.1.0 response is validated and saved to the requested
file, overwriting an existing file after a completed scan; the output directory must
already exist. Root-level `findings*.sarif` and `findings*.json` reports are ignored
by Git.

For future workflows, `opencrs.sarif.read_sarif(Path("findings.sarif"))` reads and
validates reports against the bundled SARIF 2.1.0 JSON schema without network access.
Validation checks schema conformance, not all SARIF semantic requirements. The schema
is distributed with its [upstream MIT license](src/opencrs/schemas/LICENSE), from
[microsoft/sarif-python-om](https://github.com/microsoft/sarif-python-om).

Use `--timeout SECONDS` to set the scanner timeout (default: 300 seconds). The
command exits with 0 for a completed scan without findings, 1 for a completed scan
with findings, and 2 for an error, including when no packages were detected. Errors
do not produce a new report. A scan without findings is not a guarantee of security.

### Investigate findings

```bash
uv run opencrs investigate --repo ../document-intelligence-api \
  --input findings.sarif --max-findings 3 --allow-source-sharing
```

`--allow-source-sharing` is required: it authorizes sending selected SARIF finding
metadata, repository paths, and tool-selected source excerpts to the configured LLM
provider. LangSmith tracing is disabled for investigation runs. Review your repository,
report, provider endpoint, and provider's data policies before granting authorization.
The existing NVIDIA API configuration is required, and the model must support tool
calling. Assessments are displayed locally; no files are modified by the agent.

The agent uses `list_files`, `read_file`, and literal `search_code` tools. They are
read-only, confined to the authorized directory, do not follow symlinks, and exclude
hidden files, Git internals, common dependency/build directories, hard-linked files,
binary files, and common credential and private-key names and patterns. These filters
are conservative but cannot recognize every secret; do not authorize sharing a
repository or report containing sensitive data. Tool output and file sizes are
bounded. Findings and repository content are treated as untrusted input, but model
output remains probabilistic and must be reviewed by a human.

`--max-findings` (default 3), `--max-iterations` (model calls, default 8), and
`--max-tool-calls` (default 12) bound each run; the latter two apply per finding.
The single agent reserves one quarter of model calls (rounded down, at least one) for assessment;
with `--max-iterations 1` there is no evidence-collection call. Collection stops at
its budget, when the agent indicates it is finished, on repeated identical requests,
or after two reads or searches of the same kind add no new evidence. The assessment phase
receives the original finding and collected tool results, but cannot use repository
tools. Insufficient evidence must result in an inconclusive assessment.

`--llm-timeout` sets the per-call timeout in seconds (default 60), and `--max-tokens`
sets the maximum generated tokens per model call (default 1024). If the assessment
budget is exhausted, OpenCRS returns a low-confidence inconclusive assessment with
available evidence and continues with the next finding. Invalid assessments and
uncollected evidence references are rejected; if no evidence was collected at all,
an unsupported citation instead produces an inconclusive assessment. Missing evidence
is never proof of absence. There is no code execution, production testing, or
automated remediation.

Listing, searching, and reading use the same file restrictions. A listed or matched
file can still become unreadable if it changes, is removed, or becomes sensitive
afterward; an invalid line range or a path copied with a `:line` suffix can also be
denied. Files are rechecked on every read rather than weakening the restrictions.

Add `--debug` to print per-finding model-call durations, finish reasons and token
usage when provided, tool names, redacted arguments, execution status, denial
categories and result counts, repeated requests and reused response/tool-call IDs,
phase transitions, remaining budgets, structured-output
failures, and termination reasons.
Diagnostics omit prompts, source excerpts, tool argument values, and provider error
details. Repeated calls compare arguments locally; their values are not printed.
Structured-output validation errors are not retried. Debug output is local, but still
contains finding references and execution metadata; review it before sharing.

## Configuration

Configuration is managed via environment variables. Create a `.env` file or set these in your shell:

| Variable | Default | Required | Description |
|----------|---------|----------|-------------|
| `NVIDIA_API_KEY` | — | For doctor and investigation | Your NVIDIA API key for NIM authentication |
| `LLM_BASE_URL` | `https://integrate.api.nvidia.com/v1` | No | LLM API endpoint URL |
| `LLM_MODEL` | `nvidia/nemotron-3.5-lightning-30b-a3b` | No | Model identifier to use |

**Security Note:** Never commit `.env` files or print API keys to logs. The CLI never outputs secrets.

## Development

### Running Tests

```bash
# Run all tests
uv run pytest

# Run with coverage
uv run pytest --cov=src/opencrs

# Run specific test file
uv run pytest tests/test_config.py

# Run with verbose output
uv run pytest -v
```

### Project Structure

```
opencrs/
├── src/opencrs/           # Main package
│   ├── __init__.py        # Package metadata
│   ├── cli.py             # Typer CLI application
│   ├── config.py          # Pydantic configuration
│   ├── llm.py             # LLM client and connectivity
│   ├── sarif.py           # SARIF reader and schema validation
│   ├── agents/           # Investigation agent and prompts
│   ├── models/           # Structured assessments
│   ├── tools/            # Restricted read-only evidence tools
│   ├── workflows/        # Finding selection and investigation
│   ├── scanners/          # Scanner interface and OSV-Scanner adapter
│   └── schemas/           # SARIF 2.1.0 schema and license
├── tests/                 # Unit tests
│   ├── test_cli.py
│   ├── test_config.py
│   ├── test_llm.py
│   ├── test_sarif.py
│   └── test_scanners.py
├── .env.example           # Environment variables template
├── .gitignore             # Git ignore rules
├── pyproject.toml         # Project metadata and dependencies
└── README.md              # This file
```

### Code Quality

We use:
- **ruff**: Linting and formatting
- **mypy**: Type checking
- **pytest**: Unit testing

Check code quality:
```bash
ruff check src/ tests/
mypy src/
```

## Roadmap

- [x] Vulnerability scanning framework
- [ ] LangGraph workflow orchestration
- [ ] Database layer for storing assessments
- [ ] Web API and dashboard
- [ ] GitHub Actions CI/CD
- [ ] Support for multiple LLM providers

## Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/my-feature`)
3. Write tests for new functionality
4. Submit a pull request

## License

This project is licensed under the MIT License — see [LICENSE](LICENSE) for details.

## Support

- 📖 **Documentation**: Read the code and docstrings
- 🐛 **Issues**: Report bugs on GitHub
- 💬 **Discussions**: Ask questions in GitHub Discussions

## Acknowledgments

Built with:
- [Typer](https://typer.tiangolo.com/) — CLI framework
- [Pydantic](https://docs.pydantic.dev/) — Data validation
- [OpenAI Python SDK](https://github.com/openai/openai-python) — LLM integration
- [pytest](https://pytest.org/) — Testing framework
