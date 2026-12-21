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
uv run opencrs scan --repo ../document-intelligence-api --output findings.json
```

The command recursively scans local dependency files without installing or executing
repository code. It disables transitive dependency resolution and does not run call
analysis. OSV-Scanner normally queries online services for vulnerability information;
the JSON report may contain dependency and vulnerability details. No LLM API key is
required. The original JSON response is saved to the requested file, overwriting an
existing file after a completed scan; the output directory must already exist.
Root-level `findings*.json` reports are ignored by Git.

Use `--timeout SECONDS` to set the scanner timeout (default: 300 seconds). The
command exits with 0 for a completed scan without findings, 1 for a completed scan
with findings, and 2 for an error, including when no packages were detected. Errors
do not produce a new report. A scan without findings is not a guarantee of security.

## Configuration

Configuration is managed via environment variables. Create a `.env` file or set these in your shell:

| Variable | Default | Required | Description |
|----------|---------|----------|-------------|
| `NVIDIA_API_KEY` | — | For doctor | Your NVIDIA API key for NIM authentication |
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
│   └── scanners/          # Scanner interface and OSV-Scanner adapter
├── tests/                 # Unit tests
│   ├── test_cli.py
│   ├── test_config.py
│   ├── test_llm.py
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
