"""Tests for OpenCRS CLI."""

import os
from unittest import mock

from typer.testing import CliRunner

from opencrs.cli import app

runner = CliRunner()


class TestCLI:
    """Tests for OpenCRS CLI."""

    def test_help(self) -> None:
        """Test CLI help output."""
        result = runner.invoke(app, ["--help"])
        assert result.exit_code == 0
        assert "OpenCRS" in result.stdout

    def test_version(self) -> None:
        """Test CLI version output."""
        result = runner.invoke(app, ["--version"])
        assert result.exit_code == 0
        assert "opencrs" in result.stdout

    @mock.patch("opencrs.cli.LLMClient")
    @mock.patch("opencrs.cli.LLMConfig")
    @mock.patch("opencrs.cli.shutil.which", return_value="/usr/bin/osv-scanner")
    def test_doctor_success(
        self, mock_which: mock.Mock, mock_config: mock.Mock, mock_client: mock.Mock
    ) -> None:
        """Test doctor command success."""
        # Mock config loading
        mock_config_instance = mock.Mock()
        mock_config.from_env.return_value = mock_config_instance
        
        # Mock LLM connectivity
        mock_client_instance = mock.Mock()
        mock_client_instance.test_connectivity.return_value = "OK"
        mock_client.return_value = mock_client_instance
        
        with mock.patch.dict(
            os.environ,
            {"NVIDIA_API_KEY": "test-key"},
        ):
            result = runner.invoke(app, ["doctor"])
        
        assert result.exit_code == 0
        assert "✓" in result.stdout
        mock_which.assert_called_once_with("osv-scanner")

    @mock.patch("opencrs.cli.LLMConfig")
    def test_doctor_missing_api_key(self, mock_config: mock.Mock) -> None:
        """Test doctor command with missing API key."""
        mock_config.from_env.side_effect = ValueError("NVIDIA_API_KEY is required")
        
        with mock.patch.dict(os.environ, {}, clear=True):
            result = runner.invoke(app, ["doctor"])
        
        assert result.exit_code == 1
        assert "✗" in result.stdout

    @mock.patch("opencrs.cli.LLMClient")
    @mock.patch("opencrs.cli.LLMConfig")
    def test_doctor_llm_connectivity_failure(
        self, mock_config: mock.Mock, mock_client: mock.Mock
    ) -> None:
        """Test doctor command with LLM connectivity failure."""
        # Mock config loading
        mock_config_instance = mock.Mock()
        mock_config.from_env.return_value = mock_config_instance
        
        # Mock LLM connectivity failure
        mock_client_instance = mock.Mock()
        mock_client_instance.test_connectivity.side_effect = RuntimeError(
            "Connection failed"
        )
        mock_client.return_value = mock_client_instance
        
        with mock.patch.dict(
            os.environ,
            {"NVIDIA_API_KEY": "test-key"},
        ):
            result = runner.invoke(app, ["doctor"])
        
        assert result.exit_code == 1
        assert "✗" in result.stdout

    @mock.patch("opencrs.cli.LLMClient")
    @mock.patch("opencrs.cli.LLMConfig")
    @mock.patch("opencrs.cli.shutil.which", return_value="/usr/bin/osv-scanner")
    def test_doctor_verbose(
        self, mock_which: mock.Mock, mock_config: mock.Mock, mock_client: mock.Mock
    ) -> None:
        """Test doctor command with verbose flag."""
        # Mock config loading
        mock_config_instance = mock.Mock()
        mock_config.from_env.return_value = mock_config_instance
        
        # Mock LLM connectivity
        mock_client_instance = mock.Mock()
        mock_client_instance.test_connectivity.return_value = "OK"
        mock_client.return_value = mock_client_instance
        
        with mock.patch.dict(
            os.environ,
            {"NVIDIA_API_KEY": "test-key"},
        ):
            result = runner.invoke(app, ["doctor", "--verbose"])
        
        assert result.exit_code == 0
        assert "LLM_BASE_URL" in result.stdout or "✓" in result.stdout

    @mock.patch("opencrs.cli.LLMClient")
    @mock.patch("opencrs.cli.LLMConfig")
    @mock.patch("opencrs.cli.shutil.which", return_value=None)
    def test_doctor_missing_scanner(
        self, mock_which: mock.Mock, mock_config: mock.Mock, mock_client: mock.Mock
    ) -> None:
        mock_client.return_value.test_connectivity.return_value = "OK"
        with mock.patch.dict(os.environ, {"NVIDIA_API_KEY": "test-key"}):
            result = runner.invoke(app, ["doctor"])
        assert result.exit_code == 1
        assert "OSV-Scanner not found" in result.stdout
        assert "LLM responded" in result.stdout
