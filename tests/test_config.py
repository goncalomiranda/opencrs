"""Tests for OpenCRS configuration."""

import os
from unittest import mock

import pytest

from opencrs.config import LLMConfig


class TestLLMConfig:
    """Tests for LLMConfig."""

    @mock.patch("opencrs.config.load_dotenv")
    def test_from_env_with_valid_config(self, mock_load_dotenv: mock.Mock) -> None:
        """Test loading config from environment with valid values."""
        with mock.patch.dict(
            os.environ,
            {
                "NVIDIA_API_KEY": "test-key-12345",
                "LLM_BASE_URL": "https://test.example.com/v1",
                "LLM_MODEL": "test-model",
            },
            clear=True,
        ):
            config = LLMConfig.from_env()
            assert config.api_key == "test-key-12345"
            assert config.base_url == "https://test.example.com/v1"
            assert config.model == "test-model"
            mock_load_dotenv.assert_called_once()

    @mock.patch("opencrs.config.load_dotenv")
    def test_from_env_with_defaults(self, mock_load_dotenv: mock.Mock) -> None:
        """Test loading config uses defaults when env vars not set."""
        with mock.patch.dict(
            os.environ,
            {"NVIDIA_API_KEY": "test-key"},
            clear=True,
        ):
            config = LLMConfig.from_env()
            assert config.api_key == "test-key"
            assert config.base_url == "https://integrate.api.nvidia.com/v1"
            assert config.model == "nvidia/nemotron-3.5-lightning-30b-a3b"
            mock_load_dotenv.assert_called_once()

    @mock.patch("opencrs.config.load_dotenv")
    def test_from_env_missing_api_key(self, mock_load_dotenv: mock.Mock) -> None:
        """Test that missing API key raises ValueError."""
        with mock.patch.dict(os.environ, {}, clear=True):
            with pytest.raises(ValueError, match="NVIDIA_API_KEY"):
                LLMConfig.from_env()
            mock_load_dotenv.assert_called_once()

    @mock.patch("opencrs.config.load_dotenv")
    def test_from_env_empty_api_key(self, mock_load_dotenv: mock.Mock) -> None:
        """Test that empty API key raises ValueError."""
        with mock.patch.dict(os.environ, {"NVIDIA_API_KEY": ""}, clear=True):
            with pytest.raises(ValueError, match="NVIDIA_API_KEY"):
                LLMConfig.from_env()
            mock_load_dotenv.assert_called_once()

    @mock.patch("opencrs.config.load_dotenv")
    def test_from_env_whitespace_api_key(self, mock_load_dotenv: mock.Mock) -> None:
        """Test that whitespace-only API key raises ValueError."""
        with mock.patch.dict(os.environ, {"NVIDIA_API_KEY": "   "}, clear=True):
            with pytest.raises(ValueError, match="NVIDIA_API_KEY"):
                LLMConfig.from_env()
            mock_load_dotenv.assert_called_once()
