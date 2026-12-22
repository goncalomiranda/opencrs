"""Tests for OpenCRS LLM client."""

from unittest import mock

import pytest

from opencrs.config import LLMConfig
from opencrs.llm import LLMClient, create_chat_model


class TestLLMClient:
    """Tests for LLMClient."""

    @pytest.fixture
    def config(self) -> LLMConfig:
        """Fixture for LLM config."""
        return LLMConfig(
            api_key="test-key",
            base_url="https://test.example.com/v1",
            model="test-model",
        )

    @pytest.fixture
    def client(self, config: LLMConfig) -> LLMClient:
        """Fixture for LLM client."""
        return LLMClient(config)

    def test_client_initialization(self, client: LLMClient, config: LLMConfig) -> None:
        """Test LLMClient initialization."""
        assert client.config == config
        assert client.client is not None

    @mock.patch("opencrs.llm.ChatOpenAI")
    def test_agent_model_reuses_provider_config(self, model: mock.Mock, config: LLMConfig) -> None:
        create_chat_model(config, timeout=7, max_tokens=123)
        kwargs = model.call_args.kwargs
        assert kwargs["model"] == config.model
        assert kwargs["base_url"] == config.base_url
        assert kwargs["api_key"].get_secret_value() == config.api_key
        assert kwargs["timeout"] == 7
        assert kwargs["max_completion_tokens"] == 123
        assert kwargs["max_retries"] == 0

    @mock.patch("opencrs.llm.OpenAI")
    def test_test_connectivity_success(self, mock_openai: mock.Mock) -> None:
        """Test successful connectivity test."""
        config = LLMConfig(api_key="test-key")
        
        # Mock the API response
        mock_response = mock.Mock()
        mock_response.choices = [mock.Mock()]
        mock_response.choices[0].message.content = "OK"
        
        mock_client_instance = mock.Mock()
        mock_client_instance.chat.completions.create.return_value = mock_response
        mock_openai.return_value = mock_client_instance
        
        client = LLMClient(config)
        result = client.test_connectivity()
        
        assert result == "OK"
        mock_client_instance.chat.completions.create.assert_called_once()

    @mock.patch("opencrs.llm.OpenAI")
    def test_test_connectivity_custom_prompt(self, mock_openai: mock.Mock) -> None:
        """Test connectivity test with custom prompt."""
        config = LLMConfig(api_key="test-key")
        
        # Mock the API response
        mock_response = mock.Mock()
        mock_response.choices = [mock.Mock()]
        mock_response.choices[0].message.content = "Custom response"
        
        mock_client_instance = mock.Mock()
        mock_client_instance.chat.completions.create.return_value = mock_response
        mock_openai.return_value = mock_client_instance
        
        client = LLMClient(config)
        result = client.test_connectivity("Custom prompt")
        
        assert result == "Custom response"
        call_args = mock_client_instance.chat.completions.create.call_args
        assert call_args.kwargs["messages"][0]["content"] == "Custom prompt"

    @mock.patch("opencrs.llm.OpenAI")
    def test_test_connectivity_failure(self, mock_openai: mock.Mock) -> None:
        """Test connectivity test failure handling."""
        config = LLMConfig(api_key="test-key")
        
        # Mock API failure
        mock_client_instance = mock.Mock()
        mock_client_instance.chat.completions.create.side_effect = Exception(
            "API Error"
        )
        mock_openai.return_value = mock_client_instance
        
        client = LLMClient(config)
        
        with pytest.raises(RuntimeError, match="LLM connectivity test failed"):
            client.test_connectivity()
