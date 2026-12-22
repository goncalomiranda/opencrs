"""LLM connectivity module for OpenCRS using OpenAI-compatible SDK."""

from typing import Optional

from langchain_openai import ChatOpenAI
from openai import OpenAI
from pydantic import SecretStr

from opencrs.config import LLMConfig


def create_chat_model(config: LLMConfig, *, timeout: float, max_tokens: int) -> ChatOpenAI:
    """Create a tool-capable chat model using the existing provider configuration."""
    return ChatOpenAI(
        model=config.model,
        api_key=SecretStr(config.api_key),
        base_url=config.base_url,
        timeout=timeout,
        max_completion_tokens=max_tokens,
        max_retries=0,
    )


class LLMClient:
    """Client for communicating with LLM via OpenAI-compatible API."""

    def __init__(self, config: LLMConfig) -> None:
        """Initialize LLM client.
        
        Args:
            config: LLM configuration.
        """
        self.config = config
        self.client = OpenAI(
            api_key=config.api_key,
            base_url=config.base_url,
        )

    def test_connectivity(self, prompt: str = "Say 'OK'") -> Optional[str]:
        """Test connectivity to the LLM API.
        
        Args:
            prompt: Prompt to send to the LLM.
            
        Returns:
            Response from the LLM, or None if request fails.
        """
        try:
            response = self.client.chat.completions.create(
                model=self.config.model,
                messages=[{"role": "user", "content": prompt}],
                max_tokens=50,
            )
            return response.choices[0].message.content
        except Exception as e:
            raise RuntimeError(f"LLM connectivity test failed: {str(e)}")

    def close(self) -> None:
        """Close the LLM client."""
        pass
