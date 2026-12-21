"""Configuration management for OpenCRS using Pydantic Settings."""

import os

from dotenv import load_dotenv
from pydantic_settings import BaseSettings, SettingsConfigDict


class LLMConfig(BaseSettings):
    """Configuration for LLM connectivity."""

    api_key: str
    base_url: str = "https://integrate.api.nvidia.com/v1"
    model: str = "nvidia/nemotron-3.5-lightning-30b-a3b"

    model_config = SettingsConfigDict(
        env_prefix="NVIDIA_",
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    @classmethod
    def from_env(cls) -> "LLMConfig":
        """Load configuration from environment variables.
        
        Returns:
            LLMConfig: Configuration instance.
            
        Raises:
            ValueError: If NVIDIA_API_KEY is not set.
        """
        load_dotenv()
        
        api_key = os.getenv("NVIDIA_API_KEY", "").strip()
        base_url = os.getenv("LLM_BASE_URL", "https://integrate.api.nvidia.com/v1").strip()
        model = os.getenv("LLM_MODEL", "nvidia/nemotron-3.5-lightning-30b-a3b").strip()
        
        if not api_key:
            raise ValueError("NVIDIA_API_KEY environment variable is required")
        
        return cls(api_key=api_key, base_url=base_url, model=model)
