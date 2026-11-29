"""Typed runtime and policy configuration loaded from the environment."""

from enum import StrEnum
from functools import lru_cache

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class PolicyAction(StrEnum):
    """Choose whether a configured policy condition warns or blocks."""

    WARN = "warn"
    BLOCK = "block"


class Settings(BaseSettings):
    """Load validated RiskOutpost settings from RISKOUTPOST_-prefixed variables."""

    model_config = SettingsConfigDict(
        env_prefix="RISKOUTPOST_",
        case_sensitive=False,
        env_file=".env",
        env_file_encoding="utf-8",
        extra="forbid",
    )

    provider_timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    cache_ttl_seconds: int = Field(default=3600, ge=0, le=86400)
    epss_threshold: float = Field(default=0.1, ge=0, le=1)
    strict_unknown_evidence: bool = False
    major_version_policy: PolicyAction = PolicyAction.WARN
    test_failure_policy: PolicyAction = PolicyAction.BLOCK
    test_timeout_seconds: int = Field(default=600, gt=0, le=3600)
    nvd_api_key: SecretStr | None = None
    github_token: SecretStr | None = None
    gemini_api_key: SecretStr | None = None
    gemini_model: str = Field(default="gemini-3.5-flash-lite", min_length=1, max_length=128)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide settings loaded from the environment."""
    return Settings()
