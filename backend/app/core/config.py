from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Validated application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = Field(default="AI Agent Security Gateway", min_length=1, max_length=120)
    app_env: Literal["local", "test", "staging", "production"] = "local"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    database_url: SecretStr = SecretStr(
        "postgresql+asyncpg://asg:change-me-local-only@localhost:5432/asg"
    )
    db_pool_size: int = Field(default=5, ge=1, le=50)
    db_max_overflow: int = Field(default=5, ge=0, le=100)
    db_pool_timeout_seconds: int = Field(default=10, ge=1, le=120)
    db_pool_recycle_seconds: int = Field(default=1800, ge=60, le=86400)
    db_connect_timeout_seconds: int = Field(default=5, ge=1, le=60)

    request_id_header: str = Field(default="X-Request-ID", min_length=1, max_length=64)
    correlation_id_header: str = Field(default="X-Correlation-ID", min_length=1, max_length=64)

    @field_validator("request_id_header", "correlation_id_header")
    @classmethod
    def validate_header_name(cls, value: str) -> str:
        if not value.replace("-", "").isalnum():
            raise ValueError("Header names may contain only ASCII letters, digits, and hyphens")
        return value

    @model_validator(mode="after")
    def validate_header_names_are_distinct(self) -> "Settings":
        if self.request_id_header.lower() == self.correlation_id_header.lower():
            raise ValueError("Request ID and correlation ID headers must be different")
        return self

    @property
    def sqlalchemy_database_url(self) -> str:
        return self.database_url.get_secret_value()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
