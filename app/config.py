"""Runtime configuration. Values come from environment variables or the local .env file."""

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class Settings(BaseSettings):
    """All secrets stay in .env or the environment, never in source code.

    PROOFCHAIN_DATABASE_URL example:
        mysql+pymysql://proofchain:<password>@127.0.0.1:3307/proofchain
    """

    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env",
        env_prefix="PROOFCHAIN_",
        extra="ignore",
    )

    database_url: str


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
