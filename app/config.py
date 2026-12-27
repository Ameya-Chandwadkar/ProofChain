"""Runtime configuration. Values come from environment variables or the local .env file.

`python -m app.cli init` writes a .env with random secrets; see .env.example for the keys.
"""

from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class Settings(BaseSettings):
    """All secrets stay in .env or the environment, never in source code."""

    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env",
        env_prefix="PROOFCHAIN_",
        extra="ignore",
        hide_input_in_errors=True,
    )

    # Least-privilege account used by the web app and read-only CLI commands.
    database_url: str
    # Schema owner, used only to run migrations and to grant the account above its rights.
    owner_database_url: str
    # Secret for sealing the audit trail. It must never be stored in the database.
    audit_key: SecretStr = Field(min_length=32)
    # Host headers the web app answers to (blocks DNS-rebinding against the local server).
    allowed_hosts: list[str] = ["127.0.0.1", "localhost"]


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
