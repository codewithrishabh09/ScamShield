from functools import lru_cache

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "ScamShield"
    app_env: str = "development"
    debug: bool = True

    @field_validator("debug", mode="before")
    @classmethod
    def parse_debug(cls, value: object) -> object:
        """Accept common deployment labels without enabling debug mode."""
        if isinstance(value, str):
            normalized = value.strip().lower()
            if normalized in {"development", "dev", "debug"}:
                return True
            if normalized in {"production", "prod", "release"}:
                return False
        return value

    database_url: str = (
        "postgresql+asyncpg://"
        "scamshield:scamshield@localhost:5432/scamshield"
    )

    redis_url: str = "redis://localhost:6379/0"

    jwt_secret_key: str = "change-this-in-development"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 30

    # Rate limiting: max requests allowed per client within the window
    rate_limit_requests: int = 60
    rate_limit_window_seconds: int = 60

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
