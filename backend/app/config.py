from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    database_url: str = "sqlite:///./securelens.db"
    frontend_origin: str = "http://localhost:5173"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-3.8-flash"
    max_upload_mb: int = Field(default=20, ge=1, le=100)

    @field_validator("frontend_origin")
    @classmethod
    def validate_frontend_origin(cls, value: str) -> str:
        value = value.strip().rstrip("/")
        if not value.startswith(("http://", "https://")):
            raise ValueError("FRONTEND_ORIGIN must be an http:// or https:// origin")
        if any(char in value for char in "\r\n, "):
            raise ValueError("FRONTEND_ORIGIN must contain exactly one origin")
        return value

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
