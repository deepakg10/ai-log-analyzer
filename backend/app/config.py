"""Settings, read from environment variables or a .env file."""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    max_upload_mb: int = 5
    max_lines: int = 100_000
    rate_limit_per_minute: int = 30
    # Host names this server answers to. Stops other websites reaching it by DNS rebinding.
    allowed_hosts: str = "localhost,127.0.0.1"

    # Optional AI summary. Leave ollama_model empty to turn it off.
    ollama_url: str = "http://localhost:11434"
    ollama_model: str = ""
    ollama_timeout_seconds: float = 60

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024

    @property
    def host_list(self) -> list[str]:
        return [h.strip() for h in self.allowed_hosts.split(",") if h.strip()]
