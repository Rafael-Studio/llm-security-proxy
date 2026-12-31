"""Application settings, loaded from environment variables or a local .env file."""

from typing import Literal, Self

from pydantic import Field, HttpUrl, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Hosts on this machine, where unencrypted HTTP never crosses a network.
# host.docker.internal is how a container reaches the machine it runs on.
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "[::1]", "host.docker.internal"}


class Settings(BaseSettings):
    """Runtime configuration.

    Keeping configuration out of the code keeps secrets out of git. An invalid
    value stops the app at startup, so it never runs with a policy nobody chose.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_ignore_empty=True,
        extra="ignore",
        # Validation errors normally print the bad value, which could be a secret.
        hide_input_in_errors=True,
    )

    llm_provider: Literal["mock", "openai_compat"] = "mock"
    llm_base_url: HttpUrl | None = None
    # SecretStr prints as "**********", so logging the settings is harmless.
    llm_api_key: SecretStr | None = None
    llm_timeout_seconds: float = Field(default=30, gt=0, le=300)
    # Every size limit has an upper bound, so no setting can disable it.
    max_request_bytes: int = Field(default=1_000_000, ge=1_000, le=10_000_000)
    max_prompt_chars: int = Field(default=100_000, ge=1, le=1_000_000)
    max_response_bytes: int = Field(default=1_000_000, ge=1_000, le=10_000_000)
    # Capped at the weight of one strong rule, so no setting can disable the guard.
    injection_block_threshold: int = Field(default=5, ge=1, le=5)
    # A file path, or "stdout".
    audit_log_path: str = "logs/audit.jsonl"

    @field_validator("llm_base_url")
    @classmethod
    def require_safe_base_url(cls, url: HttpUrl | None) -> HttpUrl | None:
        """Refuse URLs that would expose the API key or the prompts."""
        if url is None:
            return None
        if url.scheme != "https" and url.host not in _LOCAL_HOSTS:
            raise ValueError("must use https unless the host is this machine")
        if url.username or url.password or url.query or url.fragment:
            # URLs are often logged, so credentials do not belong in them.
            raise ValueError("must not contain credentials, a query, or a fragment")
        return url

    @field_validator("llm_api_key")
    @classmethod
    def require_header_safe_key(cls, key: SecretStr | None) -> SecretStr | None:
        """Refuse characters that would break, or inject into, an HTTP header."""
        if key and not all("!" <= char <= "~" for char in key.get_secret_value()):
            raise ValueError("must contain only printable ASCII without spaces")
        return key

    @model_validator(mode="after")
    def require_base_url_for_remote_provider(self) -> Self:
        """Never guess where prompts should be sent."""
        if self.llm_provider == "openai_compat" and self.llm_base_url is None:
            raise ValueError("LLM_BASE_URL is required when LLM_PROVIDER=openai_compat")
        return self
