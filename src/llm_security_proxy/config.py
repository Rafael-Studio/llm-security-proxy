"""Application settings, loaded from environment variables or a local .env file."""

from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration.

    Keeping configuration out of the code keeps secrets out of git. An invalid
    value stops the app at startup, so it never runs with a policy nobody chose.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        extra="ignore",
        # Validation errors normally print the bad value, which could be a secret.
        hide_input_in_errors=True,
    )

    llm_provider: Literal["mock"] = "mock"
