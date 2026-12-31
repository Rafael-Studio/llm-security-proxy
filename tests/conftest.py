"""Shared test setup."""

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Keep tests away from the developer's real .env, provider, and audit log."""
    for name in (
        "LLM_PROVIDER",
        "LLM_BASE_URL",
        "LLM_API_KEY",
        "LLM_TIMEOUT_SECONDS",
        "MAX_REQUEST_BYTES",
        "MAX_PROMPT_CHARS",
        "MAX_RESPONSE_BYTES",
        "INJECTION_BLOCK_THRESHOLD",
        "AUDIT_LOG_PATH",
    ):
        monkeypatch.delenv(name, raising=False)
    # .env and logs/ are relative paths, so both now resolve to an empty folder.
    monkeypatch.chdir(tmp_path)
