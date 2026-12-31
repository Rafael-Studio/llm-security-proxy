"""Tests for the core proxy: routing, validation, request IDs, and failure mode."""

import json
import logging
from typing import Any
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from llm_security_proxy.clients.base import BaseLLMClient
from llm_security_proxy.clients.mock import MockLLMClient
from llm_security_proxy.config import Settings
from llm_security_proxy.main import create_app
from llm_security_proxy.schemas import ChatCompletionRequest, ChatCompletionResponse

URL = "/v1/chat/completions"


class SpyLLMClient(MockLLMClient):
    """Records every request that reaches the upstream."""

    def __init__(self) -> None:
        self.requests: list[ChatCompletionRequest] = []

    async def complete(self, request: ChatCompletionRequest) -> ChatCompletionResponse:
        self.requests.append(request)
        return await super().complete(request)


class CrashingLLMClient(BaseLLMClient):
    """Fails with an error message that contains prompt text."""

    async def complete(self, request: ChatCompletionRequest) -> ChatCompletionResponse:
        raise RuntimeError(f"failed on: {request.messages[-1].content}")


@pytest.fixture
def upstream() -> SpyLLMClient:
    return SpyLLMClient()


@pytest.fixture
def client(upstream: SpyLLMClient) -> TestClient:
    return TestClient(create_app(client=upstream))


def payload(**overrides: Any) -> dict[str, Any]:
    return {
        "model": "test-model",
        "messages": [{"role": "user", "content": "Hello"}],
        **overrides,
    }


def test_health(client: TestClient) -> None:
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_chat_completion_round_trip(client: TestClient, upstream: SpyLLMClient) -> None:
    response = client.post(URL, json=payload())

    assert response.status_code == 200
    assert response.json() == {
        "id": "chatcmpl-mock",
        "object": "chat.completion",
        "created": 0,
        "model": "test-model",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": "Mock response to: Hello"},
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 1, "completion_tokens": 4, "total_tokens": 5},
    }
    assert len(upstream.requests) == 1


def test_request_ids_are_unique_uuids(client: TestClient) -> None:
    ids = [client.post(URL, json=payload()).headers["X-Request-ID"] for _ in range(2)]

    assert ids[0] != ids[1]
    assert all(UUID(value).version == 4 for value in ids)


def test_client_cannot_choose_request_id(client: TestClient) -> None:
    response = client.post(URL, json=payload(), headers={"X-Request-ID": "forged"})

    assert UUID(response.headers["X-Request-ID"])


@pytest.mark.parametrize(
    "overrides",
    [
        pytest.param({"messages": []}, id="no-messages"),
        pytest.param({"messages": [{"role": "root", "content": "x"}]}, id="unknown-role"),
        pytest.param(
            {"messages": [{"role": "user", "content": "x", "hidden": "payload"}]},
            id="unknown-message-field",
        ),
        pytest.param({"tools": []}, id="unknown-top-level-field"),
        pytest.param(
            {"messages": [{"role": "user", "content": [{"type": "text", "text": "x"}]}]},
            id="multi-part-content",
        ),
        pytest.param({"stream": True}, id="streaming"),
    ],
)
def test_uninspectable_requests_never_reach_upstream(
    client: TestClient, upstream: SpyLLMClient, overrides: dict[str, Any]
) -> None:
    response = client.post(URL, json=payload(**overrides))

    assert response.status_code == 400
    assert response.json()["error"]["type"] == "invalid_request_error"
    assert UUID(response.headers["X-Request-ID"])
    assert upstream.requests == []


def test_malformed_json_is_rejected(client: TestClient, upstream: SpyLLMClient) -> None:
    response = client.post(
        URL, content="{not json", headers={"Content-Type": "application/json"}
    )

    assert response.status_code == 400
    assert upstream.requests == []


def test_validation_error_does_not_echo_input(client: TestClient) -> None:
    response = client.post(URL, json=payload(temperature="secret-value"))

    assert response.status_code == 400
    assert response.json()["error"]["param"] == "temperature"
    assert "secret-value" not in response.text


def test_unexpected_error_fails_closed_without_leaking(
    caplog: pytest.LogCaptureFixture,
) -> None:
    client = TestClient(create_app(client=CrashingLLMClient()))
    message = {"role": "user", "content": "secret-value"}

    with caplog.at_level(logging.DEBUG):
        response = client.post(URL, json=payload(messages=[message]))

    assert response.status_code == 500
    assert "secret-value" not in response.text
    assert "secret-value" not in caplog.text
    assert response.headers["X-Request-ID"] in caplog.text


def test_size_limits_are_exact(upstream: SpyLLMClient) -> None:
    body = json.dumps(payload(messages=[{"role": "user", "content": "a" * 2_000}]))

    def status(**limits: int) -> int:
        settings = Settings(_env_file=None, **limits)
        client = TestClient(create_app(settings, client=upstream))
        headers = {"Content-Type": "application/json"}
        return client.post(URL, content=body, headers=headers).status_code

    assert status(max_request_bytes=len(body), max_prompt_chars=2_000) == 200
    assert status(max_request_bytes=len(body) - 1) == 413
    assert status(max_prompt_chars=1_999) == 413
    assert len(upstream.requests) == 1


@pytest.mark.parametrize(
    "name", ["MAX_REQUEST_BYTES", "MAX_PROMPT_CHARS", "MAX_RESPONSE_BYTES"]
)
@pytest.mark.parametrize("value", ["0", "-1", "999999999"])
def test_size_limits_cannot_be_disabled(
    monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    monkeypatch.setenv(name, value)

    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_provider_defaults_to_mock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("LLM_PROVIDER", raising=False)
    settings = Settings(_env_file=None)

    assert settings.llm_provider == "mock"
    assert create_app(settings=settings)


def test_unknown_provider_stops_startup(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "typo")

    with pytest.raises(ValidationError):
        Settings(_env_file=None)
