"""Offline tests for the OpenAI-compatible client and its settings."""

import asyncio
import gzip
import inspect
import json
import logging
import traceback
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError

from llm_security_proxy.clients.base import UpstreamError
from llm_security_proxy.clients.openai_compat import OpenAICompatClient
from llm_security_proxy.config import Settings
from llm_security_proxy.main import build_client, create_app
from llm_security_proxy.schemas import ChatCompletionRequest, ChatCompletionResponse

KEY = "test-upstream-key"
PROMPT = "private prompt"
BASE_URL = "https://llm.example.com/v1/"
REQUEST = ChatCompletionRequest.model_validate(
    {"model": "m", "messages": [{"role": "user", "content": PROMPT}], "temperature": 0.5}
)
REPLY = {
    "id": "chatcmpl-1",
    "object": "chat.completion",
    "created": 1,
    "model": "m",
    "choices": [
        {
            "index": 0,
            "message": {"role": "assistant", "content": "Hi"},
            "finish_reason": "stop",
        }
    ],
    "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
    "vendor_extra": "dropped",
}

Handler = Callable[[httpx.Request], Any]


def make_client(
    handler: Handler,
    key: str | None = KEY,
    timeout: float = 5,
    max_bytes: int = 10_000,
) -> OpenAICompatClient:
    async def stream(request: httpx.Request) -> httpx.Response:
        """Deliver the body as an unread stream, like a real connection does."""
        result = handler(request)
        response = await result if inspect.isawaitable(result) else result
        return httpx.Response(
            response.status_code,
            headers=response.headers,
            stream=httpx.ByteStream(response.content),
        )

    return OpenAICompatClient(
        base_url=BASE_URL,
        api_key=SecretStr(key) if key else None,
        timeout_seconds=timeout,
        max_response_bytes=max_bytes,
        transport=httpx.MockTransport(stream),
    )


def call(client: OpenAICompatClient) -> ChatCompletionResponse:
    return asyncio.run(client.complete(REQUEST))


def raising(error: type[httpx.TransportError]) -> Handler:
    def handler(request: httpx.Request) -> httpx.Response:
        raise error(f"failed with {request.headers['Authorization']}", request=request)

    return handler


def replying(status_code: int, **kwargs: Any) -> Handler:
    return lambda request: httpx.Response(status_code, **kwargs)


def test_request_and_response() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=REPLY)

    response = call(make_client(handler))

    assert seen[0].method == "POST"
    assert str(seen[0].url) == "https://llm.example.com/v1/chat/completions"
    assert seen[0].headers["Authorization"] == f"Bearer {KEY}"
    assert json.loads(seen[0].content) == {
        "model": "m",
        "messages": [{"role": "user", "content": PROMPT}],
        "temperature": 0.5,
        "stream": False,
    }
    assert response.choices[0].message.content == "Hi"
    assert "vendor_extra" not in response.model_dump()


def test_no_authorization_header_without_a_key() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert "Authorization" not in request.headers
        return httpx.Response(200, json=REPLY)

    assert call(make_client(handler, key=None))


ECHO = f"Bad key {KEY} for: {PROMPT}"


@pytest.mark.parametrize(
    ("handler", "status_code"),
    [
        pytest.param(raising(httpx.ReadTimeout), 504, id="read-timeout"),
        pytest.param(raising(httpx.ConnectTimeout), 504, id="connect-timeout"),
        pytest.param(raising(httpx.ConnectError), 502, id="connection-refused"),
        pytest.param(replying(500, text=ECHO), 502, id="http-500"),
        pytest.param(replying(503, text=ECHO), 502, id="http-503"),
        pytest.param(replying(401, text=ECHO), 502, id="http-401"),
        pytest.param(replying(429, text=ECHO), 429, id="rate-limit"),
        pytest.param(replying(200, text=ECHO), 502, id="not-json"),
        pytest.param(replying(200, json={"error": ECHO}), 502, id="wrong-schema"),
    ],
)
def test_failures_are_mapped_and_never_leak(
    caplog: pytest.LogCaptureFixture, handler: Handler, status_code: int
) -> None:
    with caplog.at_level(logging.DEBUG), pytest.raises(UpstreamError) as error:
        call(make_client(handler))

    assert error.value.status_code == status_code
    output = "".join(traceback.format_exception(error.value)) + caplog.text
    assert KEY not in output
    assert PROMPT not in output


def test_whole_call_has_a_deadline() -> None:
    """The mock transport ignores httpx timeouts, so only the deadline can fire."""

    async def handler(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(10)
        return httpx.Response(200, json=REPLY)

    with pytest.raises(UpstreamError) as error:
        call(make_client(handler, timeout=0.05))

    assert error.value.status_code == 504


def test_response_size_limit() -> None:
    size = len(httpx.Response(200, json=REPLY).content)

    assert call(make_client(replying(200, json=REPLY), max_bytes=size))
    with pytest.raises(UpstreamError, match="too large") as error:
        call(make_client(replying(200, json=REPLY), max_bytes=size - 1))

    assert error.value.status_code == 502


def test_compressed_response_is_not_expanded() -> None:
    """A zip bomb stays small: it is rejected without being decompressed."""
    bomb = gzip.compress(b" " * 5_000_000)

    async def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Accept-Encoding"] == "identity"
        return httpx.Response(200, content=bomb)

    with pytest.raises(UpstreamError, match="invalid response"):
        call(make_client(handler))


def test_redirects_are_not_followed() -> None:
    hosts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        hosts.append(request.url.host)
        return httpx.Response(307, headers={"Location": "http://169.254.169.254/"})

    with pytest.raises(UpstreamError):
        call(make_client(handler))

    assert hosts == ["llm.example.com"]


def test_proxy_returns_and_audits_a_sanitized_error() -> None:
    lines: list[str] = []
    app = create_app(
        client=make_client(replying(500, text=ECHO)), audit_sink=lines.append
    )

    response = TestClient(app).post("/v1/chat/completions", json=REQUEST.model_dump())

    assert response.status_code == 502
    assert response.json()["error"] == {
        "message": "Upstream provider returned HTTP 500.",
        "type": "upstream_error",
        "param": None,
        "code": None,
    }
    assert json.loads(lines[0])["decision"] == "ERROR"
    for secret in (KEY, PROMPT):
        assert secret not in response.text + lines[0]


def test_upstream_connections_are_closed_at_shutdown() -> None:
    client = make_client(replying(200, json=REPLY))

    with TestClient(create_app(client=client)):
        assert not client._http.is_closed

    assert client._http.is_closed


def remote_settings(**overrides: Any) -> Settings:
    values = {
        "llm_provider": "openai_compat",
        "llm_base_url": BASE_URL,
        "llm_api_key": KEY,
    }
    return Settings(_env_file=None, **(values | overrides))


@pytest.mark.parametrize(
    "url",
    [
        "https://generativelanguage.googleapis.com/v1beta/openai/",
        "http://localhost:11434/v1/",
        "http://127.0.0.1:11434/v1",
        "http://[::1]:11434/v1",
        "http://host.docker.internal:11434/v1",
    ],
)
def test_safe_base_urls_are_accepted(url: str) -> None:
    client = build_client(remote_settings(llm_base_url=url))

    assert isinstance(client, OpenAICompatClient)
    assert client._url == f"{url.rstrip('/')}/chat/completions"


@pytest.mark.parametrize(
    "overrides",
    [
        pytest.param({"llm_base_url": None}, id="missing-url"),
        pytest.param({"llm_base_url": "http://llm.example.com/v1"}, id="remote-http"),
        pytest.param({"llm_base_url": "http://localhost.evil.com/"}, id="fake-localhost"),
        pytest.param({"llm_base_url": f"https://u:{KEY}@example.com/"}, id="credentials"),
        pytest.param({"llm_base_url": f"https://example.com/?k={KEY}"}, id="query"),
        pytest.param({"llm_base_url": "file:///etc/passwd"}, id="file-scheme"),
        pytest.param({"llm_api_key": f"{KEY}\r\nX-Injected: 1"}, id="header-injection"),
        pytest.param({"llm_timeout_seconds": 0}, id="no-timeout"),
    ],
)
def test_unsafe_settings_stop_startup_without_leaking(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError) as error:
        remote_settings(**overrides)

    assert KEY not in str(error.value)


def test_settings_do_not_print_the_key() -> None:
    assert KEY not in repr(remote_settings())
