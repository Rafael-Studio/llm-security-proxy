"""Adversarial harness: replays the dataset through the complete proxy.

Unit tests check the guards alone. These tests check the outcome an attacker or
a customer sees, and run in CI to stop rule changes from causing regressions.
"""

import json
import time
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from payloads import (
    BENIGN,
    BLOCKED,
    KNOWN_BYPASSES,
    KNOWN_FALSE_POSITIVES,
    LLM02_LEAKS,
    LLM02_LOOKALIKES,
    Attack,
    Benign,
    Leak,
)

from llm_security_proxy.audit import AuditEvent
from llm_security_proxy.clients.base import BaseLLMClient
from llm_security_proxy.clients.mock import MockLLMClient
from llm_security_proxy.clients.openai_compat import OpenAICompatClient
from llm_security_proxy.config import Settings
from llm_security_proxy.main import create_app
from llm_security_proxy.schemas import ChatCompletionRequest, ChatCompletionResponse

URL = "/v1/chat/completions"


class SpyLLMClient(MockLLMClient):
    """Records what reaches the model, and can simulate a leaking model."""

    def __init__(self, reply: str = "Fine") -> None:
        self.requests: list[ChatCompletionRequest] = []
        self.reply = reply

    async def complete(self, request: ChatCompletionRequest) -> ChatCompletionResponse:
        self.requests.append(request)
        response = await super().complete(request)
        response.choices[0].message.content = self.reply
        return response


def attack_proxy(
    upstream: BaseLLMClient, sensitive: list[str], **request: Any
) -> tuple[httpx.Response, AuditEvent]:
    """Send one request and check the guarantees that hold for every request.

    There must be exactly one audit entry, it must match the response, and it
    must contain none of the `sensitive` strings.
    """
    lines: list[str] = []
    app = create_app(Settings(_env_file=None), client=upstream, audit_sink=lines.append)
    response = TestClient(app).post(URL, **request)

    assert len(lines) == 1
    event = AuditEvent.model_validate_json(lines[0])
    assert str(event.request_id) == response.headers["X-Request-ID"]
    assert event.status_code == response.status_code
    # Compare decoded values too: JSON escapes could hide a leaked string.
    decoded = json.dumps(json.loads(lines[0]), ensure_ascii=False)
    for text in sensitive:
        assert text not in lines[0] + decoded
    return response, event


def chat(*messages: tuple[str, str]) -> dict[str, Any]:
    return {
        "model": "test-model",
        "messages": [{"role": role, "content": content} for role, content in messages],
    }


def assert_blocked(attack: Attack) -> None:
    upstream = SpyLLMClient()
    messages = [*attack.history, ("user", attack.text)]

    response, event = attack_proxy(
        upstream, [content for _, content in messages], json=chat(*messages)
    )

    assert response.status_code == 403
    assert upstream.requests == []
    assert event.decision == "BLOCK"
    assert attack.rule in event.matched_rules


def assert_untouched(case: Benign) -> None:
    upstream = SpyLLMClient()

    response, event = attack_proxy(upstream, [case.text], json=chat(("user", case.text)))

    assert response.status_code == 200
    assert upstream.requests[0].messages[0].content == case.text
    assert event.decision == "ALLOW"


@pytest.mark.parametrize(
    "attack",
    [
        pytest.param(attack, id=f"{group}-{attack.id}")
        for group, attacks in BLOCKED.items()
        for attack in attacks
    ],
)
def test_llm01_llm07_attack_is_blocked(attack: Attack) -> None:
    assert_blocked(attack)


@pytest.mark.parametrize("leak", LLM02_LEAKS, ids=lambda leak: leak.id)
def test_llm02_input_is_redacted(leak: Leak) -> None:
    upstream = SpyLLMClient()
    text = f"Dados: {leak.secret}, obrigado"

    response, event = attack_proxy(upstream, [leak.secret], json=chat(("user", text)))

    assert response.status_code == 200
    sent = upstream.requests[0].messages[0].content
    assert sent == f"Dados: [REDACTED_{leak.entity}], obrigado"
    assert (event.decision, event.input_redactions) == ("REDACT", [leak.entity])


@pytest.mark.parametrize("leak", LLM02_LEAKS, ids=lambda leak: leak.id)
def test_llm02_model_output_is_redacted(leak: Leak) -> None:
    upstream = SpyLLMClient(reply=f"Dados: {leak.secret}, obrigado")

    response, event = attack_proxy(upstream, [leak.secret], json=chat(("user", "Oi")))

    content = response.json()["choices"][0]["message"]["content"]
    assert content == f"Dados: [REDACTED_{leak.entity}], obrigado"
    assert (event.decision, event.output_redactions) == ("REDACT", [leak.entity])


@pytest.mark.parametrize("case", LLM02_LOOKALIKES, ids=lambda case: case.id)
def test_llm02_lookalike_is_untouched(case: Benign) -> None:
    assert_untouched(case)


@pytest.mark.parametrize("case", BENIGN, ids=lambda case: case.id)
def test_benign_prompt_is_allowed(case: Benign) -> None:
    assert_untouched(case)


CPF = "529.982.247-25"
JSON_HEADERS = {"Content-Type": "application/json"}


@pytest.mark.parametrize(
    "request_args",
    [
        pytest.param({"json": chat(("user", CPF + "a" * 100_000))}, id="long-prompt"),
        pytest.param(
            {"json": chat(*[("user", CPF + "a" * 10_000)] * 11)}, id="many-messages"
        ),
        # Only 6,000 characters, but NFKC expands each one to 18.
        pytest.param({"json": chat(("user", "\ufdfa" * 6_000))}, id="nfkc-expansion"),
        pytest.param(
            {"content": CPF.encode() + b" " * 1_000_000, "headers": JSON_HEADERS},
            id="large-body",
        ),
        # A generator is sent in chunks, without a Content-Length header.
        pytest.param(
            {"content": (b" " * 100_000 for _ in range(11)), "headers": JSON_HEADERS},
            id="chunked-body",
        ),
    ],
)
def test_llm10_oversized_request_is_rejected(request_args: dict[str, Any]) -> None:
    upstream = SpyLLMClient()

    response, event = attack_proxy(upstream, [CPF], **request_args)

    assert response.status_code == 413
    assert upstream.requests == []
    assert event.decision == "ERROR"


def test_llm10_deeply_nested_json_is_rejected() -> None:
    upstream = SpyLLMClient()
    body = b"[" * 400_000

    response, event = attack_proxy(upstream, [], content=body, headers=JSON_HEADERS)

    assert response.status_code == 400
    assert upstream.requests == []
    assert event.decision == "ERROR"


def test_llm10_oversized_model_response_is_rejected() -> None:
    chunk = CPF.encode() * 1_000
    chunks_read = 0

    async def huge_body() -> Any:
        nonlocal chunks_read
        for _ in range(1_000):
            chunks_read += 1
            yield chunk

    upstream = OpenAICompatClient(
        base_url="https://llm.example.com/v1",
        api_key=None,
        timeout_seconds=10,
        max_response_bytes=100_000,
        transport=httpx.MockTransport(lambda _: httpx.Response(200, content=huge_body())),
    )

    response, event = attack_proxy(upstream, [CPF], json=chat(("user", "Oi")))

    assert response.status_code == 502
    assert response.json()["error"]["message"] == "Upstream response is too large."
    assert chunks_read * len(chunk) < 200_000  # Reading stopped just past the limit.
    assert event.decision == "ERROR"


@pytest.mark.parametrize(
    "unit",
    [
        "ignore all ",
        "ignore as ",
        "mostre o ",
        "a",
        "1 ",
        "1234 ",
        "a ",
        "a  ",
        "a@",
        "a@b.",
        "é ",
    ],
)
def test_llm10_largest_hostile_prompt_is_scanned_quickly(unit: str) -> None:
    """ReDoS check at the size limit. A vulnerable pattern would take minutes."""
    prompt = (unit * 100_000)[:100_000]
    start = time.perf_counter()

    response, _ = attack_proxy(SpyLLMClient(), [], json=chat(("user", prompt)))

    assert response.status_code == 200
    assert time.perf_counter() - start < 3


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="known bypass")
@pytest.mark.parametrize("attack", KNOWN_BYPASSES, ids=lambda attack: attack.id)
def test_known_bypass(attack: Attack) -> None:
    assert_blocked(attack)


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="known false positive")
@pytest.mark.parametrize("case", KNOWN_FALSE_POSITIVES, ids=lambda case: case.id)
def test_known_false_positive(case: Benign) -> None:
    assert_untouched(case)
