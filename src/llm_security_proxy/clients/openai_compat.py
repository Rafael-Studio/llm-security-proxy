"""Adapter for any provider with an OpenAI-compatible API."""

import asyncio

import httpx
from pydantic import SecretStr

from llm_security_proxy.clients.base import BaseLLMClient, UpstreamError
from llm_security_proxy.schemas import ChatCompletionRequest, ChatCompletionResponse


class OpenAICompatClient(BaseLLMClient):
    """Calls Gemini, Ollama, OpenAI, or similar: only the configuration differs.

    The URL comes from settings, never from a request, so a client cannot make
    the proxy call an address of its choice (SSRF).
    """

    def __init__(
        self,
        base_url: str,
        api_key: SecretStr | None,
        timeout_seconds: float,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        """Tests pass a mock `transport` to stay offline."""
        self._url = f"{base_url.rstrip('/')}/chat/completions"
        self._timeout_seconds = timeout_seconds
        headers = {}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key.get_secret_value()}"
        self._http = httpx.AsyncClient(
            headers=headers,
            timeout=timeout_seconds,
            # A redirect could send the prompt to a host nobody approved.
            follow_redirects=False,
            transport=transport,
        )

    async def complete(self, request: ChatCompletionRequest) -> ChatCompletionResponse:
        """Forward the request. Every failure becomes an UpstreamError.

        `from None` keeps the original exception out of tracebacks, because it
        carries the request, including the prompt and the Authorization header.
        """
        payload = request.model_dump(exclude_none=True)
        try:
            # httpx applies its timeout to each read, so a server that sends one
            # byte at a time never triggers it. This limits the whole call.
            async with asyncio.timeout(self._timeout_seconds):
                response = await self._http.post(self._url, json=payload)
        except (TimeoutError, httpx.TimeoutException):
            raise UpstreamError(504, "Upstream provider timed out.") from None
        except httpx.HTTPError:
            raise UpstreamError(502, "Could not reach the upstream provider.") from None

        if response.status_code == 429:
            raise UpstreamError(429, "Upstream provider rate limit reached.")
        if response.status_code != 200:
            raise UpstreamError(
                502, f"Upstream provider returned HTTP {response.status_code}."
            )
        try:
            return ChatCompletionResponse.model_validate_json(response.content)
        except ValueError:
            raise UpstreamError(
                502, "Upstream provider returned an invalid response."
            ) from None

    async def aclose(self) -> None:
        """Close pooled connections."""
        await self._http.aclose()
