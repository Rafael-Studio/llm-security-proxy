"""The interface every upstream LLM client implements."""

from abc import ABC, abstractmethod

from llm_security_proxy.schemas import ChatCompletionRequest, ChatCompletionResponse


class UpstreamError(Exception):
    """A failed upstream call, described in words that are safe to show and log.

    `message` must be fixed text. Provider errors can repeat the prompt or part
    of the API key, so they are never copied into it.
    """

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


class BaseLLMClient(ABC):
    """Decouples the proxy from any specific LLM provider.

    Security logic depends only on this interface, so changing provider cannot
    change policy, and tests can prove whether a request reached the upstream.
    """

    @abstractmethod
    async def complete(self, request: ChatCompletionRequest) -> ChatCompletionResponse:
        """Send a chat request upstream. Raises UpstreamError if the call fails."""

    async def aclose(self) -> None:  # noqa: B027 - optional, so not abstract
        """Release resources at shutdown. Clients that hold none can ignore this."""
