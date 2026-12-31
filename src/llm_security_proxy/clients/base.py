"""The interface every upstream LLM client implements."""

from abc import ABC, abstractmethod

from llm_security_proxy.schemas import ChatCompletionRequest, ChatCompletionResponse


class BaseLLMClient(ABC):
    """Decouples the proxy from any specific LLM provider.

    Security logic depends only on this interface, so changing provider cannot
    change policy, and tests can prove whether a request reached the upstream.
    """

    @abstractmethod
    async def complete(self, request: ChatCompletionRequest) -> ChatCompletionResponse:
        """Send a chat request upstream and return the model's response."""
