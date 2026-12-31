"""A local stand-in for a real LLM."""

from llm_security_proxy.clients.base import BaseLLMClient
from llm_security_proxy.schemas import (
    ChatCompletionRequest,
    ChatCompletionResponse,
    Choice,
    ResponseMessage,
    Usage,
)


class MockLLMClient(BaseLLMClient):
    """Returns the same response for the same request, offline and for free.

    It echoes the last message so tests can see exactly what text crossed the
    trust boundary, for example whether PII was redacted first.
    """

    async def complete(self, request: ChatCompletionRequest) -> ChatCompletionResponse:
        """Build a reply from the request alone: no clock, randomness, or network."""
        reply = f"Mock response to: {request.messages[-1].content}"
        # Word counts stand in for tokens; a real tokenizer is not needed here.
        prompt_tokens = sum(len(message.content.split()) for message in request.messages)
        completion_tokens = len(reply.split())
        return ChatCompletionResponse(
            id="chatcmpl-mock",
            created=0,
            model=request.model,
            choices=[
                Choice(
                    index=0, message=ResponseMessage(content=reply), finish_reason="stop"
                )
            ],
            usage=Usage(
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=prompt_tokens + completion_tokens,
            ),
        )
