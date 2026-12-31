"""OpenAI-compatible request and response models for chat completions."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class StrictRequestModel(BaseModel):
    """Rejects unknown fields.

    A field the proxy does not know about is a field no guard inspects, so
    silently accepting it would give attackers a way around the guards.
    """

    model_config = ConfigDict(extra="forbid")


class RequestMessage(StrictRequestModel):
    """One conversation turn. The client controls `role`, so it proves nothing."""

    role: Literal["system", "developer", "user", "assistant"]
    content: str


class ChatCompletionRequest(StrictRequestModel):
    """The supported subset of the OpenAI chat completion request."""

    # Restricted because it is sent upstream and logged, so it must not be a place
    # to hide free text.
    model: str = Field(max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/-]*$")
    messages: list[RequestMessage] = Field(min_length=1)
    temperature: float | None = Field(default=None, ge=0, le=2)
    top_p: float | None = Field(default=None, ge=0, le=1)
    max_tokens: int | None = Field(default=None, ge=1)
    # Streamed chunks could reach the user before the full output is inspected.
    stream: Literal[False] = False


class ResponseMessage(BaseModel):
    """The assistant's reply."""

    role: Literal["assistant"] = "assistant"
    # Providers send null when the model refuses or runs out of tokens.
    content: str | None = None


class Choice(BaseModel):
    """One generated answer."""

    index: int
    message: ResponseMessage
    finish_reason: str


class Usage(BaseModel):
    """Token accounting."""

    prompt_tokens: int
    completion_tokens: int
    total_tokens: int


class ChatCompletionResponse(BaseModel):
    """The OpenAI chat completion response.

    Unknown upstream fields are dropped (Pydantic's default), so data the proxy
    does not model is never passed to the client uninspected.
    """

    id: str
    object: Literal["chat.completion"] = "chat.completion"
    created: int
    model: str
    choices: list[Choice]
    usage: Usage
