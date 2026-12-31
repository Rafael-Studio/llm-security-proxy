"""FastAPI application and routes."""

import logging
from collections.abc import Awaitable, Callable
from uuid import uuid4

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from llm_security_proxy.clients.base import BaseLLMClient
from llm_security_proxy.clients.mock import MockLLMClient
from llm_security_proxy.config import Settings
from llm_security_proxy.guards import dlp, injection
from llm_security_proxy.schemas import ChatCompletionRequest, ChatCompletionResponse

logger = logging.getLogger(__name__)


def build_client(settings: Settings) -> BaseLLMClient:
    """Create the configured upstream client."""
    match settings.llm_provider:
        case "mock":
            return MockLLMClient()


def error_response(
    status_code: int, message: str, error_type: str, param: str | None = None
) -> JSONResponse:
    """Build an error in OpenAI's format, so existing SDKs can parse it."""
    error = {"message": message, "type": error_type, "param": param, "code": None}
    return JSONResponse(status_code=status_code, content={"error": error})


def untrusted_text(body: ChatCompletionRequest) -> str:
    """Collect the text the injection guard must inspect.

    System and developer messages are skipped: the application writes them, and
    they often quote attacks ("refuse if asked to ignore your instructions").
    Assistant messages are included because a client can forge chat history.
    Joining the messages catches an attack split across several of them.
    """
    return "\n".join(m.content for m in body.messages if m.role in ("user", "assistant"))


def redact_request(body: ChatCompletionRequest) -> ChatCompletionRequest:
    """Redact every free-text field that is sent upstream, whatever its role."""
    messages = [
        m.model_copy(update={"content": dlp.redact(m.content).text}) for m in body.messages
    ]
    model = dlp.redact(body.model).text
    return body.model_copy(update={"messages": messages, "model": model})


def redact_response(response: ChatCompletionResponse) -> ChatCompletionResponse:
    """Redact every answer the model generated."""
    choices = []
    for choice in response.choices:
        content = dlp.redact(choice.message.content).text
        message = choice.message.model_copy(update={"content": content})
        choices.append(choice.model_copy(update={"message": message}))
    return response.model_copy(update={"choices": choices})


def create_app(
    settings: Settings | None = None, client: BaseLLMClient | None = None
) -> FastAPI:
    """Assemble the app. Tests pass their own `client` to observe upstream calls."""
    settings = settings or Settings()
    llm_client = client or build_client(settings)
    app = FastAPI(title="LLM Security Proxy", version="0.1.0")

    @app.middleware("http")
    async def assign_request_id(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        """Give every request an ID before validation, so rejected ones are traceable.

        The ID is always generated here. Trusting one sent by the client would
        let an attacker forge or confuse audit entries.
        """
        request_id = str(uuid4())
        request.state.request_id = request_id
        try:
            response = await call_next(request)
        except Exception as exc:
            # Fail closed. Log only the exception type: its message or traceback
            # could contain prompt text, and therefore PII.
            logger.error("request_id=%s unhandled=%s", request_id, type(exc).__name__)
            response = error_response(500, "Internal proxy error.", "server_error")
        response.headers["X-Request-ID"] = request_id
        return response

    @app.exception_handler(RequestValidationError)
    async def reject_invalid_request(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        """Replace FastAPI's default error, which repeats the submitted values."""
        first = exc.errors()[0]
        param = ".".join(str(part) for part in first["loc"] if part != "body")
        return error_response(400, first["msg"], "invalid_request_error", param or None)

    @app.get("/health")
    async def health() -> dict[str, str]:
        """Report that the process is up. Reveals no configuration."""
        return {"status": "ok"}

    @app.post("/v1/chat/completions", response_model=ChatCompletionResponse)
    async def chat_completions(
        body: ChatCompletionRequest, request: Request
    ) -> ChatCompletionResponse | JSONResponse:
        """Run the guards around the upstream call.

        No guard exception is caught here. It stops the request at that point,
        and the middleware turns it into a sanitized 500 (fail closed).
        """
        verdict = injection.inspect(
            untrusted_text(body), settings.injection_block_threshold
        )
        if not verdict.allowed:
            logger.warning(
                "request_id=%s decision=BLOCK rules=%s",
                request.state.request_id,
                ",".join(verdict.matched_rules),
            )
            # Naming the rule would help an attacker tune the next attempt.
            return error_response(
                403, "Request blocked by security policy.", "policy_violation"
            )

        response = await llm_client.complete(redact_request(body))
        return redact_response(response)

    return app
