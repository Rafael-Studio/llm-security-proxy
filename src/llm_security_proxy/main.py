"""FastAPI application and routes."""

import logging
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from uuid import uuid4

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from llm_security_proxy.audit import AuditLogger, AuditSink, AuditTrail, build_sink
from llm_security_proxy.clients.base import BaseLLMClient, UpstreamError
from llm_security_proxy.clients.mock import MockLLMClient
from llm_security_proxy.clients.openai_compat import OpenAICompatClient
from llm_security_proxy.config import Settings
from llm_security_proxy.errors import error_response
from llm_security_proxy.guards import dlp, injection
from llm_security_proxy.limits import BodySizeLimitMiddleware, prompt_size
from llm_security_proxy.schemas import ChatCompletionRequest, ChatCompletionResponse

logger = logging.getLogger(__name__)

CHAT_PATH = "/v1/chat/completions"


def build_client(settings: Settings) -> BaseLLMClient:
    """Create the configured upstream client."""
    match settings.llm_provider:
        case "mock":
            return MockLLMClient()
        case "openai_compat":
            return OpenAICompatClient(
                base_url=str(settings.llm_base_url),
                api_key=settings.llm_api_key,
                timeout_seconds=settings.llm_timeout_seconds,
                max_response_bytes=settings.max_response_bytes,
            )


def untrusted_text(body: ChatCompletionRequest) -> str:
    """Collect the text the injection guard must inspect.

    System and developer messages are skipped: the application writes them, and
    they often quote attacks ("refuse if asked to ignore your instructions").
    Assistant messages are included because a client can forge chat history.
    Joining the messages catches an attack split across several of them.
    """
    return "\n".join(m.content for m in body.messages if m.role in ("user", "assistant"))


def redact_request(
    body: ChatCompletionRequest,
) -> tuple[ChatCompletionRequest, list[str]]:
    """Redact all text sent upstream, whatever its role. Also returns entity types."""
    model = dlp.redact(body.model)
    found = set(model.redacted_types)
    messages = []
    for message in body.messages:
        result = dlp.redact(message.content)
        found.update(result.redacted_types)
        messages.append(message.model_copy(update={"content": result.text}))
    redacted = body.model_copy(update={"messages": messages, "model": model.text})
    return redacted, sorted(found)


def redact_response(
    response: ChatCompletionResponse,
) -> tuple[ChatCompletionResponse, list[str]]:
    """Redact every answer the model generated. Also returns entity types."""
    found: set[str] = set()
    choices = []
    for choice in response.choices:
        if choice.message.content is not None:
            result = dlp.redact(choice.message.content)
            found.update(result.redacted_types)
            message = choice.message.model_copy(update={"content": result.text})
            choice = choice.model_copy(update={"message": message})
        choices.append(choice)
    return response.model_copy(update={"choices": choices}), sorted(found)


def create_app(
    settings: Settings | None = None,
    client: BaseLLMClient | None = None,
    audit_sink: AuditSink | None = None,
) -> FastAPI:
    """Assemble the app. Tests pass a `client` and `audit_sink` they can observe."""
    settings = settings or Settings()
    llm_client = client or build_client(settings)
    audit = AuditLogger(
        sink=audit_sink or build_sink(settings.audit_log_path),
        provider=settings.llm_provider,
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        await llm_client.aclose()

    app = FastAPI(title="LLM Security Proxy", version="0.1.0", lifespan=lifespan)
    # Added before track_request, which therefore wraps it and audits rejections.
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_request_bytes)

    @app.middleware("http")
    async def track_request(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        """Give every request an ID, and audit every chat request.

        This wraps validation and routing, so rejected requests are recorded too.
        The ID is always generated here. Trusting one sent by the client would
        let an attacker forge or confuse audit entries.
        """
        request_id = str(uuid4())
        trail = AuditTrail()
        request.state.request_id = request_id
        request.state.audit_trail = trail
        timestamp = datetime.now(UTC)
        start = time.perf_counter()
        try:
            response = await call_next(request)
        except Exception as exc:
            # Fail closed. Log only the exception type: its message or traceback
            # could contain prompt text, and therefore PII.
            logger.error("request_id=%s unhandled=%s", request_id, type(exc).__name__)
            response = error_response(500, "Internal proxy error.", "server_error")

        # The same decoded path the router matches. The raw URL could spell it
        # differently ("%63hat") and escape the audit.
        if request.scope["path"] == CHAT_PATH:
            try:
                audit.write(
                    timestamp=timestamp,
                    request_id=request_id,
                    trail=trail,
                    status_code=response.status_code,
                    latency_ms=(time.perf_counter() - start) * 1000,
                )
            except Exception as exc:
                # Fail closed: an answer that cannot be audited is not delivered.
                logger.error(
                    "request_id=%s audit_failure=%s", request_id, type(exc).__name__
                )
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

    @app.exception_handler(UpstreamError)
    async def report_upstream_error(request: Request, exc: UpstreamError) -> JSONResponse:
        """Return the client's safe description of the failure."""
        logger.error("request_id=%s upstream=%s", request.state.request_id, exc.message)
        return error_response(exc.status_code, exc.message, "upstream_error")

    @app.get("/health")
    async def health() -> dict[str, str]:
        """Report that the process is up. Reveals no configuration."""
        return {"status": "ok"}

    @app.post(CHAT_PATH, response_model=ChatCompletionResponse)
    async def chat_completions(
        body: ChatCompletionRequest, request: Request
    ) -> ChatCompletionResponse | JSONResponse:
        """Run the guards around the upstream call.

        No guard exception is caught here. It stops the request at that point,
        and the middleware turns it into a sanitized 500 (fail closed).
        """
        trail: AuditTrail = request.state.audit_trail
        # The client writes the model name, so it is redacted before it is logged.
        trail.model = dlp.redact(body.model).text

        if prompt_size(body) > settings.max_prompt_chars:
            return error_response(
                413, "Prompt is too long.", "invalid_request_error", "messages"
            )

        verdict = injection.inspect(
            untrusted_text(body), settings.injection_block_threshold
        )
        trail.matched_rules = verdict.matched_rules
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

        safe_body, trail.input_redactions = redact_request(body)
        response = await llm_client.complete(safe_body)
        safe_response, trail.output_redactions = redact_response(response)
        return safe_response

    return app
