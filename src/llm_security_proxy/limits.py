"""Request size limits (OWASP LLM10:2025 Unbounded Consumption).

The guards run on the event loop, so while they scan one huge prompt, every other
client waits. Two limits are needed: bytes protect memory and must apply before
the JSON is parsed, and characters bound how long the guards can take.
"""

import unicodedata

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from llm_security_proxy.errors import error_response
from llm_security_proxy.schemas import ChatCompletionRequest


class BodySizeLimitMiddleware:
    """Rejects a request body as soon as it exceeds the limit.

    Bytes are counted as they arrive, because the Content-Length header can be
    missing. The app only sees the body once all of it is within the limit.
    """

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self._app = app
        self._max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        body = bytearray()
        more_body = True
        while more_body:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body += message.get("body", b"")
            if len(body) > self._max_bytes:
                response = error_response(
                    413, "Request body is too large.", "invalid_request_error"
                )
                await response(scope, receive, send)
                return
            more_body = message.get("more_body", False)

        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if replayed:
                return await receive()
            replayed = True
            return {"type": "http.request", "body": bytes(body), "more_body": False}

        await self._app(scope, replay, send)


def prompt_size(body: ChatCompletionRequest) -> int:
    """Count the characters the guards will have to scan.

    Measured after NFKC as well, because the guards scan normalized text and one
    character can expand to 18 ("\\ufdfa"), which would multiply the limit.
    """
    return sum(
        max(len(m.content), len(unicodedata.normalize("NFKC", m.content)))
        for m in body.messages
    )
