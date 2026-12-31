"""Error responses."""

from fastapi.responses import JSONResponse


def error_response(
    status_code: int, message: str, error_type: str, param: str | None = None
) -> JSONResponse:
    """Build an error in OpenAI's format, so existing SDKs can parse it."""
    error = {"message": message, "type": error_type, "param": param, "code": None}
    return JSONResponse(status_code=status_code, content={"error": error})
