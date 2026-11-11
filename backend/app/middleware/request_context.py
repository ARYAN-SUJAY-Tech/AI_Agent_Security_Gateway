import logging
import re
import time
import uuid
from collections.abc import Awaitable, Callable

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from app.core.config import Settings

logger = logging.getLogger("asg.request")
_REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,128}$", re.ASCII)


class RequestContextMiddleware(BaseHTTPMiddleware):
    """Attach safe request metadata and a gateway-generated correlation ID."""

    def __init__(self, app: Callable[..., Awaitable[None]], settings: Settings) -> None:
        super().__init__(app)
        self.request_id_header = settings.request_id_header
        self.correlation_id_header = settings.correlation_id_header

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        incoming_request_id = request.headers.get(self.request_id_header, "")
        request_id = (
            incoming_request_id
            if _REQUEST_ID_PATTERN.fullmatch(incoming_request_id)
            else f"req_{uuid.uuid4().hex}"
        )
        correlation_id = str(uuid.uuid4())
        request.state.request_id = request_id
        request.state.correlation_id = correlation_id

        started = time.perf_counter()
        response: Response
        try:
            response = await call_next(request)
        except Exception:
            duration_ms = round((time.perf_counter() - started) * 1000, 2)
            logger.exception(
                "Unhandled request exception",
                extra={
                    "request_id": request_id,
                    "correlation_id": correlation_id,
                    "method": request.method,
                    "path": request.url.path,
                    "duration_ms": duration_ms,
                },
            )
            response = JSONResponse(
                status_code=500,
                content={
                    "error": {
                        "code": "INTERNAL_ERROR",
                        "message": "An unexpected error occurred.",
                        "details": [],
                    },
                    "request_id": request_id,
                    "correlation_id": correlation_id,
                },
            )

        duration_ms = round((time.perf_counter() - started) * 1000, 2)
        response.headers[self.request_id_header] = request_id
        response.headers[self.correlation_id_header] = correlation_id
        logger.info(
            "HTTP request completed",
            extra={
                "request_id": request_id,
                "correlation_id": correlation_id,
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
                "duration_ms": duration_ms,
            },
        )
        return response
