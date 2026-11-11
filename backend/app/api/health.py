import logging
from typing import Any

from fastapi import APIRouter, Request, Response, status
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

logger = logging.getLogger(__name__)
router = APIRouter(tags=["health"])


@router.get("/health/live", name="liveness", status_code=status.HTTP_200_OK)
async def liveness() -> dict[str, str]:
    """Indicate that the process is alive; intentionally does not probe dependencies."""
    return {"status": "ok"}


@router.get("/health/ready", name="readiness")
async def readiness(request: Request, response: Response) -> dict[str, Any]:
    """Return readiness only when required PostgreSQL connectivity is available."""
    engine: AsyncEngine | None = getattr(request.app.state, "database_engine", None)
    if engine is None:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {"status": "not_ready", "dependencies": {"database": "unavailable"}}

    try:
        async with engine.connect() as connection:
            await connection.execute(text("SELECT 1"))
    except Exception:  # readiness must fail closed without leaking exception details
        logger.warning("Readiness dependency check failed", extra={"dependency": "database"})
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {"status": "not_ready", "dependencies": {"database": "unavailable"}}

    return {"status": "ready", "dependencies": {"database": "available"}}
