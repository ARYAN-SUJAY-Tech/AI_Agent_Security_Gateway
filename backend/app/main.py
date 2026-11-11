from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api.health import router as health_router
from app.api.v1.identity import router as identity_router
from app.core.config import Settings, get_settings
from app.core.logging import configure_logging
from app.database.session import create_database_resources
from app.middleware.request_context import RequestContextMiddleware


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved_settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        configure_logging(resolved_settings.log_level)
        engine, session_factory = create_database_resources(resolved_settings)
        application.state.database_engine = engine
        application.state.session_factory = session_factory
        try:
            yield
        finally:
            await engine.dispose()

    application = FastAPI(
        title=resolved_settings.app_name,
        version="0.5.0",
        description=(
            "A tenant-aware, policy-enforcing gateway for AI agent tool execution. "
            "This release includes a deterministic, resource-scoped authorization engine with deny precedence and audit integration."
        ),
        docs_url="/docs" if resolved_settings.app_env != "production" else None,
        redoc_url="/redoc" if resolved_settings.app_env != "production" else None,
        openapi_url="/openapi.json" if resolved_settings.app_env != "production" else None,
        lifespan=lifespan,
    )
    application.dependency_overrides[get_settings] = lambda: resolved_settings
    application.add_middleware(RequestContextMiddleware, settings=resolved_settings)
    application.include_router(health_router)
    application.include_router(identity_router)
    return application


app = create_app()
