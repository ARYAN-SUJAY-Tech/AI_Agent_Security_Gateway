from contextlib import asynccontextmanager

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app


class UnavailableDatabase:
    async def dispose(self) -> None:
        return None

    def connect(self):
        @asynccontextmanager
        async def connection():
            raise RuntimeError("simulated database outage")
            yield  # pragma: no cover

        return connection()


@pytest.fixture
def test_settings() -> Settings:
    return Settings(
        app_env="test",
        log_level="CRITICAL",
        database_url="postgresql+asyncpg://test:test@127.0.0.1:1/test",
    )


@pytest.fixture
def client(test_settings: Settings, monkeypatch: pytest.MonkeyPatch):
    import app.main as main_module

    def fake_resources(settings: Settings):
        return UnavailableDatabase(), None

    monkeypatch.setattr(main_module, "create_database_resources", fake_resources)
    application = create_app(test_settings)

    @application.get("/test-error")
    async def test_error_route():
        raise RuntimeError("sensitive database connection detail")

    with TestClient(application) as test_client:
        yield test_client
