import pytest
from pydantic import ValidationError

from app.core.config import Settings


def test_database_url_is_secret_and_pool_is_bounded():
    settings = Settings(database_url="postgresql+asyncpg://u:p@localhost/db")
    assert "p@localhost" not in str(settings.database_url)
    assert settings.db_pool_size > 0
    assert settings.db_max_overflow >= 0


def test_pool_size_rejects_unbounded_or_invalid_values():
    with pytest.raises(ValidationError):
        Settings(db_pool_size=0)
    with pytest.raises(ValidationError):
        Settings(db_pool_size=1000)


def test_request_and_correlation_header_names_must_differ():
    with pytest.raises(ValidationError):
        Settings(request_id_header="X-Trace", correlation_id_header="x-trace")
