"""SQLAlchemy declarative base and model metadata registration."""

from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    """Base class shared by all database models."""


# Import models after Base is defined so Alembic sees the complete metadata.
# noqa comments are unnecessary: this import is intentionally for registration.
from app.database import models as _models  # noqa: E402, F401
