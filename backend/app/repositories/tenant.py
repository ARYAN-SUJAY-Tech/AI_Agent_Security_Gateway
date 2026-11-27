from __future__ import annotations

import uuid
from typing import Any, cast

from sqlalchemy import inspect, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.orm.attributes import InstrumentedAttribute
from sqlalchemy.sql.selectable import Select

from app.auth.principals import AdminPrincipal, AgentPrincipal

TenantPrincipal = AdminPrincipal | AgentPrincipal


class TenantScopedRepository[ModelT: DeclarativeBase]:
    """Repository that adds an authenticated tenant predicate to every query.

    The organization ID is accepted only from a verified gateway principal,
    never from a request header, URL, or request body.
    """

    def __init__(
        self,
        session: AsyncSession,
        principal: TenantPrincipal,
        model: type[ModelT],
    ) -> None:
        mapper = inspect(model)
        if "id" not in mapper.columns or "organization_id" not in mapper.columns:
            raise TypeError(
                "TenantScopedRepository requires a tenant-owned model with id and organization_id"
            )

        self._session = session
        self._principal = principal
        self._model = model
        self._organization_id = principal.organization_id

        # Resolve mapped attributes only after validating the model's columns.
        # Explicit SQLAlchemy attribute types keep generic model access Mypy-safe.
        id_attribute_name = "id"
        organization_attribute_name = "organization_id"

        self._id_attribute = cast(
            InstrumentedAttribute[Any],
            getattr(model, id_attribute_name),
        )
        self._organization_id_attribute = cast(
            InstrumentedAttribute[Any],
            getattr(model, organization_attribute_name),
        )

    @property
    def organization_id(self) -> uuid.UUID:
        return self._organization_id

    def _base_statement(self) -> Select[tuple[ModelT]]:
        return select(self._model).where(self._organization_id_attribute == self._organization_id)

    async def get_by_id(self, resource_id: uuid.UUID) -> ModelT | None:
        statement = self._base_statement().where(self._id_attribute == resource_id)
        result = await self._session.scalars(statement)
        return result.first()

    async def first(self, *criteria: Any) -> ModelT | None:
        statement = self._base_statement()

        if criteria:
            statement = statement.where(*criteria)

        result = await self._session.scalars(statement.limit(1))
        return result.first()

    async def list(
        self,
        *criteria: Any,
        limit: int = 50,
        offset: int = 0,
        order_by: Any | None = None,
    ) -> list[ModelT]:
        if limit < 1 or limit > 200:
            raise ValueError("limit must be between 1 and 200")
        if offset < 0:
            raise ValueError("offset cannot be negative")

        statement = self._base_statement()
        if criteria:
            statement = statement.where(*criteria)
        if order_by is not None:
            statement = statement.order_by(order_by)

        result = await self._session.scalars(statement.limit(limit).offset(offset))
        return list(result.all())

    async def add(self, entity: ModelT) -> ModelT:
        if not isinstance(entity, self._model):
            raise TypeError("Entity type does not match repository model")

        organization_attribute_name = "organization_id"
        entity_organization_id = getattr(entity, organization_attribute_name, None)
        if entity_organization_id != self._organization_id:
            raise ValueError("Entity organization does not match authenticated tenant")

        self._session.add(entity)
        await self._session.flush()
        return entity
