"""Tenant-aware persistence repositories."""

from app.repositories.tenant import TenantScopedRepository

__all__ = ["TenantScopedRepository"]
