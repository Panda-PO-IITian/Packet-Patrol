"""Audit log endpoints for regulatory compliance and analyst activity inspection."""

from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user
from app.db.session import get_db_session
from app.models.audit import AuditLog
from app.models.user import User
from app.schemas.audit import AuditLogResponse

router = APIRouter()


@router.get("/logs", response_model=list[AuditLogResponse])
async def list_audit_logs(
    limit: int = Query(50, ge=1, le=200),
    actor: str | None = None,
    action: str | None = None,
    entity_type: str | None = None,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """Retrieve immutable regulatory system audit logs ordered by timestamp descending."""
    stmt = select(AuditLog).order_by(AuditLog.timestamp.desc()).limit(limit)
    if current_user.role != "LEAD":
        stmt = stmt.where(AuditLog.performed_by == current_user.username)
    elif actor:
        stmt = stmt.where(AuditLog.performed_by.ilike(f"%{actor}%"))

    if action:
        stmt = stmt.where(AuditLog.action.ilike(f"%{action}%"))
    if entity_type:
        stmt = stmt.where(AuditLog.entity_type.ilike(f"%{entity_type}%"))
    res = await session.execute(stmt)
    return list(res.scalars().all())
