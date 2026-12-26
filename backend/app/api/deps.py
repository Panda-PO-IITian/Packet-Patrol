import uuid
from datetime import UTC, datetime

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import joinedload

from app.core.security import session_digest
from app.db.session import get_db_session
from app.models.incident import Incident
from app.models.user import User, UserSession

bearer_scheme = HTTPBearer(auto_error=False)


async def _validate_user_session_token(token: str, session: AsyncSession) -> User:
    stmt = (
        select(UserSession)
        .where(UserSession.token == session_digest(token))
        .options(joinedload(UserSession.user))
    )
    result = await session.execute(stmt)
    user_session = result.scalar_one_or_none()

    if not user_session:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid session token. Please sign in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    now = datetime.now(UTC)
    expires_at = user_session.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)

    if expires_at <= now:
        await session.delete(user_session)
        await session.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired. Please sign in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = user_session.user
    if not user or not user.is_active or user.role not in ("LEAD", "ANALYST"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive or disabled.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return user


async def authenticated_operator(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    session: AsyncSession = Depends(get_db_session),
) -> User:
    """
    Validates server-authoritative bearer token from Authorization header
    and resolves the authenticated active user.
    """
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required: Bearer token missing or invalid.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return await _validate_user_session_token(credentials.credentials.strip(), session)


async def get_current_user(user: User = Depends(authenticated_operator)) -> User:
    """Only profile, password change and sign-out may use an initial password."""
    if user.must_change_password:
        raise HTTPException(
            status_code=403, detail="Change your temporary password before continuing."
        )
    return user


async def require_analyst(
    current_user: User = Depends(get_current_user),
) -> User:
    """Requires an authenticated operator with at least ANALYST authority."""
    if current_user.role not in ("ANALYST", "LEAD"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Analyst operational authority required.",
        )
    return current_user


async def require_lead(
    current_user: User = Depends(get_current_user),
) -> User:
    """Requires an authenticated operator with SOC/IR LEAD authority."""
    if current_user.role != "LEAD":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: SOC/IR Lead authority required.",
        )
    return current_user


async def get_incident_for_user(
    incident_id: uuid.UUID,
    session: AsyncSession,
    current_user: User,
) -> Incident:
    """
    Retrieves an incident ensuring workspace isolation:
    - Lead has global access to all incidents.
    - Security Analyst can only access incidents where incident.owner == current_user.username.
    - If incident does not exist OR is not accessible to the analyst, returns 404 (preventing info leak).
    """
    stmt = select(Incident).where(Incident.id == incident_id)
    result = await session.execute(stmt)
    incident = result.scalar_one_or_none()
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found",
        )
    if (
        current_user.role != "LEAD"
        and incident.owner != current_user.username
        and incident.assigned_user_id != current_user.id
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found",
        )
    return incident
