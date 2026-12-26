"""Authentication and RBAC Endpoints with server-authoritative sessions."""

import asyncio
import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import authenticated_operator, bearer_scheme, get_current_user, require_lead
from app.core.security import generate_session_token, hash_password, session_digest, verify_password
from app.core.throttle import login_guard
from app.db.session import get_db_session
from app.models.audit import AuditLog
from app.models.user import User, UserSession
from app.schemas.auth import (
    ChangePasswordRequest,
    LoginRequest,
    LoginResponse,
    UserCreate,
    UserResponse,
)

router = APIRouter()


@router.post("/login", response_model=LoginResponse)
async def login(
    req: LoginRequest,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """
    Authenticates operator credentials and creates a server-authoritative session token.
    Rejects missing/invalid passwords and deactivated accounts.
    """
    username = req.username.strip().lower()
    if not username:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username is required.",
        )
    if not req.password:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Password is required.",
        )

    login_guard.check(request.client.host if request.client else "unknown", username)
    stmt = select(User).where(User.username == username)
    result = await session.execute(stmt)
    user = result.scalar_one_or_none()

    valid = await asyncio.to_thread(
        verify_password, req.password, user.password_hash if user else login_guard.dummy_hash
    )
    if not valid or not user or not user.is_active or user.role not in ("LEAD", "ANALYST"):
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    login_guard.success(username)
    user_role = user.role

    # Create server-authoritative session token valid for 24 hours
    token = generate_session_token()
    now = datetime.now(UTC)
    user_session = UserSession(
        user_id=user.id,
        token=session_digest(token),
        created_at=now,
        expires_at=now + timedelta(hours=24),
    )
    await session.execute(delete(UserSession).where(UserSession.expires_at <= now))
    session.add(user_session)

    # Record login in audit trail (never logging credentials)
    audit = AuditLog(
        entity_type="USER",
        entity_id=str(user.id),
        action="USER_LOGIN",
        performed_by=user.username,
        details=json.dumps({"action": "Operator successfully authenticated via password."}),
    )
    session.add(audit)
    await session.commit()
    await session.refresh(user)

    return LoginResponse(
        access_token=token,
        token_type="bearer",
        user=UserResponse(
            id=user.id,
            username=user.username,
            email=user.email,
            full_name=user.full_name,
            role=user_role,
            is_active=user.is_active,
            must_change_password=user.must_change_password,
        ),
    )


@router.post("/logout", status_code=status.HTTP_200_OK)
async def logout(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """Invalidates the active session token and clears server-side session."""
    if credentials and credentials.credentials:
        token = credentials.credentials.strip()
        stmt = delete(UserSession).where(UserSession.token == session_digest(token))
        await session.execute(stmt)
        await session.commit()
    return {"status": "success", "message": "Operator logged out successfully."}


@router.get("/me", response_model=UserResponse)
async def get_current_user_profile(
    current_user: User = Depends(authenticated_operator),
) -> Any:
    """Returns profile for currently authenticated operator session."""
    role = "LEAD" if current_user.role == "LEAD" else "ANALYST"
    return UserResponse(
        id=current_user.id,
        username=current_user.username,
        email=current_user.email,
        full_name=current_user.full_name,
        role=role,
        is_active=current_user.is_active,
        must_change_password=current_user.must_change_password,
    )


@router.post("/change-password", response_model=UserResponse)
async def change_password(
    req: ChangePasswordRequest,
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    current_user: User = Depends(authenticated_operator),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """Updates operator password and clears must_change_password requirement."""
    if not req.current_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is required.",
        )
    if not await asyncio.to_thread(
        verify_password, req.current_password, current_user.password_hash
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect.",
        )
    if not req.new_password.strip() or len(req.new_password) < 12:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must be at least 12 characters long.",
        )
    if req.new_password == req.current_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password cannot be the same as the current password.",
        )

    current_user.password_hash = await asyncio.to_thread(hash_password, req.new_password)
    await session.execute(
        delete(UserSession).where(
            UserSession.user_id == current_user.id,
            UserSession.token != session_digest(credentials.credentials.strip()),
        )
    )
    current_user.must_change_password = False
    current_user.updated_at = datetime.now(UTC)
    session.add(current_user)

    audit = AuditLog(
        entity_type="USER",
        entity_id=str(current_user.id),
        action="CHANGE_PASSWORD",
        performed_by=current_user.username,
        details=json.dumps(
            {"username": current_user.username, "action": "Password changed successfully."}
        ),
    )
    session.add(audit)
    await session.commit()
    await session.refresh(current_user)

    role = "LEAD" if current_user.role == "LEAD" else "ANALYST"
    return UserResponse(
        id=current_user.id,
        username=current_user.username,
        email=current_user.email,
        full_name=current_user.full_name,
        role=role,
        is_active=current_user.is_active,
        must_change_password=current_user.must_change_password,
    )


@router.get("/users", response_model=list[UserResponse])
async def list_available_users(
    current_user: User = Depends(require_lead),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """Lists all active SOC operators in the enterprise directory (Lead authorization required)."""
    stmt = select(User).where(User.is_active.is_(True)).order_by(User.created_at)
    result = await session.execute(stmt)
    users = list(result.scalars().all())

    normalized: list[UserResponse] = []
    for u in users:
        role = "LEAD" if u.role == "LEAD" else "ANALYST"
        normalized.append(
            UserResponse(
                id=u.id,
                username=u.username,
                email=u.email,
                full_name=u.full_name,
                role=role,
                is_active=u.is_active,
                must_change_password=u.must_change_password,
            )
        )

    return normalized


@router.get("/leads", response_model=list[UserResponse])
async def list_active_leads(
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """Lists all active Security Leads eligible to authorize consequential response actions."""
    stmt = (
        select(User).where(User.is_active.is_(True), User.role == "LEAD").order_by(User.full_name)
    )
    result = await session.execute(stmt)
    leads = list(result.scalars().all())
    return [
        UserResponse(
            id=u.id,
            username=u.username,
            email=u.email,
            full_name=u.full_name,
            role="LEAD",
            is_active=u.is_active,
            must_change_password=u.must_change_password,
        )
        for u in leads
    ]


@router.post("/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def provision_user(
    req: UserCreate,
    current_user: User = Depends(require_lead),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """Provisions a new SOC operator under NIST SP 800-53 AC-2 (Lead authorization required)."""
    username = req.username.strip().lower()
    if not username or len(username) < 3:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Operator username must be at least 3 characters.",
        )

    stmt_existing = select(User).where(User.username == username)
    res_existing = await session.execute(stmt_existing)
    if res_existing.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Operator with username '{username}' already exists in directory.",
        )

    new_user = User(
        username=username,
        email=req.email.strip().lower(),
        full_name=req.full_name.strip(),
        password_hash=await asyncio.to_thread(hash_password, req.password),
        role=req.role,
        is_active=True,
        must_change_password=True,
    )
    session.add(new_user)
    try:
        await session.flush()
    except IntegrityError as exc:
        await session.rollback()
        raise HTTPException(409, "Username or email already registered.") from exc

    audit = AuditLog(
        entity_type="USER",
        entity_id=str(new_user.id),
        action="PROVISION_OPERATOR",
        performed_by=current_user.username,
        details=json.dumps(
            {
                "username": new_user.username,
                "full_name": new_user.full_name,
                "role": new_user.role,
                "governance_standard": "NIST SP 800-53 AC-2 (Account Management)",
            }
        ),
    )
    session.add(audit)
    await session.commit()
    await session.refresh(new_user)

    return UserResponse(
        id=new_user.id,
        username=new_user.username,
        email=new_user.email,
        full_name=new_user.full_name,
        role=new_user.role,
        is_active=new_user.is_active,
        must_change_password=new_user.must_change_password,
    )


@router.delete("/users/{user_id}", status_code=status.HTTP_200_OK)
async def deactivate_user(
    user_id: uuid.UUID,
    current_user: User = Depends(require_lead),
    session: AsyncSession = Depends(get_db_session),
) -> Any:
    """Deactivates an operator and revokes their active sessions (Lead authorization required)."""
    stmt = select(User).where(User.id == user_id)
    res = await session.execute(stmt)
    user = res.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="Operator not found.")

    # A Lead cannot deactivate or delete themselves
    if user.id == current_user.id or user.username == current_user.username:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Leads cannot deactivate or delete their own account.",
        )

    user.is_active = False
    session.add(user)

    # Invalidate all active sessions for deactivated operator
    del_stmt = delete(UserSession).where(UserSession.user_id == user_id)
    await session.execute(del_stmt)

    audit = AuditLog(
        entity_type="USER",
        entity_id=str(user.id),
        action="DEACTIVATE_OPERATOR",
        performed_by=current_user.username,
        details=json.dumps(
            {"username": user.username, "reason": "Operator access revoked by Security Lead."}
        ),
    )
    session.add(audit)
    await session.commit()
    return {
        "status": "success",
        "message": f"Operator '{user.username}' deactivated and sessions revoked.",
    }
