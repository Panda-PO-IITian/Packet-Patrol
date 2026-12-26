"""Fictional accounts for isolated tests. Never imported by the application."""

from datetime import UTC, datetime

from sqlalchemy import select

from app.core.security import hash_password
from app.db.seed import seed_database
from app.models.user import User


async def seed_test_accounts(session, *, first_login=False):
    counts = await seed_database(session)
    active_users_data = [
        {
            "username": "claire.harris",
            "email": "claire.harris@corp.internal",
            "full_name": "Claire Harris",
            "role": "ANALYST",
            "password": "Fixture-only-passphrase-01!",
        },
        {
            "username": "daniel.rao",
            "email": "daniel.rao@corp.internal",
            "full_name": "Daniel Rao",
            "role": "ANALYST",
            "password": "Fixture-only-passphrase-02!",
        },
        {
            "username": "priya.sharma",
            "email": "priya.sharma@corp.internal",
            "full_name": "Priya Sharma",
            "role": "ANALYST",
            "password": "Fixture-only-passphrase-03!",
        },
        {
            "username": "arjun.mehta",
            "email": "arjun.mehta@corp.internal",
            "full_name": "Arjun Mehta",
            "role": "ANALYST",
            "password": "Fixture-only-passphrase-04!",
        },
        {
            "username": "marcus.vance",
            "email": "marcus.vance@corp.internal",
            "full_name": "Marcus Vance",
            "role": "LEAD",
            "password": "Fixture-only-passphrase-05!",
        },
    ]

    for u in active_users_data:
        existing = await session.execute(select(User).where(User.username == u["username"]))
        user = existing.scalar_one_or_none()
        if not user:
            hashed = hash_password(u["password"])
            new_user = User(
                username=u["username"],
                email=u["email"],
                full_name=u["full_name"],
                role=u["role"],
                password_hash=hashed,
                is_active=True,
                must_change_password=first_login,
                created_at=datetime.now(UTC),
                updated_at=datetime.now(UTC),
            )
            session.add(new_user)
            counts["users"] += 1

    await session.commit()
    return counts
