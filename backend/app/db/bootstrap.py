"""Interactive first-lead provisioning for an empty, migrated database."""

import asyncio
import warnings
from getpass import GetPassWarning, getpass

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import hash_password
from app.db.session import async_session_maker, engine
from app.models.user import User
from app.schemas.auth import UserCreate


async def create_first_lead(session: AsyncSession, data: UserCreate) -> None:
    if await session.scalar(select(User.id).limit(1)) is not None:
        raise ValueError("Accounts already exist. Use the lead console to add users.")
    session.add(
        User(
            username=data.username.lower(),
            email=data.email.lower(),
            full_name=data.full_name.strip(),
            role="LEAD",
            password_hash=hash_password(data.password),
            is_active=True,
            must_change_password=False,
        )
    )
    await session.commit()


async def main():
    try:
        async with async_session_maker() as session:
            username = input("Lead username: ").strip()
            name = input("Full name: ").strip()
            email = input("Email: ").strip()
            warnings.simplefilter("error", GetPassWarning)
            password = getpass("Personal password (12–256 characters): ")
            if password != getpass("Confirm password: "):
                raise SystemExit("Passwords do not match.")
            try:
                data = UserCreate(
                    username=username, full_name=name, email=email, password=password, role="LEAD"
                )
            except ValidationError:
                raise SystemExit(
                    "Check the username, email, full name and password length."
                ) from None
            try:
                await create_first_lead(session, data)
            except ValueError as exc:
                raise SystemExit(str(exc)) from None
            print("First lead created.")
    finally:
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
