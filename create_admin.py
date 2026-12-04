import asyncio
import uuid
import getpass

from sqlalchemy import select

from app.db.database import AsyncSessionLocal
from app.db.models import User, UserRole
from app.core.security import hash_password
from datetime import datetime, timezone


async def main():
    username = input("Username: ").strip()
    role_name = input("Role (admin/analyst/auditor): ").strip().lower()
    password = getpass.getpass("Password: ")

    roles = {
        "admin": UserRole.admin,
        "analyst": UserRole.analyst,
        "auditor": UserRole.auditor
    }

    if not username or role_name not in roles or len(password) < 12:
        print("Invalid username, role or password (minimum 12 characters).")
        return

    async with AsyncSessionLocal() as db:
        result = await db.execute(
            select(User).where(User.username == username)
        )

        if result.scalar_one_or_none():
            print("User already exists.")
            return

        user = User(
            id=uuid.uuid4(),
            username=username,
            password_hash=hash_password(password),
            role=roles[role_name],
            is_active=True,
            created_at=datetime.now(timezone.utc)
        )

        db.add(user)
        await db.commit()

        print(f"User created successfully. Role: {role_name}")


if __name__ == "__main__":
    asyncio.run(main())