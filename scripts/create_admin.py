"""CLI helper to bootstrap an initial ADMIN account safely via environment variables."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import select

from app.database import SessionLocal
from app.models.user import User
from app.services.audit_service import record_audit
from app.services.authentication import hash_password


def main() -> int:
    email = (os.environ.get("ADMIN_EMAIL") or "").strip().lower()
    password = os.environ.get("ADMIN_PASSWORD") or ""
    username = (os.environ.get("ADMIN_USERNAME") or "trustvault_admin").strip()

    if not email or len(password) < 12:
        print("Error: Set ADMIN_EMAIL and ADMIN_PASSWORD (min 12 chars) in environment.", file=sys.stderr)
        return 1

    with SessionLocal() as db:
        existing = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
        if existing is not None:
            print(f"Admin user {email} already exists (role={existing.role}).")
            return 0

        admin = User(
            username=username,
            email=email,
            password_hash=hash_password(password),
            role="ADMIN",
            is_active=True,
        )
        db.add(admin)
        db.flush()
        record_audit(
            db,
            action="USER_REGISTER",
            actor_id=admin.id,
            metadata={"email": email, "role": "ADMIN", "bootstrap": True},
        )
        db.commit()
        print(f"Created ADMIN account: {email} (id={admin.id})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
