"""Create the initial administrator if none exists. Idempotent."""

import logging
import secrets

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_sessionmaker
from app.models import User
from app.rbac import Role
from app.security import hash_password

log = logging.getLogger("riftscope.seed")


def seed_admin(db: Session) -> User | None:
    if db.scalar(select(User).where(User.role == Role.ADMIN).limit(1)) is not None:
        return None
    s = get_settings()
    # Blank counts as unset: compose passes RS_ADMIN_PASSWORD="" when .env leaves
    # it empty, and an admin seeded with an empty password could never log in.
    password = s.admin_password or None
    generated = password is None
    if generated:
        password = secrets.token_urlsafe(18)
    user = User(
        email=s.admin_email.lower(),
        name=s.admin_name,
        role=Role.ADMIN,
        password_hash=hash_password(password),  # type: ignore[arg-type]
    )
    db.add(user)
    db.commit()
    if generated:
        # Printed once; there is no other way to recover it.
        log.warning("Seeded admin %s with generated password: %s", user.email, password)
    else:
        log.warning("Seeded admin %s", user.email)
    return user


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    with get_sessionmaker()() as db:
        if seed_admin(db) is None:
            log.info("Admin already present; nothing to seed")


if __name__ == "__main__":
    main()
