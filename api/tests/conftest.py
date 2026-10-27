import os
from collections.abc import Iterator

os.environ.setdefault(
    "RS_DATABASE_URL",
    "postgresql+psycopg://riftscope:riftscope@localhost:5432/riftscope_test",
)
os.environ.setdefault("RS_SECRET_KEY", "test-secret-key-not-for-production-use-0123456789")

import pytest
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from alembic import command
from app.config import get_settings
from app.db import get_sessionmaker
from app.main import create_app
from app.models import User
from app.rbac import Role
from app.security import hash_password

PASSWORD = "correct-horse-battery"


@pytest.fixture(scope="session", autouse=True)
def _database() -> Iterator[None]:
    url = make_url(get_settings().database_url)
    admin = create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'DROP DATABASE IF EXISTS "{url.database}" WITH (FORCE)'))
        conn.execute(text(f'CREATE DATABASE "{url.database}"'))
    admin.dispose()
    command.upgrade(Config(os.path.join(os.path.dirname(__file__), "..", "alembic.ini")), "head")
    yield


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    yield
    with get_sessionmaker()() as db:
        db.execute(text("TRUNCATE users CASCADE"))
        db.commit()


@pytest.fixture
def db() -> Iterator[Session]:
    with get_sessionmaker()() as s:
        yield s


@pytest.fixture
def client() -> TestClient:
    c = TestClient(create_app())
    c.headers["X-RiftScope-CSRF"] = "1"
    return c


@pytest.fixture
def make_user(db: Session):
    def _make(role: Role = Role.TESTER, email: str | None = None, **kw) -> User:
        user = User(
            email=email or f"{role.value.lower()}@example.test",
            name=role.value,
            role=role,
            password_hash=hash_password(PASSWORD),
            **kw,
        )
        db.add(user)
        db.commit()
        return user

    return _make


@pytest.fixture
def login(client: TestClient):
    def _login(user: User) -> TestClient:
        r = client.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
        assert r.status_code == 200, r.text
        return client

    return _login
