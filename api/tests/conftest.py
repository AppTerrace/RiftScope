import hashlib
import os
from collections.abc import Iterator

os.environ.setdefault(
    "RS_DATABASE_URL",
    "postgresql+psycopg://riftscope:riftscope@localhost:5432/riftscope_test",
)
os.environ.setdefault("RS_SECRET_KEY", "test-secret-key-not-for-production-use-0123456789")
# Tests sign licenses and bundles with the development vendor key, which is
# trusted only when asked for (app/offline/trust.py).
os.environ.setdefault("RS_TRUST_DEV_VENDOR_KEY", "true")
# Where a test configures a model, every agent asks it, as every agent did
# before the AI level existed: the tests of the agents are about what a model's
# answer is made into. The level itself — and that a fresh installation runs
# at Less — is tested by setting it (tests/test_ai_levels.py and
# tests/test_ai_level_service.py).
os.environ.setdefault("RS_AI_LEVEL", "full")
# A Full scan planned with nothing said about a crawl checks the base address
# alone here, as every Full scan did before one crawled by default: most tests
# plan a scan to look at one check on one page, and say when they want a
# crawl. That an installation's Full scan crawls, and a Quick scan does not,
# is tested by setting it (tests/test_scan_defaults.py).
os.environ.setdefault("RS_SCAN_FULL_CRAWLS", "false")
# The targets of these tests are servers the tests start on this machine's
# loopback address: the lab the "none" of this setting is for. That an
# installation denies its own addresses unless told otherwise is tested by
# setting it (tests/test_own_networks.py).
os.environ.setdefault("RS_SCAN_DENIED_NETWORKS", "none")
# The tests put programs in the engines' places, many of which answer without
# a network at all and are checked by the command they were started with. The
# engine hold wraps that command, so it is off here and switched on by the
# tests of the hold itself (tests/test_engine_hold.py).
os.environ.setdefault("RS_ENGINE_HOLD", "off")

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
    # The resolution library is reference data; startup seeding doesn't run under
    # the TestClient, so seed it here (survives per-test TRUNCATE).
    from app.resolutions_seed import seed_resolutions

    with get_sessionmaker()() as db:
        seed_resolutions(db)
        db.commit()
    yield


_ALL_TABLES = (
    "verification_attempts, targets, projects, authorizations, documents, audit_log, "
    "organizations, users, "
    # Hang off nothing: an executor's heartbeat outlives the scans it ran, and
    # a revocation is kept whether or not the release was installed.
    "scan_executors, definition_revocations, "
    # The update settings go with the users (their changed_by); what the
    # checks said of each package hangs off nothing either.
    "definition_package_status, "
    # What the callback listener heard, and its own heartbeat (app/oast).
    "oob_hits, oob_listener, "
    # How far the audit log was pushed: its ids start again with the log's.
    "audit_forward_state, "
    # Which CVE feeds were passed over what is on record: hangs off nothing.
    "cve_feed_rematches"
)


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    yield
    # A scan thread still finishing (its audit entry, the dispatch that follows)
    # must not race the TRUNCATE below.
    from app.scanning import dispatch

    dispatch.wait_idle(15)
    from app.apk import pipeline

    pipeline.wait_idle(30)
    from app.design import reader as design_reader

    design_reader.wait_idle(30)
    # A test that ran the worker's own main() in this process went through its
    # shutdown, which tells the reader to begin nothing more. That holds for a
    # process that is ending, not for the tests that come after it.
    design_reader._stopping.clear()
    from app.offline import agent

    agent.wait_idle(30)
    dispatch._ON_DONE.clear()
    # Failed sign-ins are counted by client in this process, and every test
    # is the same client.
    from app import sign_in_throttle

    sign_in_throttle.failures.reset()
    # What a test about shutdown, lost executors or the dead-man's switch set
    # in this process must not reach the next test.
    from app.scanning import monitor, runner

    runner.cancel_shutdown()
    runner.disarm_signal_watch()
    monitor._SUSPECTS.clear()
    dispatch._ENDED_HERE.clear()
    with get_sessionmaker()() as db:
        # audit_log is append-only in production; disable its guard triggers only
        # to reset state between tests.
        # (And so are authorization records, which go with the documents.)
        db.execute(text("ALTER TABLE audit_log DISABLE TRIGGER USER"))
        db.execute(text("ALTER TABLE authorizations DISABLE TRIGGER USER"))
        db.execute(text("ALTER TABLE audit_checkpoints DISABLE TRIGGER USER"))
        db.execute(text(f"TRUNCATE {_ALL_TABLES}, audit_checkpoints RESTART IDENTITY CASCADE"))
        db.execute(text("ALTER TABLE audit_checkpoints ENABLE TRIGGER USER"))
        db.execute(text("ALTER TABLE authorizations ENABLE TRIGGER USER"))
        db.execute(text("ALTER TABLE audit_log ENABLE TRIGGER USER"))
        db.commit()


@pytest.fixture(autouse=True)
def _exports_follow_their_schema(monkeypatch) -> None:
    """Every JSON export a test writes is held to the schema it names
    (tests/export_check.py): the schema is a promise to whoever reads the
    export with a program, and the suite is where it is kept."""
    from app.reporting import machine
    from tests import export_check

    def held(make):
        def made(*args, **kwargs):
            body = make(*args, **kwargs)
            found = export_check.problems(body)
            assert not found, "the JSON export does not follow its schema:\n" + "\n".join(
                found[:12]
            )
            return body

        return made

    monkeypatch.setattr(machine, "json_bytes", held(machine.json_bytes))
    monkeypatch.setattr(machine, "delta_json_bytes", held(machine.delta_json_bytes))


@pytest.fixture(autouse=True)
def _enterprise_when_unlicensed(request, monkeypatch) -> None:
    """Most tests exercise features, not licensing, so an install without a
    license runs as Enterprise here. A test that takes the ``community`` fixture
    sees what a real install gets: Community (docs/licensing.md)."""
    if "community" in request.fixturenames:
        return
    from app import entitlements

    monkeypatch.setattr(entitlements, "_UNLICENSED", entitlements.Edition.ENTERPRISE)


@pytest.fixture
def community() -> None:
    """Without a license in force the install runs as Community, as in production."""


@pytest.fixture(autouse=True)
def _no_page_to_ask(request, monkeypatch) -> None:
    """Whether the input tests have a browser — to ask a page what its script
    says, to see what a script-sent form sends — depends on one being
    installed, which a test must not depend on: there is none, but for a
    test that takes the ``asks_pages`` fixture."""
    from app.scanning import input_tests

    there = "asks_pages" in request.fixturenames
    monkeypatch.setattr(input_tests, "has_browser", lambda: there)


@pytest.fixture
def asks_pages() -> None:
    """The scanner has a browser for the input tests to ask."""


@pytest.fixture(autouse=True)
def staging_dir(tmp_path_factory, monkeypatch):
    """Uploads sent in pieces are kept in a directory of the test's own."""
    from app import staging

    root = tmp_path_factory.mktemp("uploads")
    monkeypatch.setattr(staging, "root", lambda: str(root))
    return root


def _records_follow(session: Session) -> None:
    """Keep the authorization records of projects a test writes straight to
    the database.

    A test that sets ``project.allow_private_ips = True`` or adds a ``Target``
    with this session is using a shorthand for what a person does through the
    API: an activation, or an amendment with its document. The gate asks the
    record (app/authorization.py), so the record a real installation would
    hold is written here, when this session commits. Only this session gets
    that help. What a test sends through ``client`` runs in the application's
    own sessions and is held to the record as in production, and the tests of
    the record itself (tests/test_authorization.py) go through the API.
    """
    from sqlalchemy import event, select

    from app import authorization

    @event.listens_for(session, "before_commit")
    def _write(sess: Session) -> None:
        sess.flush()
        projects = sess.scalars(
            select(Project).where(
                Project.status == ProjectStatus.ACTIVE,
                Project.is_sample.is_(False),
                Project.roe_document_id.is_not(None),
            )
        ).all()
        for project in projects:
            record = project.authorization
            scope = authorization.scope_of(sess, project)
            # The sign-in hosts of logins written straight to the database.
            signs_in = sorted(
                set(record.sign_in_hosts or [] if record is not None else [])
                | set(authorization.sign_in_hosts_of(sess, project))
            )
            if (
                record is not None
                and record.scope == scope
                and list(record.sign_in_hosts or []) == signs_in
                and not authorization.exceeded(project, record)
            ):
                continue
            document = sess.get(Document, project.roe_document_id)
            window = (
                (project.window_start, project.window_end)
                if record is None
                else (
                    min(record.window_start, project.window_start),
                    max(record.window_end, project.window_end),
                )
            )
            switched_on = {k: True for k, v in authorization.techniques_of(project).items() if v}
            authorization.issue(
                sess,
                project,
                None,
                origin=authorization.ACTIVATION if record is None else authorization.AMENDMENT,
                document=document,
                terms=authorization.Terms(
                    note="written by the test fixtures",
                    techniques=switched_on,
                    sign_in_hosts=signs_in,
                ),
                scope=scope,
                window=window,
            )


@pytest.fixture
def db() -> Iterator[Session]:
    with get_sessionmaker()() as s:
        _records_follow(s)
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


# ── Phase 1 fixtures ─────────────────────────────────────────────────────────

from datetime import UTC, datetime, timedelta  # noqa: E402

from app.enums import (  # noqa: E402
    ProjectStatus,
    TargetStatus,
    TargetType,
    VerificationMethod,
    VerificationStatus,
)
from app.models import Document, Organization, Project, Target  # noqa: E402


@pytest.fixture
def org(db: Session) -> Organization:
    o = Organization(name="Acme Corp", notes="")
    db.add(o)
    db.commit()
    return o


@pytest.fixture
def make_project(db: Session, org: Organization, make_user):
    def _make(
        *,
        status: ProjectStatus = ProjectStatus.DRAFT,
        with_roe: bool = False,
        window_start: datetime | None = None,
        window_end: datetime | None = None,
        permits: tuple[str, ...] = (),
    ) -> Project:
        """``permits``: techniques the active project's authorization record
        permits beyond what the project has switched on (the names of
        ``app.authorization.TECHNIQUES``): what its signed document allows
        and the team has not yet turned on."""
        creator = db.query(__import__("app.models", fromlist=["User"]).User).first() or make_user(
            Role.LEAD, email="creator@example.test"
        )
        now = datetime.now(UTC)
        eng = Project(
            organization_id=org.id,
            name="Q4 External Assessment",
            window_start=window_start or now - timedelta(hours=1),
            window_end=window_end or now + timedelta(days=7),
            created_by=creator.id,
            status=status,
        )
        if with_roe or status == ProjectStatus.ACTIVE:
            doc = Document(
                kind="roe",
                filename="roe.pdf",
                content_type="application/pdf",
                size=3,
                sha256=hashlib.sha256(b"roe").hexdigest(),
                data=b"roe",
                uploaded_by=creator.id,
            )
            db.add(doc)
            db.flush()
            eng.roe_document_id = doc.id
            eng.roe_signed_by = "Jane Client, CISO"
            eng.roe_signed_on = now.date()
        db.add(eng)
        db.commit()
        if permits and eng.authorization is not None:
            from app import authorization

            authorization.issue(
                db,
                eng,
                None,
                origin=authorization.AMENDMENT,
                document=doc,
                terms=authorization.Terms(
                    note="written by the test fixtures", techniques=dict.fromkeys(permits, True)
                ),
            )
            db.commit()
        return eng

    return _make


@pytest.fixture
def permit(db: Session):
    """Record that a project's authorization permits techniques (their names
    in ``authorization.TECHNIQUES``): what a person does with an amendment and
    its document, before the switch can be turned on through the API. It
    turns nothing on."""

    def _permit(project: Project, *techniques: str) -> None:
        from app import authorization

        assert project.authorization is not None, "an active project has a record"
        authorization.issue(
            db,
            project,
            None,
            origin=authorization.AMENDMENT,
            document=db.get(Document, project.roe_document_id),
            terms=authorization.Terms(
                note="written by the test fixtures", techniques=dict.fromkeys(techniques, True)
            ),
        )
        db.commit()

    return _permit


@pytest.fixture
def name_sign_in_hosts(db: Session):
    """Name hosts as sign-in hosts in a project's authorization on record:
    what a person does with an amendment and its document, before a login
    that signs in there can be saved through the API."""

    def _name(project: Project, *hosts: str) -> None:
        from app import authorization

        record = project.authorization
        assert record is not None, "an active project has a record"
        authorization.issue(
            db,
            project,
            None,
            origin=authorization.AMENDMENT,
            document=db.get(Document, project.roe_document_id),
            terms=authorization.Terms(
                note="written by the test fixtures",
                sign_in_hosts=[*(record.sign_in_hosts or []), *hosts],
            ),
        )
        db.commit()

    return _name


@pytest.fixture
def make_target(db: Session, make_project, make_user):
    def _make(
        *,
        project: Project | None = None,
        verified: bool = False,
        ready: bool = False,
        created_by=None,
    ) -> Target:
        eng = project or make_project(status=ProjectStatus.ACTIVE)
        creator = created_by or db.query(__import__("app.models", fromlist=["User"]).User).first()
        t = Target(
            project_id=eng.id,
            type="web_app",
            label="API",
            base_url="https://api.example.test",
            hostname="api.example.test",
            verification_token="riftscope-site-verification=TESTTOKEN",
            created_by=creator.id,
        )
        if verified or ready:
            t.verification_status = VerificationStatus.VERIFIED
            t.verification_method = VerificationMethod.SIGNED_LETTER
            t.verified_at = datetime.now(UTC)
            t.verified_by = creator.id
        if ready:
            t.status = TargetStatus.READY
        db.add(t)
        db.commit()
        return t

    return _make


class FakeResolver:
    def __init__(self, records: dict[str, list[str]] | None = None) -> None:
        self.records = records or {}

    def txt_records(self, name: str) -> list[str]:
        return self.records.get(name, [])


class FakeFetcher:
    def __init__(self, responses: dict[str, tuple[int, str]] | None = None) -> None:
        self.responses = responses or {}
        # The address policy each fetch was asked to obey, in call order.
        self.policies: list = []

    def get_text(self, url: str, policy=None) -> tuple[int, str]:
        self.policies.append(policy)
        return self.responses.get(url, (404, "not found"))


# ── Phase 2: a deliberately-vulnerable local server for scan tests ───────────

import http.server  # noqa: E402
import threading  # noqa: E402
from urllib.parse import parse_qs, urlsplit  # noqa: E402


class _VulnHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):  # silence
        pass

    def do_GET(self):
        parts = urlsplit(self.path)
        qs = parse_qs(parts.query)
        if parts.path.startswith("/riftscope-probe"):
            body = b"<html>Traceback (most recent call last): File app.py, line 42</html>"
            self.send_response(500)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)
            return
        if parts.path == "/images/":
            body = b"<html><head><title>Index of /images</title></head><body>..</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)
            return
        if parts.path == "/.env":
            # Deliberately exposed secrets file (plain text, not HTML).
            body = b"APP_KEY=base64:Zm9vYmFy\nDB_PASSWORD=s3cr3t\nAWS_SECRET=xyz\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(body)
            return
        # Deliberately vulnerable: unvalidated redirect parameters.
        for redirect_field in ("next", "url", "redirect", "return", "dest", "continue"):
            if redirect_field in qs:
                self.send_response(302)
                self.send_header("Location", qs[redirect_field][0])
                self.end_headers()
                return
        reflected = ""
        for field in ("q", "search", "name", "id"):
            if field in qs:
                reflected = qs[field][0]  # reflected raw, unescaped
                break
        body = f"<html><body>home {reflected}</body></html>".encode()
        self.send_response(200)
        # Deliberately vulnerable: version banner, no security headers,
        # a cookie with no Secure/HttpOnly/SameSite, and wildcard CORS.
        self.send_header("Server", "Apache/2.4.49 (Unix)")
        self.send_header("X-Powered-By", "PHP/7.4.3")
        self.send_header("Set-Cookie", "sid=abc123; Path=/")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def vuln_server() -> Iterator[int]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _VulnHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        server.shutdown()


@pytest.fixture
def make_app(db, make_project, make_user):
    """A mobile app target, as adding its APK to a project leaves it."""

    def _make(*, project=None, package: str = "com.example.app") -> Target:
        project = project or make_project(status=ProjectStatus.ACTIVE)
        creator = db.query(User).first() or make_user(Role.LEAD, email="creator@example.test")
        t = Target(
            project_id=project.id,
            type=TargetType.MOBILE_APP,
            label="Example",
            base_url=f"android://{package}",
            hostname=package,
            created_by=creator.id,
        )
        db.add(t)
        db.commit()
        return t

    return _make
