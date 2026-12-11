"""deploy/backup.sh and deploy/restore.sh, run for real against a database of
their own on the test server.

The scripts address the stack through ``RS_COMPOSE``. Here that is a stand-in
which runs, on this machine, what the scripts would have run in the ``db`` and
``api`` containers: the same pg_dump, pg_restore, psql, tar and
``python -m app.atrest``. What this does not exercise is Docker itself (the
containers, their volumes, stopping and starting services)."""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg
import pytest
from sqlalchemy.engine import make_url

from app.config import get_settings

ROOT = Path(__file__).resolve().parents[2]
API = ROOT / "api"
KEY_A = "a" * 40
KEY_B = "b" * 40
MARK = "KESTREL-BACKUP-4410"

# What a `docker compose` command line asks for, done here.
STAND_IN = r"""#!/usr/bin/env python3
import os, subprocess, sys

args = sys.argv[1:]
env = dict(os.environ)


def run(command, cwd=None):
    sys.exit(subprocess.run(command, cwd=cwd, env=env).returncode)


if args[:1] in (["stop"], ["start"]):
    with open(os.environ["STAND_IN_LOG"], "a") as log:
        log.write(" ".join(args) + "\n")
    sys.exit(0)
if args[:1] == ["ps"]:
    sys.exit(0)  # no worker in this stack
if args[:2] == ["exec", "-T"]:
    service, command = args[2], args[3:]
elif args[:1] == ["run"]:
    rest = [a for a in args[1:] if a not in ("--rm", "-T", "--no-deps")]
    assert rest[0] == "--entrypoint", rest
    service, command = rest[2], [rest[1], *rest[3:]]
else:
    sys.exit(f"stand-in: not understood: {args}")
if service == "api":
    if command[0] == "python":
        command[0] = os.environ["STAND_IN_PYTHON"]
    run(command, cwd=os.environ["STAND_IN_API"])
run(command)
"""


def _database(name: str | None = None):
    url = make_url(get_settings().database_url)
    return psycopg.connect(
        host=url.host,
        port=url.port or 5432,
        user=url.username,
        password=url.password,
        dbname=name or url.database,
        autocommit=True,
    )


@pytest.fixture
def stack(tmp_path):
    """A database and a content directory of their own, and the environment
    the scripts run in."""
    for tool in ("pg_dump", "pg_restore", "psql", "sha256sum", "tar"):
        if shutil.which(tool) is None:
            pytest.skip(f"no {tool} on this machine")
    url = make_url(get_settings().database_url)
    name = f"riftscope_backup_{uuid.uuid4().hex[:10]}"
    with _database() as admin:
        try:
            admin.execute(f'CREATE DATABASE "{name}"')
        except psycopg.errors.InsufficientPrivilege:
            pytest.skip("the test role may not create a database")
    content = tmp_path / "content"
    (content / "templates").mkdir(parents=True)
    (content / "templates" / "custom.yaml").write_text(f"id: {MARK}-template\n")
    stand_in = tmp_path / "compose"
    stand_in.write_text(STAND_IN)
    stand_in.chmod(stand_in.stat().st_mode | stat.S_IXUSR)
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "RS_COMPOSE": str(stand_in),
        "STAND_IN_PYTHON": sys.executable,
        "STAND_IN_API": str(API),
        "STAND_IN_LOG": str(tmp_path / "services.log"),
        # What the db container has…
        "POSTGRES_USER": url.username or "",
        "POSTGRES_DB": name,
        "PGPASSWORD": url.password or "",
        "PGHOST": url.host or "localhost",
        "PGPORT": str(url.port or 5432),
        # …and the api container.
        "RS_OFFLINE_DATA_DIR": str(content),
        "RS_ENV": "development",
        "RS_SECRET_KEY": "s" * 40,
        "RS_DATA_KEY": KEY_A,
        "RS_DATABASE_URL": str(url.set(database=name).render_as_string(hide_password=False)),
    }
    with _database(name) as db:
        db.execute("CREATE TABLE alembic_version (version_num varchar(32) NOT NULL)")
        db.execute("INSERT INTO alembic_version VALUES ('0085')")
        db.execute("CREATE TABLE findings (id int PRIMARY KEY, title text)")
        db.execute("INSERT INTO findings VALUES (1, %s)", (f"{MARK}-finding",))
    try:
        yield {"env": env, "name": name, "content": content, "tmp": tmp_path}
    finally:
        with _database() as admin:
            admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


def _run(stack, script: str, *args: str, **more: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        ["sh", str(ROOT / "deploy" / script), *args],  # noqa: S607
        cwd=stack["tmp"],
        env={**stack["env"], **more},
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )


def _backup(stack, *args: str, **more: str) -> Path:
    done = _run(stack, "backup.sh", str(stack["tmp"] / "backups"), *args, **more)
    assert done.returncode == 0, done.stdout + done.stderr
    (made,) = [p for p in (stack["tmp"] / "backups").iterdir() if p not in stack.get("seen", [])]
    stack.setdefault("seen", []).append(made)
    return made


def _titles(stack) -> list[str]:
    with _database(stack["name"]) as db:
        return [row[0] for row in db.execute("SELECT title FROM findings ORDER BY id")]


def _change_everything(stack) -> None:
    with _database(stack["name"]) as db:
        db.execute("UPDATE findings SET title = 'changed since the backup'")
        db.execute("INSERT INTO findings VALUES (2, 'added since the backup')")
    shutil.rmtree(stack["content"] / "templates")
    (stack["content"] / "added-since.txt").write_text("x")


def _manifest(directory: Path) -> dict[str, str]:
    return dict(
        line.split("=", 1)
        for line in (directory / "MANIFEST").read_text().splitlines()
        if "=" in line
    )


def _resign(directory: Path) -> None:
    """MANIFEST with the checksums of the files as they now are: what someone
    who changed a file would also change."""
    lines = [line for line in (directory / "MANIFEST").read_text().splitlines() if "=" in line]
    for file in sorted(directory.iterdir()):
        if file.name != "MANIFEST":
            lines.append(f"{hashlib.sha256(file.read_bytes()).hexdigest()}  {file.name}")
    (directory / "MANIFEST").write_text("\n".join(lines) + "\n")


def test_a_backup_is_encrypted_and_restores(stack) -> None:
    """Roadmap P0-11's second proof: restore from an encrypted backup."""
    made = _backup(stack)
    assert sorted(p.name for p in made.iterdir()) == [
        "MANIFEST",
        "content.tar.gz.enc",
        "database.dump.enc",
    ]
    manifest = _manifest(made)
    assert manifest["encrypted"] == "yes" and manifest["database_revision"] == "0085"
    assert len(manifest["data_key"]) == 12
    for file in ("database.dump.enc", "content.tar.gz.enc"):
        data = (made / file).read_bytes()
        # Not a dump, not an archive, and named for the data key.
        assert data.startswith(b"RSB1" + manifest["data_key"].encode())
        assert MARK.encode() not in data
        assert hashlib.sha256(data).hexdigest() in (made / "MANIFEST").read_text()
        assert stat.S_IMODE((made / file).stat().st_mode) == 0o600

    _change_everything(stack)
    done = _run(stack, "restore.sh", str(made), "--yes")
    assert done.returncode == 0, done.stdout + done.stderr
    assert _titles(stack) == [f"{MARK}-finding"]
    assert (stack["content"] / "templates" / "custom.yaml").read_text() == f"id: {MARK}-template\n"
    assert not (stack["content"] / "added-since.txt").exists()
    # The api was stopped for it and started again.
    assert Path(stack["env"]["STAND_IN_LOG"]).read_text().split() == ["stop", "api", "start", "api"]


def test_a_backup_that_does_not_open_is_refused_before_anything_is_replaced(stack) -> None:
    made = _backup(stack)
    _change_everything(stack)
    now = _titles(stack)

    def refused(directory: Path, says: str, **env: str) -> None:
        done = _run(stack, "restore.sh", str(directory), "--yes", **env)
        assert done.returncode != 0 and says in done.stdout + done.stderr, done.stdout + done.stderr
        assert _titles(stack) == now and (stack["content"] / "added-since.txt").exists()
        assert not Path(stack["env"]["STAND_IN_LOG"]).exists()  # nothing was stopped

    # Under another data key.
    refused(made, "does not hold", RS_DATA_KEY=KEY_B)
    # Cut short, the checksum in MANIFEST still the old one…
    cut = stack["tmp"] / "cut"
    shutil.copytree(made, cut)
    whole = (cut / "database.dump.enc").read_bytes()
    (cut / "database.dump.enc").write_bytes(whole[:-200])
    refused(cut, "FAILED")
    # …and with MANIFEST made to match.
    _resign(cut)
    refused(cut, "cut short")
    # One byte changed, MANIFEST made to match.
    changed = stack["tmp"] / "changed"
    shutil.copytree(made, changed)
    (changed / "content.tar.gz.enc").write_bytes(
        (made / "content.tar.gz.enc").read_bytes()[:-1] + b"\x00"
    )
    _resign(changed)
    refused(changed, "changed or damaged")
    # Not said twice.
    done = _run(stack, "restore.sh", str(made))
    assert done.returncode == 2 and "--yes" in done.stderr

    # With an earlier key listed, the backup taken under it restores.
    done = _run(
        stack, "restore.sh", str(made), "--yes", RS_DATA_KEY=KEY_B, RS_DATA_KEY_PREVIOUS=KEY_A
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert _titles(stack) == [f"{MARK}-finding"]


def test_a_plain_backup_is_still_made_when_asked_and_still_restores(stack) -> None:
    made = _backup(stack, "--plain")
    assert sorted(p.name for p in made.iterdir()) == ["MANIFEST", "content.tar.gz", "database.dump"]
    assert _manifest(made)["encrypted"] == "no"
    assert (made / "database.dump").read_bytes().startswith(b"PGDMP")
    _change_everything(stack)
    done = _run(stack, "restore.sh", str(made), "--yes")
    assert done.returncode == 0, done.stdout + done.stderr
    assert _titles(stack) == [f"{MARK}-finding"]
    assert (stack["content"] / "templates" / "custom.yaml").exists()

    done = _run(stack, "backup.sh", "--nonsense")
    assert done.returncode == 2 and "usage" in done.stderr


def test_a_dump_that_fails_is_not_passed_off_as_a_backup(stack) -> None:
    """The dump is piped into the encryption: its failure must still fail
    the backup."""
    done = _run(stack, "backup.sh", str(stack["tmp"] / "backups"), POSTGRES_DB="no_such_database")
    assert done.returncode != 0


# ── Backups past their period (RS_BACKUP_KEEP_DAYS) ──────────────────────────


def _earlier_backups(stack) -> dict[str, Path]:
    """What a backup directory holds after some years: backups this script
    made, and things that only look like them."""
    root = stack["tmp"] / "backups"
    root.mkdir(exist_ok=True)
    recent = (datetime.now(UTC) - timedelta(days=3)).strftime("riftscope-%Y%m%dT%H%M%SZ")
    made = {
        "old": root / "riftscope-20200101T000000Z",
        "older": root / "riftscope-20190615T120000Z",
        "recent": root / recent,
        "no_manifest": root / "riftscope-20200202T000000Z",
        "other_name": root / "riftscope-20200303T000000Z-keep",
        "elsewhere": stack["tmp"] / "elsewhere",
    }
    for name, path in made.items():
        path.mkdir()
        (path / "database.dump.enc").write_bytes(b"x")
        if name != "no_manifest":
            (path / "MANIFEST").write_text("taken_at=then\n")
    # A link named as a backup is, to what it points at, not this script's.
    made["link"] = root / "riftscope-20200404T000000Z"
    made["link"].symlink_to(made["elsewhere"], target_is_directory=True)
    stack.setdefault("seen", []).extend(made.values())
    return made


def _with_an_audit_log(stack) -> None:
    """The audit log's table, in the stand-in's database."""
    from sqlalchemy import create_engine

    from app.models import AuditLog

    engine = create_engine(stack["env"]["RS_DATABASE_URL"])
    try:
        AuditLog.__table__.create(engine)
    finally:
        engine.dispose()


def test_backups_are_kept_for_good_unless_a_period_is_set(stack) -> None:
    earlier = _earlier_backups(stack)
    _backup(stack)
    _backup(stack, RS_BACKUP_KEEP_DAYS="0")
    assert all(path.exists() for path in earlier.values())


def test_backups_past_their_period_go_and_the_audit_log_says_which(stack) -> None:
    earlier = _earlier_backups(stack)
    _with_an_audit_log(stack)
    made = _backup(stack, RS_BACKUP_KEEP_DAYS="30")
    gone = {name for name, path in earlier.items() if not path.exists()}
    assert gone == {"old", "older"}
    # What the link pointed at is where it was, and so is the backup just made.
    assert (earlier["elsewhere"] / "MANIFEST").exists() and (made / "MANIFEST").exists()
    with _database(stack["name"]) as db:
        rows = db.execute(
            "SELECT action, entity_type, entity_id, actor_id, details FROM audit_log"
        ).fetchall()
    assert rows == [
        (
            "retention.sweep",
            "system",
            "backups",
            None,
            {
                "class": "backup",
                "days": 30,
                "removed": {"backups": 2},
                "names": ["riftscope-20190615T120000Z", "riftscope-20200101T000000Z"],
            },
        )
    ]
    # Nothing left to remove: nothing more is written.
    done = _run(stack, "backup.sh", str(stack["tmp"] / "backups"), RS_BACKUP_KEEP_DAYS="30")
    assert done.returncode == 0 and "No backup in" in done.stdout
    with _database(stack["name"]) as db:
        assert db.execute("SELECT count(*) FROM audit_log").fetchone() == (1,)


def test_nothing_is_removed_where_the_removal_could_not_be_written_down(stack) -> None:
    earlier = _earlier_backups(stack)  # and no audit log in this database
    done = _run(stack, "backup.sh", str(stack["tmp"] / "backups"), RS_BACKUP_KEEP_DAYS="30")
    assert done.returncode == 4, done.stdout + done.stderr
    assert "were NOT removed" in done.stderr
    assert all(path.exists() for path in earlier.values())
    # The backup itself was made.
    new = [p for p in (stack["tmp"] / "backups").iterdir() if p not in stack["seen"]]
    assert len(new) == 1 and (new[0] / "MANIFEST").exists()


@pytest.mark.parametrize("days", ["soon", "-1", "3 days", "1.5"])
def test_a_period_that_is_no_number_of_days_makes_no_backup(stack, days) -> None:
    done = _run(stack, "backup.sh", str(stack["tmp"] / "backups"), RS_BACKUP_KEEP_DAYS=days)
    assert done.returncode == 2 and "RS_BACKUP_KEEP_DAYS" in done.stderr
    assert not (stack["tmp"] / "backups").exists()


def test_the_command_that_writes_it_down_takes_only_this_script_s_names() -> None:
    from app import retention

    for argv in (
        ["backups-removed", "--days", "0", "riftscope-20200101T000000Z"],
        ["backups-removed", "--days", "30", "../../etc"],
        ["backups-removed", "--days", "30", "riftscope-20200101T000000Z", "x"],
        ["backups-removed", "--days", "30"],
    ):
        with pytest.raises(SystemExit) as refused:
            retention.main(argv)
        assert refused.value.code == 2
