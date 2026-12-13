"""Migration 0090 (M10): a finding keeps EPSS, the catalogue's day and
version, and the CVSS version of its vector — and the findings that exist are
told what the installed feed and their own vectors say.

The version of a vector: app/cvss_version.py. What is kept of exploitation:
app/exploitation.py, with tests/test_epss.py and tests/test_known_exploited.py
for the places that write it."""

from __future__ import annotations

import importlib.util
import os
import uuid
from datetime import date
from pathlib import Path

import pytest
from sqlalchemy import text

from app import cvss_version
from app.config import get_settings
from app.enums import Confidence, FindingStatus, Priority, ScanEngine, Severity
from app.models import Finding
from app.offline import packages
from app.rbac import Role
from app.scanning import cve_feed
from app.scanning.normalize import RawFinding, cvss_score, normalize
from app.triage import propose_priority
from tests import defpack
from tests.test_epss import EXPLOITATION, SCORED_ON, _sources

API = Path(__file__).resolve().parents[1]
V31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
V30 = "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
V40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
V2 = "AV:N/AC:L/Au:N/C:P/I:P/A:P"


def _migration():
    path = API / "alembic" / "versions" / "0090_finding_exploitation_kept.py"
    spec = importlib.util.spec_from_file_location("m0090", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ── The version of a vector ──────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("vector", "version"),
    [
        (V31, "3.1"),
        (V30, "3.0"),
        (V40, "4.0"),
        (V2, "2.0"),
        ("CVSS:2.0/" + V2, "2.0"),
        (f"  {V31}\n", "3.1"),
        # A version there are no equations for is still what the vector says.
        ("CVSS:5.0/AV:N", "5.0"),
        ("", ""),
        ("high", ""),
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", ""),  # 3.x metrics, no label
        (None, ""),
        (7.5, ""),
    ],
)
def test_the_version_is_the_one_the_vector_declares(vector, version) -> None:
    assert cvss_version.declared(vector) == version
    assert len(cvss_version.declared(vector)) <= cvss_version.MAX


def test_every_vector_that_scores_has_a_version() -> None:
    """What the store scores (app/scanning/normalize.py) and what it labels
    agree: no vector gets a score and no version."""
    for vector in (V31, V30, V40, V2, "CVSS:2.0/" + V2):
        assert cvss_score(vector) is not None and cvss_version.declared(vector)
    assert cvss_version.label("3.0") == "CVSS 3.0" and cvss_version.label("") == "CVSS"


def _finding(db, target, **kw) -> Finding:
    f = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint="fp-" + uuid.uuid4().hex[:12],
        title=kw.pop("title", "A finding"),
        description="d",
        severity=kw.pop("severity", Severity.MEDIUM),
        confidence=kw.pop("confidence", Confidence.MEDIUM),
        engine=ScanEngine.BASELINE,
        cwe="CWE-1395",
        endpoint="/",
        evidence="e",
        status=kw.pop("status", FindingStatus.OPEN),
        **kw,
    )
    db.add(f)
    db.commit()
    return f


def test_a_vector_is_never_stored_without_its_version(db, make_target) -> None:
    target = make_target(ready=True)
    f = _finding(db, target, cvss_vector=V30, cvss_score=6.1)
    assert f.cvss_version == "3.0" and f.cvss3_shown_version == "3.0"
    # Whoever writes the vector next writes its version with it.
    f.cvss_vector = V2
    db.commit()
    db.refresh(f)
    assert f.cvss_version == "2.0"
    f.cvss_vector = ""
    db.commit()
    db.refresh(f)
    assert f.cvss_version == ""
    # A person's own rating is 3.1, whatever the engine's vector is.
    f.cvss_vector, f.person_cvss3_vector, f.person_cvss3_score = V40, V31, 9.8
    assert (f.cvss_version, f.cvss3_shown_version, f.cvss3_shown_vector) == ("4.0", "3.1", V31)
    assert _finding(db, target, title="No vector").cvss_version == ""


def test_a_scan_stores_the_version_and_follows_the_engine(db, make_target) -> None:
    from app.scanning.runner import upsert_findings

    target = make_target(ready=True)

    def store(vector: str) -> Finding:
        raw = RawFinding(
            title="Reflected input",
            description="d",
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            cwe="CWE-79",
            owasp_category="A03:2021",
            cvss_vector=vector,
            endpoint="/search",
        )
        upsert_findings(
            db,
            project_id=target.project_id,
            target_id=target.id,
            findings=[normalize(raw, str(target.id))],
        )
        db.commit()
        return db.query(Finding).filter(Finding.target_id == target.id).one()

    assert (store(V30).cvss_version, store(V31).cvss_version) == ("3.0", "3.1")
    assert store(V2).cvss_version == "2.0"


def test_a_report_names_a_rating_by_its_version_and_prints_its_vector(db, make_target) -> None:
    """A 2.0 vector an import gave is not printed as "CVSS 3.x": the technical
    report, the Word report and the JSON export say 2.0, with the vector."""
    import io
    import json

    from docx import Document

    from app.models import Project, User
    from app.reporting import docx_report, machine
    from app.reporting import html as html_r
    from app.reporting.dataset import build_dataset
    from tests import export_check

    target = make_target(ready=True)
    # Confirmed: a finding of the report's body, not a lead.
    kept = {"status": FindingStatus.CONFIRMED}
    _finding(db, target, title="From an old advisory", cvss_vector=V2, cvss_score=7.5, **kept)
    _finding(db, target, title="From an engine", cvss_vector=V30, cvss_score=6.1, **kept)
    _finding(
        db,
        target,
        title="Rated by a tester",
        cvss_vector=V30,
        cvss_score=6.1,
        person_cvss3_vector=V31,
        person_cvss3_score=9.8,
        **kept,
    )
    _finding(db, target, title="No rating beside", **kept)
    db.expire_all()  # read back as stored (the fixture leaves plain strings in place)
    project = db.get(Project, target.project_id)
    data = build_dataset(db, project, "en", db.query(User).first())
    rows = {f["title"]: f for f in data["findings"]}
    assert {title: f["cvss3_version"] for title, f in rows.items()} == {
        "From an old advisory": "2.0",
        "From an engine": "3.0",
        "Rated by a tester": "3.1",
        "No rating beside": "",
    }
    page = html_r.render_html(data, "technical", "en")
    doc = Document(io.BytesIO(docx_report.render_docx(data, "technical", "en")))
    word = "\n".join(c.text for t in doc.tables for row in t.rows for c in row.cells)
    for text_ in (page, word):
        assert "CVSS 2.0 · source" in text_ and "CVSS 3.0" in text_ and "CVSS 3.1" in text_
        assert "CVSS 3.x" not in text_
        assert V2 in text_ and V30 in text_ and V31 in text_
    assert f"7.5 · {V2}" in word and f"9.8 · {V31}" in word
    # The manifest counts each rating under the version it is in.
    ratings = {e["version"]: e["findings"] for e in data["standards"] if e["standard"] == "cvss"}
    assert (ratings["2.0"], ratings["3.0"], ratings["3.1"]) == (1, 1, 1)
    exported = json.loads(machine.json_bytes(export_check.whole(data)))
    assert {f["title"]: f["cvss3_version"] for f in exported["findings"]} == {
        title: f["cvss3_version"] for title, f in rows.items()
    }


def test_the_manifest_names_epss_by_the_model_its_scores_are_of() -> None:
    from app import mappings
    from app.reporting import firm_text

    def row(epss: dict | None) -> dict:
        return {"cvss3_vector": "", "cvss4_vector": "", "mappings": [], "cwe": "", "epss": epss}

    kept = {"known": True, "scored_on": "2026-11-27", "model_version": "v2026.06.15"}
    data = {
        "findings": [
            row(kept),
            row({**kept, "scored_on": "2026-12-06"}),
            # Scored by a feed that did not say which model.
            row({"known": True, "scored_on": "2026-10-01", "model_version": ""}),
            row({"known": False, "model_version": ""}),
            row(None),
        ]
    }
    data["standards"] = mappings.manifest(data)
    epss = [e for e in data["standards"] if e["standard"] == "epss"]
    assert [(e["version"], e["findings"], e["as_of"]) for e in epss] == [
        ("", 1, "2026-10-01"),
        ("v2026.06.15", 2, "2026-12-06"),
    ]
    printed = [r for r in firm_text.standards_rows(data, "en") if r["title"] == "EPSS"]
    assert printed[0]["version"] == "—" and "did not say" in printed[0]["about"]
    assert printed[1]["version"] == "v2026.06.15" and "model version shown" in printed[1]["about"]
    assert "scores as of 2026-12-06" in printed[1]["source"]


def test_findings_that_exist_are_told_the_version_of_their_vector(db, make_target) -> None:
    """Migration 0090's statement over rows as the versions before it left
    them: the same answer the engine gives a new vector."""
    migration = _migration()
    target = make_target(ready=True)
    vectors = [V31, V30, V40, V2, "CVSS:2.0/" + V2, f" {V31}", "high", "CVSS:5.0/AV:N", ""]
    rows = [_finding(db, target, title=f"f{i}", cvss_vector=v) for i, v in enumerate(vectors)]
    db.execute(text("UPDATE findings SET cvss_version = ''"))
    db.execute(text(migration.CVSS_VERSION))
    db.execute(text(migration.CVSS_VERSION))  # twice changes nothing more
    for row, vector in zip(rows, vectors, strict=True):
        db.refresh(row)
        assert row.cvss_version == cvss_version.declared(vector), vector
    told = [r.cvss_version for r in rows]
    assert told == ["3.1", "3.0", "4.0", "2.0", "2.0", "3.1", "", "5.0", ""]


# ── What the installed feed says of the findings that exist ──────────────────


@pytest.fixture
def installed(tmp_path, monkeypatch, client, make_user, login):
    """The feed installed from a signed package, as an installation has it."""
    from tests.test_definitions import _import, _license, _results

    monkeypatch.setattr(get_settings(), "offline_data_dir", str(tmp_path / "offline"))
    packages.forget_parsed()
    login(make_user(Role.ADMIN))
    _license(client)
    got = _results(
        _import(
            client,
            defpack.package(
                "cve-db",
                {cve_feed.EXPLOITATION_FILE: EXPLOITATION, cve_feed.SOURCES_FILE: _sources()},
            ),
        )
    )
    assert got["cve-db"]["outcome"] == "installed", got


CATALOGUE = ("2026.11.27", date(2026, 11, 27))
MODEL = "v2026.06.15"


def _old_findings(db, target) -> dict[str, uuid.UUID]:
    """Findings as the versions before 0090 left them: a flag at most."""
    p3 = propose_priority(Severity.MEDIUM, Confidence.MEDIUM)
    rows = {
        # Filed by an engine and flagged by its last run.
        "flagged": _finding(
            db, target, cve="CVE-2021-44228", known_exploited=True, priority=Priority.P2
        ),
        # Filed by an engine whose last run found no mark: its flag is its run's.
        "engine": _finding(db, target, cve="CVE-2014-0160", priority=p3),
        # Written by a person: never held against the catalogue.
        "person": _finding(db, target, cve="CVE-2014-0160", is_manual=True, priority=p3),
        # … whose priority a person chose.
        "chosen": _finding(db, target, cve="cve-2014-0160", is_manual=True, priority=Priority.P4),
        # Scored and not listed; several CVEs; listed and not scored.
        "scored": _finding(db, target, cve="CVE-2019-11358, CVE-2020-11022"),
        "listed": _finding(db, target, cve="CVE-2099-0001", is_manual=True, priority=p3),
        # A CVE the feed has nothing of, and no CVE.
        "unknown": _finding(db, target, cve="CVE-2023-0001", is_manual=True, priority=p3),
        "plain": _finding(db, target, cvss_vector=V30),
    }
    return {name: f.id for name, f in rows.items()}


def _told(db, ids: dict[str, uuid.UUID]) -> None:
    db.expire_all()
    got = {name: db.get(Finding, i) for name, i in ids.items()}

    def epss(f: Finding) -> tuple:
        return (f.epss_score, f.epss_percentile, f.epss_model_version, f.epss_scored_on)

    def catalogue(f: Finding) -> tuple:
        return (f.known_exploited, f.kev_added_on, f.kev_catalog_version, f.kev_catalog_date)

    assert epss(got["flagged"]) == (0.99999, 1.0, MODEL, SCORED_ON)
    assert catalogue(got["flagged"]) == (True, date(2021, 12, 10), *CATALOGUE)
    assert got["flagged"].priority == Priority.P2
    # An engine's finding keeps the flag of its last run; the score is kept.
    assert epss(got["engine"]) == (0.99999, 0.99998, MODEL, SCORED_ON)
    assert catalogue(got["engine"]) == (False, None, "", None)
    assert got["engine"].priority == Priority.P3
    # A person's finding is flagged, and its proposal goes a band up.
    assert catalogue(got["person"]) == (True, date(2022, 5, 4), *CATALOGUE)
    assert got["person"].priority == Priority.P2
    assert catalogue(got["chosen"]) == (True, date(2022, 5, 4), *CATALOGUE)
    assert got["chosen"].priority == Priority.P4  # a person's choice stays
    assert epss(got["scored"]) == (0.99215, 0.99963, MODEL, SCORED_ON)
    assert catalogue(got["scored"]) == (False, None, "", None)
    assert epss(got["listed"]) == (None, None, "", None)
    assert catalogue(got["listed"]) == (True, date(2026, 11, 27), *CATALOGUE)
    for name in ("unknown", "plain"):
        assert epss(got[name]) == (None, None, "", None), name
        assert catalogue(got[name]) == (False, None, "", None), name
    assert got["unknown"].priority == Priority.P3
    assert got["plain"].cvss_version == "3.0"


def test_findings_that_exist_are_told_what_the_installed_feed_says(
    installed, db, make_target
) -> None:
    migration = _migration()
    ids = _old_findings(db, make_target(ready=True))
    assert migration.fill_in(db.connection()) == 6
    db.commit()
    _told(db, ids)
    # A second run finds the same and changes nothing.
    migration.fill_in(db.connection())
    db.commit()
    _told(db, ids)


def test_with_no_feed_installed_nothing_is_filled_in(
    db, make_target, tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(get_settings(), "offline_data_dir", str(tmp_path / "offline"))
    target = make_target(ready=True)
    f = _finding(db, target, cve="CVE-2021-44228", known_exploited=True)
    assert _migration().fill_in(db.connection()) == 0
    db.refresh(f)
    assert (f.known_exploited, f.epss_score, f.kev_added_on) == (True, None, None)


def test_the_downgrade_drops_the_columns_and_the_upgrade_fills_them_again(
    installed, db, make_target
) -> None:
    """Both directions as ``alembic`` runs them, over findings in place."""
    from alembic.config import Config

    from alembic import command
    from app.db import get_engine

    def columns() -> set[str]:
        with get_engine().connect() as conn:
            return {
                row[0]
                for row in conn.execute(
                    text(
                        "SELECT column_name FROM information_schema.columns "
                        "WHERE table_name = 'findings'"
                    )
                )
            }

    added = {name for name, _kind, _default in _migration()._COLUMNS}
    assert len(added) == 8 and added <= columns()
    ids = _old_findings(db, make_target(ready=True))
    count = db.query(Finding).count()
    db.close()
    cfg = Config(os.path.join(API, "alembic.ini"))
    try:
        command.downgrade(cfg, "0089")
        assert not added & columns()
        with get_engine().connect() as conn:
            assert conn.execute(text("SELECT count(*) FROM findings")).scalar() == count
    finally:
        command.upgrade(cfg, "head")
    assert added <= columns()
    _told(db, ids)
