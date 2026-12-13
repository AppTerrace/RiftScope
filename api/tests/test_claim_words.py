"""The two claim words are written nowhere (app/claims.py, docs/adr/0004).

The owner's first rule for the standards programme: the product shows the
mapping and the evidence, and never says that a system meets a standard or
that somebody attested to it. Three things hold that:

- nothing in the repository has either word, in English or Bahasa Indonesia,
  outside the sentences of other parties listed in ``claims.QUOTED``;
- every string a report can print, in both languages, is clear of them;
- a report whose person-written text has one is not released.

The words themselves are taken from ``app.claims``: this file does not spell
them either.
"""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest

from app import claims, signoff
from app.enums import Confidence, FindingStatus, ScanEngine, Severity
from app.models import Finding, Report
from app.rbac import Role
from app.reporting import delta, wording
from app.reporting.i18n import _STRINGS as STRINGS

ROOT = Path(__file__).resolve().parents[2]
MEETS, ATTESTED = claims.WORDS["en"]
ID_MEETS, ID_ATTESTED, *_ = claims.WORDS["id"]

# Not searched: what is not this product's text. Lockfiles and build output
# name packages; a recorded fixture is a third-party tool's output kept as the
# tool wrote it, and a test's stand-in for it.
_SKIP_DIRS = {
    ".git",
    "node_modules",
    "dist",
    "build",
    ".venv",
    "__pycache__",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    "playwright-report",
    "test-results",
}
_SKIP_FILES = {"uv.lock", "pnpm-lock.yaml", "package-lock.json"}
# Fixtures are other people's files. A worktree an assistant session makes
# under .claude/ is another checkout of this repository, checked by its own
# run of this test; it is never tracked here (.gitignore).
_SKIP_UNDER = ("api/tests/fixtures/", ".claude/worktrees/")
_TEXT = {
    ".py", ".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".cfg", ".ini", ".sh", ".cjs",
    ".mjs", ".js", ".jsx", ".ts", ".tsx", ".css", ".html", ".j2", ".jinja", ".conf", ".sql",
    ".csv", ".xml", ".svg", ".env", ".example", "",
}  # fmt: skip


def _files() -> list[Path]:
    found: list[Path] = []
    for folder, dirs, names in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for name in names:
            path = Path(folder) / name
            rel = path.relative_to(ROOT).as_posix()
            if name in _SKIP_FILES or rel.startswith(_SKIP_UNDER):
                continue
            if path.suffix.lower() in _TEXT and path.stat().st_size < 4_000_000:
                found.append(path)
    return found


def test_the_repository_writes_neither_word() -> None:
    files = _files()
    # The search is over the product: the API, the web app, the guides.
    names = {p.relative_to(ROOT).as_posix() for p in files}
    for expected in ("README.md", "api/app/reporting/i18n.py", "api/app/compliance.py"):
        assert expected in names
    assert any(n.startswith("web/src/") for n in names)
    assert any(n.startswith("docs/guide/") for n in names)
    written: list[str] = []
    for path in files:
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            for hit in claims.find(line):
                written.append(f"{path.relative_to(ROOT)}:{n}: {hit.excerpt}")
    assert not written, "claim words in the repository:\n" + "\n".join(written[:40])


def test_every_report_string_is_clear_in_both_languages() -> None:
    assert len(STRINGS) > 300
    for key, by_lang in STRINGS.items():
        for lang, text in by_lang.items():
            assert not claims.has(text), f"report string {key} ({lang})"


def test_the_control_titles_a_report_prints_are_clear_or_quoted() -> None:
    """A control's title is the standard's own wording. One that has a claim
    word is printed only if it is listed in ``claims.QUOTED`` with its
    source, which is a decision a person takes."""
    from app import compliance
    from app.reporting import compliance_text

    seen = 0
    for framework in compliance.FRAMEWORKS:
        for lang in ("en", "id"):
            assert not claims.has(compliance_text.label(framework, lang))
            for control in compliance.CONTROLS[framework]:
                seen += 1
                title = compliance_text.title(framework, control, lang)
                assert not claims.has(title), f"{framework} {control} ({lang}): {title}"
    assert seen > 50


@pytest.mark.parametrize(
    ("text", "words"),
    [
        (f"The site is PCI DSS {MEETS}.", [MEETS]),
        (f"Non-{MEETS} with 8.3.6; not {ATTESTED.upper()}.", [f"Non-{MEETS}", ATTESTED.upper()]),
        (f"un{ATTESTED} and non{MEETS}", [f"un{ATTESTED}", f"non{MEETS}"]),
        (f"Sistem ini {ID_MEETS} terhadap PCI DSS, telah {ID_ATTESTED}.", [ID_MEETS, ID_ATTESTED]),
        # Nouns claim nothing, and a word inside a longer one is another word.
        ("Compliance mapping; kepatuhan; the TLS certificate; sertifikat; certification.", []),
        (f"{MEETS}ly", []),
        ("", []),
    ],
)  # fmt: skip
def test_find_reads_the_adjectives_and_leaves_the_nouns(text: str, words: list[str]) -> None:
    assert [hit.word for hit in claims.find(text)] == words
    assert claims.has(text) is bool(words)


def test_a_quoted_notice_of_another_party_is_read_past() -> None:
    whose, notice = claims.QUOTED[0]
    assert whose.startswith("NVD")
    assert claims.find(f"| CVE records | {notice} |") == []
    # Only the sentence as its owner wrote it: the same word beside it counts.
    assert len(claims.find(f"{notice} We are {ATTESTED}.")) == 1
    assert notice in (ROOT / "THIRD-PARTY-NOTICES.md").read_text(encoding="utf-8")


# ── at release ───────────────────────────────────────────────────────────────


def _finding(db, target, title: str, **over) -> Finding:
    """A finding of a report's body: with something behind it and signed off
    (app/signoff.py), so that a release is refused for its words alone."""
    fields = {
        "evidence": "The form took a one-letter password",
        "signed_off_at": datetime.now(UTC),
        "signed_off_origin": signoff.PERSON,
        **over,
    }
    row = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint="fp-" + uuid.uuid4().hex[:12],
        title=title,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        engine=ScanEngine.BASELINE,
        cwe="CWE-521",
        endpoint="/account",
        status=FindingStatus.OPEN,
        **fields,
    )
    db.add(row)
    db.commit()
    return row


def _gen(client, project_id, fmt="json", lang="en"):
    made = client.post(
        f"/api/projects/{project_id}/reports",
        json={"kind": "technical", "format": fmt, "lang": lang},
    )
    assert made.status_code in (200, 201), made.text
    return made.json()


def _release(client, report_id):
    return client.post(f"/api/reports/{report_id}/release")


@pytest.fixture
def scene(db, make_user, make_target, login):
    lead = make_user(Role.LEAD)
    target = make_target(ready=True)
    login(lead)
    return lead, target


def test_a_report_whose_finding_text_has_a_claim_word_is_not_released_until_reworded(
    client, db, scene
) -> None:
    _lead, target = scene
    finding = _finding(db, target, "Weak password rule", is_manual=True)
    finding.impact = f"The portal is therefore not PCI DSS {MEETS}."
    db.commit()
    first = _gen(client, target.project_id)
    refused = _release(client, first["id"])
    assert refused.status_code == 409, refused.text
    detail = refused.json()["detail"]
    assert f'"{MEETS}"' in detail and 'the impact of the finding "Weak password rule"' in detail
    assert "generate the report again" in detail
    db.expire_all()
    assert db.get(Report, uuid.UUID(first["id"])).released_at is None

    edited = client.patch(
        f"/api/findings/{finding.id}/text",
        json={"impact": "The password rule falls short of what PCI DSS 8.3.6 asks."},
    )
    assert edited.status_code == 200, edited.text
    # Editing the source cannot remove a claim from bytes already generated.
    still_refused = _release(client, first["id"])
    assert still_refused.status_code == 409 and still_refused.json()["detail"] == detail
    second = _gen(client, target.project_id)
    assert second["version"] == 2
    assert _release(client, second["id"]).status_code == 200


def test_a_lead_a_person_wrote_is_read_as_a_finding_of_the_body_is(client, db, scene) -> None:
    _lead, target = scene
    # Written by hand with nothing behind it and signed off by nobody: a lead.
    # The report prints it among its leads, so its words are read too.
    _finding(
        db,
        target,
        f"The portal is not {ATTESTED}",
        is_manual=True,
        evidence="",
        signed_off_at=None,
        signed_off_origin="",
    )
    made = _gen(client, target.project_id)
    assert made["finding_count"] == 0 and made["held"] is None
    refused = _release(client, made["id"])
    assert refused.status_code == 409, refused.text
    assert f'the title of the finding "The portal is not {ATTESTED}"' in refused.json()["detail"]


def test_every_place_is_counted_and_an_engines_own_text_is_not_read(client, db, scene) -> None:
    _lead, target = scene
    # A person's finding: its title and description are a person's prose.
    _finding(
        db,
        target,
        f"Not {ATTESTED}",
        is_manual=True,
        description=f"Tidak {ID_MEETS}.",
        evidence=f"HTTP/1.1 200 OK\n\n<h1>{ATTESTED} partner</h1>",
    )
    # An engine's finding: its own title and description are not a person's
    # and cannot be changed by one; what a person adds to it is read.
    engine = _finding(
        db,
        target,
        f"Template: {MEETS} cipher list",
        description=f"A third-party engine's words: {MEETS}.",
        evidence=f"{ATTESTED}",
    )
    report = db.get(Report, uuid.UUID(_gen(client, target.project_id)["id"]))
    places = wording.in_report(db, report)
    assert [(p.word, p.where) for p in places] == [
        (ATTESTED, f'the title of the finding "Not {ATTESTED}"'),
        (ID_MEETS, f'the description of the finding "Not {ATTESTED}"'),
    ]
    assert "(and 1 more place)" in _release(client, str(report.id)).json()["detail"]

    engine.title_override = f"A {MEETS} cipher list"
    engine.tester_references = [{"title": f"How to get {ATTESTED}", "url": "https://example.com"}]
    db.commit()
    wheres = [p.where for p in wording.in_report(db, report)]
    assert f'the title of the finding "A {MEETS} cipher list"' in wheres
    assert f'a reference of the finding "A {MEETS} cipher list"' in wheres
    assert len(wheres) == 4


def test_the_texts_written_for_the_report_are_read_in_its_language_only(
    client, db, scene, make_user, login
) -> None:
    lead, target = scene
    project_id = target.project_id
    _finding(db, target, "Verbose errors")

    def write(section: str, lang: str, text: str, revision: str | None = None) -> str:
        saved = client.put(
            f"/api/projects/{project_id}/report-texts/{section}/{lang}",
            json={"text": text, "revision": revision},
        )
        assert saved.status_code == 200, saved.text
        return saved.json()["revision"]

    revision = write("conclusion", "id", f"Aplikasi belum {ID_MEETS} terhadap ketentuan.")
    english = _gen(client, project_id, lang="en")
    indonesian = _gen(client, project_id, lang="id")
    # The English report does not print the Indonesian conclusion.
    assert _release(client, english["id"]).status_code == 200
    refused = _release(client, indonesian["id"])
    assert refused.status_code == 409
    assert "the conclusion written for this project's reports" in refused.json()["detail"]

    write("conclusion", "id", "Aplikasi belum memenuhi ketentuan pada tiga butir.", revision)
    login(make_user(Role.ADMIN))
    identity = client.put(
        "/api/system/report-identity",
        json={
            "firm_name": "Northwind Security",
            "contact_line": "",
            "confidentiality": {"en": "", "id": ""},
            "cover_text": {"en": "", "id": f"Penguji {ID_ATTESTED}."},
            # A credential's name is a name: it is printed, and not read.
            "signatories": [{"name": "Sari Wijaya", "title": f"Offensive Security {ATTESTED} Pro"}],
        },
    )
    assert identity.status_code == 200, identity.text
    login(lead)
    again = _gen(client, project_id, lang="id")
    refused = _release(client, again["id"])
    assert refused.status_code == 409 and "the cover text" in refused.json()["detail"]


def test_a_clean_draft_keeps_its_own_wording_check_after_a_later_edit(client, db, scene):
    _, target = scene
    finding = _finding(db, target, "Weak password rule", is_manual=True)
    clean = _gen(client, target.project_id)
    finding.impact = f"The portal is not {MEETS}."
    db.commit()
    assert _release(client, clean["id"]).status_code == 200
    changed = _gen(client, target.project_id)
    assert _release(client, changed["id"]).status_code == 409


def test_draft_without_a_saved_wording_check_requires_a_new_version(client, db, scene):
    _, target = scene
    draft = _gen(client, target.project_id)
    report = db.get(Report, uuid.UUID(draft["id"]))
    gate = dict(report.snapshot[delta.GATE])
    del gate["wording_refusal"]
    report.snapshot = {**report.snapshot, delta.GATE: gate}
    db.commit()
    blocked = _release(client, draft["id"])
    assert blocked.status_code == 409
    assert "no record of the wording check" in blocked.json()["detail"]
    assert "Generate the report again" in blocked.json()["detail"]
    fresh = _gen(client, target.project_id)
    assert _release(client, fresh["id"]).status_code == 200
    report = db.get(Report, uuid.UUID(fresh["id"]))
    report.snapshot = {**report.snapshot, delta.GATE: gate}
    db.commit()
    assert client.get(f"/api/reports/{report.id}/download").status_code == 200
