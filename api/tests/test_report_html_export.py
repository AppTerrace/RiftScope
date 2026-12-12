"""An HTML report (matrix row D5a): the document the PDF is printed from, stored
and handed out as one file — with its draft, a license's mark, and nothing a
browser would load or run."""

import re

import pytest

from app.enums import REPORT_FORMATS, FindingStatus, ReportFormat, ReportKind, ReportLang, Severity
from app.models import Project, Report, User
from app.rbac import Role
from app.reporting import html as html_r
from app.reporting.generate import generate
from tests.test_report_integrity import _finding

PAGED = (ReportKind.EXECUTIVE, ReportKind.TECHNICAL, ReportKind.DELTA, ReportKind.CLOSURE)


@pytest.fixture
def project(db, make_user, make_target):
    make_user(Role.LEAD)
    target = make_target(ready=True)
    _finding(db, target, "SQL injection in order search", severity=Severity.CRITICAL)
    _finding(db, target, "<script>alert(1)</script> in a title", severity=Severity.LOW)
    _finding(db, target, "Old banner", FindingStatus.CLOSED, severity=Severity.INFO)
    db.expire_all()
    return db.get(Project, target.project_id)


def _made(db, project, kind=ReportKind.TECHNICAL, lang=ReportLang.EN, **more):
    return generate(db, project, kind, ReportFormat.HTML, lang, db.query(User).first(), **more)


def test_every_kind_that_comes_as_a_pdf_comes_as_html_too() -> None:
    for kind, formats in REPORT_FORMATS.items():
        assert (ReportFormat.HTML in formats) == (ReportFormat.PDF in formats), kind
    assert {k for k, f in REPORT_FORMATS.items() if ReportFormat.HTML in f} == set(PAGED)


@pytest.mark.parametrize("kind", PAGED)
def test_the_file_is_the_document_and_its_draft(db, project, kind) -> None:
    made = _made(db, project, kind)
    assert made.content_type == "text/html; charset=utf-8"
    assert made.filename.endswith(f"-{kind.value}-en.html")
    page, draft = made.body.decode("utf-8"), (made.draft_body or b"").decode("utf-8")
    assert page.startswith("<!doctype html>") and draft.startswith("<!doctype html>")
    assert "Q4 External Assessment" in page
    # The draft is the same document with the word across it, and no more.
    assert 'class="rs-draft"' in draft and 'class="rs-draft"' not in page
    assert len(draft) > len(page)


def test_the_file_is_what_the_pdf_is_printed_from_but_for_the_screen_rules(db, project) -> None:
    """One renderer for both: the export differs from what the PDF's browser is
    handed by one style block that holds for screens only."""
    made = _made(db, project).body.decode("utf-8")
    block = re.search(r"<style>@media screen\{.*?\}\}</style></head>", made)
    assert block is not None
    stripped = made.replace(block.group(0), "</head>")
    assert made.count("@media screen") == 1
    # The printed document: no rule of the block applies outside a screen.
    assert stripped.count("<style>") == made.count("<style>") - 1
    assert stripped.startswith("<!doctype html>") and stripped.endswith("</body></html>")


def test_the_file_runs_nothing_and_loads_nothing(db, project) -> None:
    page = _made(db, project).body.decode("utf-8")
    assert f'content="{html_r.DOCUMENT_CSP}"' in page
    assert "default-src 'none'" in html_r.DOCUMENT_CSP and "script" not in html_r.DOCUMENT_CSP
    # What a finding's title held is text in the document, not a tag.
    assert "<script" not in page and "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "<link" not in page and "<iframe" not in page and "<form" not in page
    assert not re.search(r"url\((?!data:|#)", page)
    assert not re.search(r"\b(?:src|href)\s*=\s*[\"'](?!data:)", page)
    assert not re.search(r"\son[a-z]+\s*=", page)


def test_a_license_mark_is_on_the_file_and_on_its_draft(db, project) -> None:
    made = _made(db, project, watermark="Community edition")
    for body in (made.body, made.draft_body):
        assert b'class="rs-watermark"' in body and b"Community edition" in body
    assert b'class="rs-watermark"' not in _made(db, project).body


def test_generated_downloaded_and_released_through_the_api(
    client, db, project, login, make_user
) -> None:
    login(db.query(User).first())
    r = client.post(
        f"/api/projects/{project.id}/reports",
        json={"kind": "executive", "format": "html", "lang": "id"},
    )
    assert r.status_code == 201, r.text
    meta = r.json()
    assert meta["format"] == "html" and meta["content_type"] == "text/html; charset=utf-8"
    stored = db.get(Report, meta["id"])
    assert stored.format == ReportFormat.HTML and stored.draft_sha256 and stored.sha256

    dl = client.get(f"/api/reports/{meta['id']}/download")
    assert dl.status_code == 200
    stem = meta["filename"].removesuffix(".html")
    assert dl.headers["content-disposition"] == f'attachment; filename="{stem}-draft.html"'
    assert dl.headers["x-content-type-options"] == "nosniff"
    # Shown from this address instead of saved, it would still run nothing.
    policy = dl.headers["content-security-policy"]
    assert policy.startswith("sandbox; ") and "default-src 'none'" in policy
    assert b'class="rs-draft"' in dl.content and "Ringkasan Eksekutif" in dl.text

    # A data export from the same project carries no such header.
    other = client.post(
        f"/api/projects/{project.id}/reports",
        json={"kind": "executive", "format": "json", "lang": "en"},
    ).json()
    plain = client.get(f"/api/reports/{other['id']}/download")
    assert (
        "content-security-policy" not in plain.headers
        or "sandbox" not in (plain.headers["content-security-policy"])
    )


def test_a_spreadsheet_kind_does_not_come_as_html(client, db, project, login) -> None:
    login(db.query(User).first())
    r = client.post(
        f"/api/projects/{project.id}/reports",
        json={"kind": "tracker", "format": "html", "lang": "en"},
    )
    assert r.status_code == 400 and "tracker" in r.json()["detail"].lower()
