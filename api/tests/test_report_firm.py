"""The report is the testing firm's (app/report_identity.py, reporting/firm.py,
reporting/release.py): whose it is, what a person wrote for it, who tested,
what happened when, what was covered, who accepted which risk, and that it is
a draft until a person releases it. And the export for SysReptor."""

import io
import json
import re
import struct
import uuid
import zlib
from datetime import UTC, date, datetime, timedelta
from html import unescape

import pytest
from docx import Document
from sqlalchemy import select

from app import audit, report_identity
from app.enums import (
    FindingStatus,
    ScanStatus,
    Severity,
    TargetStatus,
    TargetType,
    VerificationMethod,
    VerificationStatus,
)
from app.models import (
    AuditLog,
    Finding,
    Project,
    ProjectReportText,
    ProjectTester,
    Report,
    Scan,
    Target,
    User,
)
from app.offline import license as lic_mod
from app.rbac import Role
from app.reporting import docx_report, firm, firm_text, sysreptor
from app.reporting import html as html_r
from app.reporting.dataset import build_dataset
from app.reporting.generate import draft_docx, draft_html
from app.reporting.i18n import closure_summary, t
from tests.test_api_tokens import _bearer, _create
from tests.test_offline import _dev_signer, _future, _post_license
from tests.test_report_integrity import _finding

LANGS = ("en", "id")
HUMAN_KINDS = ("executive", "technical", "delta", "closure")
FIRM = "Northwind Security"


def _png(width: int = 120, height: int = 40) -> bytes:
    """A real PNG of one colour."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + kind
            + data
            + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
        )

    row = b"\x00" + b"\x20\x60\xa0" * width
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(row * height))
        + chunk(b"IEND", b"")
    )


def _jpeg(width: int = 64, height: int = 32) -> bytes:
    """The header of a JPEG: enough to say what it is and how large."""
    app0 = b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    sof0 = b"\xff\xc0" + struct.pack(">HBHHB", 11, 8, height, width, 1) + b"\x01\x11\x00"
    return b"\xff\xd8" + app0 + sof0 + b"\xff\xd9"


def _named(db, user: User, name: str) -> User:
    user.name = name
    db.commit()
    return user


def _target(db, project: Project, by: User, host: str) -> Target:
    """Another verified target of ``project``."""
    target = Target(
        project_id=project.id,
        type=TargetType.WEB_APP,
        label=host,
        base_url=f"https://{host}",
        hostname=host,
        verification_token="riftscope-site-verification=TESTTOKEN",
        created_by=by.id,
        verification_status=VerificationStatus.VERIFIED,
        verification_method=VerificationMethod.SIGNED_LETTER,
        verified_at=datetime.now(UTC),
        verified_by=by.id,
        status=TargetStatus.READY,
    )
    db.add(target)
    db.commit()
    return target


def _text(page: str) -> str:
    """What a reader of the HTML report sees: the body, without its markup."""
    body = page[page.index("<body>") :]
    body = re.sub(r"<style.*?</style>", " ", body, flags=re.S)
    return re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", " ", body)))


def _docx_text(data: bytes) -> str:
    """Every word of a Word report: body, tables, headers and footers."""
    doc = Document(io.BytesIO(data))
    parts = [p.text for p in doc.paragraphs]
    for table in doc.tables:
        for row in table.rows:
            parts += [p.text for cell in row.cells for p in cell.paragraphs]
    for section in doc.sections:
        parts += [p.text for p in section.header.paragraphs]
        parts += [p.text for p in section.footer.paragraphs]
    return "\n".join(parts)


def _dataset(db, project_id, lang: str = "en", by: User | None = None) -> dict:
    db.expire_all()
    return build_dataset(
        db, db.get(Project, project_id), lang, by or db.scalars(select(User)).first()
    )


def _gen(client, project_id, kind, fmt, lang="en", **body):
    return client.post(
        f"/api/projects/{project_id}/reports",
        json={"kind": kind, "format": fmt, "lang": lang, **body},
    )


def _identity(client, **over) -> dict:
    body = {
        "firm_name": FIRM,
        "contact_line": "Jl. Sudirman 1, Jakarta · reports@northwind.example",
        "confidentiality": {"en": "STRICTLY CONFIDENTIAL", "id": "SANGAT RAHASIA"},
        "cover_text": {
            "en": "Prepared under the master services agreement of 2026.",
            "id": "Disusun berdasarkan perjanjian layanan induk tahun 2026.",
        },
        "signatories": [
            {"name": "Sari Wijaya", "title": "Head of Offensive Security"},
            {"name": "Budi Hartono", "title": "Director"},
        ],
        **over,
    }
    r = client.put("/api/system/report-identity", json=body)
    assert r.status_code == 200, r.text
    return r.json()


@pytest.fixture
def scene(db, make_user, make_target):
    """A project with three findings (one open, one in progress, one closed)
    and the people who work on it."""
    lead = _named(db, make_user(Role.LEAD), "Lia Lead")
    target = make_target(ready=True)
    _finding(db, target, "SQL injection in order search", severity=Severity.CRITICAL)
    _finding(db, target, "Verbose errors", FindingStatus.IN_PROGRESS, severity=Severity.LOW)
    _finding(db, target, "Old banner", FindingStatus.CLOSED, severity=Severity.INFO)
    return lead, target


# ── whose report it is ───────────────────────────────────────────────────────

# The places the product may be named in a report a person reads: the one
# line that says it produced the document, the method paragraph's own words
# about the tool that sent the tests, and the name of its built-in checks.
_ALLOWED = (
    "Produced with RiftScope",
    "Dibuat dengan RiftScope",
    "carried out with RiftScope",
    "dilakukan dengan RiftScope",
    "RiftScope checks",
    "Pemeriksaan RiftScope",
)


def _product_as_author(text: str) -> list[str]:
    """Where ``text`` names the product outside the allowed places."""
    for phrase in _ALLOWED:
        text = text.replace(phrase, " ")
    return [
        text[max(0, m.start() - 60) : m.end() + 40] for m in re.finditer("riftscope", text, re.I)
    ]


@pytest.mark.parametrize("named", [False, True])
@pytest.mark.parametrize("lang", LANGS)
def test_no_report_or_letter_says_the_product_authored_the_assessment(
    client, db, make_user, login, scene, lang, named
) -> None:
    _lead, target = scene
    if named:
        login(make_user(Role.ADMIN))
        _identity(client)
    data = _dataset(db, target.project_id, lang)
    for kind in HUMAN_KINDS:
        page = html_r.render_html(data, kind, lang, {} if kind == "delta" else None)
        text = _text(page)
        assert _product_as_author(text) == [], (kind, lang)
        # Named once, as what produced the document.
        assert text.count(t(lang, "common.produced_with")) == 1, (kind, lang)
        # Neither the letterhead, nor the running footer, nor a signature.
        assert "<span>RiftScope</span>" not in page and "<b>RiftScope</b>" not in page
        assert 'content:"RiftScope' not in page
        assert "RiftScope has completed" not in text
        assert "RiftScope telah menyelesaikan" not in text

        doc_bytes = docx_report.render_docx(data, kind, lang, {} if kind == "delta" else None)
        words = _docx_text(doc_bytes)
        assert _product_as_author(words) == [], (kind, lang)
        assert words.count(t(lang, "common.produced_with")) == 1, (kind, lang)
        author = Document(io.BytesIO(doc_bytes)).core_properties.author
        assert author == (FIRM if named else "")


def test_a_report_with_nothing_set_names_no_author(db, scene) -> None:
    _lead, target = scene
    data = _dataset(db, target.project_id)
    assert data["identity"]["firm_name"] == "" and data["identity"]["logo"] is None
    cover = html_r.render_html(data, "technical", "en")
    assert '<div class="brand "></div>' in cover
    assert "CONFIDENTIAL" in cover  # the built-in marking
    letter = _text(html_r.render_html(data, "closure", "en"))
    # Nobody is said to have conducted it; who prepared the letter is named.
    assert "conducted under the project" in letter and "Prepared by: Lia Lead" in letter
    assert "Confidential — prepared for the named recipient only" in html_r.render_html(
        data, "closure", "en"
    )


@pytest.mark.parametrize("lang", LANGS)
def test_a_report_carries_the_firms_identity(client, db, make_user, login, scene, lang) -> None:
    _lead, target = scene
    login(make_user(Role.ADMIN))
    _identity(client)
    logo = _png()
    r = client.put(
        "/api/system/report-identity/logo", files={"file": ("logo.png", logo, "image/png")}
    )
    assert r.status_code == 200 and r.json()["has_logo"] is True, r.text

    data = _dataset(db, target.project_id, lang)
    marking = "STRICTLY CONFIDENTIAL" if lang == "en" else "SANGAT RAHASIA"
    for kind in HUMAN_KINDS:
        page = html_r.render_html(data, kind, lang, {} if kind == "delta" else None)
        assert 'class="logo"><img' in page and "data:image/png;base64," in page, kind
        assert marking in page, kind
        # The running footer names the firm.
        assert f'content:"{FIRM} · ' in page, kind
    cover = _text(html_r.render_html(data, "technical", lang))
    assert data["identity"]["cover_text"] in cover
    assert "reports@northwind.example" in cover

    letter = _text(html_r.render_html(data, "closure", lang))
    for name in ("Sari Wijaya", "Head of Offensive Security", "Budi Hartono", "Director", FIRM):
        assert name in letter
    # Signed by the firm's signatories, not by whoever pressed the button: that
    # person is named among the letter's facts, and signs nothing.
    assert f"{t(lang, 'closure.prepared_by')}: Lia Lead" not in letter
    assert f"{t(lang, 'closure.prepared_by')} Lia Lead" in letter
    assert letter.count("Sari Wijaya") == 1

    word = docx_report.render_docx(data, "closure", lang)
    words = _docx_text(word)
    assert FIRM.upper() in words and "Sari Wijaya" in words and marking in words
    # The logo is in the Word file as a picture.
    assert len(Document(io.BytesIO(word)).inline_shapes) == 1
    assert (
        len(Document(io.BytesIO(docx_report.render_docx(data, "technical", lang))).inline_shapes)
        == 1
    )


def test_only_an_admin_sets_the_identity(client, make_user, login, org) -> None:
    login(make_user(Role.LEAD))
    assert client.get("/api/system/report-identity").status_code == 403
    assert client.put("/api/system/report-identity", json={"firm_name": "X"}).status_code == 403
    files = {"file": ("logo.png", _png(), "image/png")}
    assert client.put("/api/system/report-identity/logo", files=files).status_code == 403
    assert client.delete("/api/system/report-identity/logo").status_code == 403
    assert client.get("/api/system/report-identity/logo").status_code == 403
    client.post("/api/auth/logout")
    login(make_user(Role.CLIENT_VIEWER, organization_id=org.id))
    assert client.get("/api/system/report-identity").status_code == 403


def test_the_identity_is_validated_and_audited(client, db, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    empty = client.get("/api/system/report-identity").json()
    assert empty["firm_name"] == "" and empty["has_logo"] is False
    assert empty["require_separate_releaser"] is False  # off unless turned on
    saved = _identity(client)
    assert saved["firm_name"] == FIRM and len(saved["signatories"]) == 2
    assert saved["updated_by_name"] == "Admin"
    too_many = [{"name": f"P{i}", "title": ""} for i in range(5)]
    assert _put_identity(client, signatories=too_many).status_code == 422
    long_marking = {"en": "X" * 61, "id": ""}
    assert _put_identity(client, confidentiality=long_marking).status_code == 422
    assert _put_identity(client, signatories=[{"name": "  ", "title": "x"}]).status_code == 422
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "report_identity.update")).first()
    assert entry is not None and entry.details["firm_name"] == FIRM


def _put_identity(client, **body):
    return client.put("/api/system/report-identity", json=body)


def test_a_logo_is_a_png_or_jpeg_within_the_cap_and_an_svg_is_refused(
    client, make_user, login
) -> None:
    login(make_user(Role.ADMIN))

    def put(name: str, data: bytes, declared: str):
        return client.put(
            "/api/system/report-identity/logo", files={"file": (name, data, declared)}
        )

    svg = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
    refused = put("logo.svg", svg, "image/svg+xml")
    assert refused.status_code == 422 and "PNG or JPEG" in refused.json()["detail"]
    # What a file is, is read from its bytes: a name and a declared type do not make a PNG.
    assert put("logo.png", svg, "image/png").status_code == 422
    assert put("logo.png", b"GIF89a" + b"\x00" * 40, "image/png").status_code == 422
    assert put("logo.png", _png()[:20], "image/png").status_code == 422  # cut short
    assert put("logo.png", b"", "image/png").status_code == 422
    huge = _png() + b"\x00" * report_identity.MAX_LOGO_BYTES
    assert put("logo.png", huge, "image/png").status_code == 413
    wide = _png(report_identity.MAX_LOGO_SIDE + 1, 1)
    assert put("logo.png", wide, "image/png").status_code == 422
    assert client.get("/api/system/report-identity/logo").status_code == 404

    assert put("anything.bin", _png(), "application/octet-stream").json()["logo_content_type"] == (
        "image/png"
    )
    assert put("logo.jpg", _jpeg(), "image/jpeg").json()["logo_content_type"] == "image/jpeg"
    shown = client.get("/api/system/report-identity/logo")
    assert shown.content == _jpeg() and shown.headers["content-type"] == "image/jpeg"
    assert shown.headers["x-content-type-options"] == "nosniff"
    assert client.delete("/api/system/report-identity/logo").json()["has_logo"] is False
    assert client.get("/api/system/report-identity/logo").status_code == 404


def test_the_firms_name_follows_the_license_until_one_is_set(
    client, db, make_user, login, scene
) -> None:
    _lead, target = scene
    login(make_user(Role.ADMIN))
    lic = lic_mod.License(
        license_id=f"RS-{uuid.uuid4().hex[:12].upper()}",
        org="Halcyon Pentest Ltd",
        target_cap=0,
        modules=[],
        issued_at="2026-01-01",
        expires_at=_future(365),
        edition="enterprise",
        term="subscription",
        limits={},
        add_ons=[],
        instance=None,
        updates_until=None,
    )
    assert _post_license(client, lic_mod.issue(lic, _dev_signer())).status_code == 200
    assert client.get("/api/system/report-identity").json()["license_name"] == "Halcyon Pentest Ltd"
    letter = _text(html_r.render_html(_dataset(db, target.project_id), "closure", "en"))
    assert "Halcyon Pentest Ltd" in letter
    _identity(client, signatories=[])
    letter = _text(html_r.render_html(_dataset(db, target.project_id), "closure", "en"))
    assert FIRM in letter and "Halcyon Pentest Ltd" not in letter
    # A report generated for the firm is named for it.
    made = _gen(client, target.project_id, "tracker", "json").json()
    assert made["filename"].startswith("northwind-security-")


def test_the_json_export_says_there_is_a_logo_without_carrying_it(
    client, db, make_user, login, scene
) -> None:
    _lead, target = scene
    login(make_user(Role.ADMIN))
    _identity(client)
    client.put("/api/system/report-identity/logo", files={"file": ("l.png", _png(), "image/png")})
    made = _gen(client, target.project_id, "technical", "json").json()
    out = json.loads(client.get(f"/api/reports/{made['id']}/download").content)
    assert out["identity"]["firm_name"] == FIRM
    assert out["identity"]["logo"] == {"content_type": "image/png", "width": 120, "height": 40}
    assert out["meta"]["tool"] == "RiftScope"  # the tool is named as the tool


# ── what a person writes ─────────────────────────────────────────────────────


def _write(client, project_id, section, lang, text, **body):
    return client.put(
        f"/api/projects/{project_id}/report-texts/{section}/{lang}", json={"text": text, **body}
    )


def test_a_persons_text_stands_in_the_report_marked_as_theirs_in_its_language(
    client, db, make_user, login, scene
) -> None:
    lead, target = scene
    project_id = target.project_id
    login(lead)
    english = "Two weaknesses matter to the business.\n\nBoth are in the order search."
    assert _write(client, project_id, "executive_summary", "en", english).status_code == 200
    assert (
        _write(client, project_id, "executive_summary", "id", "Dua kelemahan penting.").json()[
            "written_by_name"
        ]
        == "Lia Lead"
    )
    assert (
        _write(client, project_id, "conclusion", "en", "Retest after the fix.").status_code == 200
    )
    assert _write(client, project_id, "nonsense", "en", "x").status_code == 404
    assert _write(client, project_id, "conclusion", "fr", "x").status_code == 422
    listed = client.get(f"/api/projects/{project_id}/report-texts").json()
    assert {(row["section"], row["lang"]) for row in listed} == {
        ("executive_summary", "en"),
        ("executive_summary", "id"),
        ("conclusion", "en"),
    }

    en = _dataset(db, project_id, "en")
    generated = t("en", "exec.progress", pct=en["stats"]["remediation_pct"])
    for kind in ("executive", "technical"):
        text = _text(html_r.render_html(en, kind, "en"))
        assert "Two weaknesses matter to the business." in text, kind
        assert "Both are in the order search." in text, kind
        assert "Written by Lia Lead" in text, kind
        # The sentences made from counts step aside for the person's.
        assert generated not in text, kind
        assert "Retest after the fix." in text and "Conclusion" in text, kind
        words = _docx_text(docx_report.render_docx(en, kind, "en"))
        assert "Two weaknesses matter to the business." in words, kind
        assert "Written by Lia Lead" in words and "Retest after the fix." in words, kind

    indonesian = _dataset(db, project_id, "id")
    text = _text(html_r.render_html(indonesian, "executive", "id"))
    assert "Dua kelemahan penting." in text and "Ditulis oleh Lia Lead" in text
    assert "Two weaknesses" not in text
    # No conclusion was written in Indonesian: there is none in that report.
    assert t("id", "sec.conclusion") not in text

    # Taken away, the generated text stands as before.
    revision = next(
        r["revision"] for r in listed if r["section"] == "executive_summary" and r["lang"] == "en"
    )
    removed = _write(client, project_id, "executive_summary", "en", "  ", revision=revision)
    assert removed.status_code == 200 and removed.json() is None
    plain = _text(html_r.render_html(_dataset(db, project_id, "en"), "executive", "en"))
    assert generated in plain and "Written by" not in plain.split("Conclusion")[0]
    actions = set(db.scalars(select(AuditLog.action)))
    assert {"project.report_text", "project.report_text_remove"} <= actions


def test_report_text_conflicts_protect_edits_and_deletions(client, login, make_user, scene):
    lead, target = scene
    login(lead)
    args = (client, target.project_id, "conclusion", "en")
    first = _write(*args, "Original").json()["revision"]
    login(make_user(Role.ADMIN))
    assert _write(*args, "Blind overwrite").status_code == 409
    assert _write(*args, "").status_code == 409
    changed = _write(*args, "Amended", revision=first).json()
    assert changed["written_by_name"] == "Admin"
    assert changed["revision"] != first
    assert _write(*args, "Stale", revision=first).status_code == 409
    assert _write(*args, "", revision=first).status_code == 409
    assert client.get(f"/api/projects/{target.project_id}/report-texts").json() == [changed]
    assert _write(*args, "", revision=changed["revision"]).status_code == 200
    assert _write(*args, "Stale", revision=changed["revision"]).status_code == 409
    assert client.get(f"/api/projects/{target.project_id}/report-texts").json() == []


def test_two_report_writers_cannot_both_create_or_change_one_revision(client, login, scene):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from fastapi.testclient import TestClient

    lead, target = scene
    project_id = target.project_id
    login(lead)
    revision = None
    start = Barrier(2, timeout=10)

    def write(value):
        tab = TestClient(client.app, cookies=client.cookies, headers=client.headers)
        start.wait()
        return _write(tab, project_id, "conclusion", "en", value, revision=revision)

    with ThreadPoolExecutor(max_workers=2) as pool:
        for texts in (["First", "Other"], ["Edit A", "Edit B"]):
            responses = list(pool.map(write, texts))
            assert sorted(r.status_code for r in responses) == [200, 409]
            saved = next(r.json() for r in responses if r.status_code == 200)
            assert client.get(f"/api/projects/{project_id}/report-texts").json() == [saved]
            revision = saved["revision"]


def test_where_nobody_wrote_the_report_reads_as_before(db, scene) -> None:
    _lead, target = scene
    data = _dataset(db, target.project_id)
    assert data["writing"] == {"executive_summary": None, "conclusion": None, "limitations": None}
    for kind in ("executive", "technical"):
        text = _text(html_r.render_html(data, kind, "en"))
        assert t("en", "exec.progress", pct=data["stats"]["remediation_pct"]) in text
        assert "Written by" not in text and "Conclusion" not in text


def test_texts_are_for_those_who_write_reports_and_only_within_their_organization(
    client, db, make_user, login, scene, org
) -> None:
    _lead, target = scene
    project_id = target.project_id
    viewer = make_user(Role.CLIENT_VIEWER, organization_id=org.id)
    login(viewer)
    assert client.get(f"/api/projects/{project_id}/report-texts").status_code == 403
    assert _write(client, project_id, "conclusion", "en", "x").status_code == 403
    assert client.get(f"/api/projects/{project_id}/testers").status_code == 403
    client.post("/api/auth/logout")
    from app.models import Organization

    other = Organization(name="Other Client", notes="")
    db.add(other)
    db.commit()
    login(make_user(Role.TESTER, email="pinned@example.test", organization_id=other.id))
    # A tester pinned to another client's organization does not reach this project.
    assert client.get(f"/api/projects/{project_id}/report-texts").status_code == 404
    assert _write(client, project_id, "conclusion", "en", "x").status_code == 404
    assert client.get(f"/api/projects/{project_id}/testers").status_code == 404
    assert client.get(f"/api/projects/{project_id}/report-texts/ai-draft").status_code == 404


def test_the_reporters_approved_draft_is_a_start_and_reaches_no_report_until_a_person_saves_it(
    client, db, make_user, login, scene
) -> None:
    lead, target = scene
    project_id = target.project_id
    login(lead)
    assert client.get(f"/api/projects/{project_id}/report-texts/ai-draft").json() is None
    proposal = client.post(
        "/api/ai/proposals", json={"agent": "reporter", "subject_id": str(project_id)}
    ).json()
    # Proposed and not approved: not offered as a start.
    assert client.get(f"/api/projects/{project_id}/report-texts/ai-draft").json() is None
    assert client.post(f"/api/ai/proposals/{proposal['id']}/approve").status_code == 200
    draft = client.get(f"/api/projects/{project_id}/report-texts/ai-draft").json()
    assert draft["proposal_id"] == proposal["id"] and draft["approved_by_name"] == "Lia Lead"
    assert proposal["proposed"]["executive_summary"] in draft["text"]
    assert "RiftScope" not in draft["text"]  # the draft names no author

    # Approved, and still in no report: nobody has saved it as theirs.
    sentence = proposal["proposed"]["executive_summary"]
    data = _dataset(db, project_id)
    assert data["writing"]["executive_summary"] is None
    assert sentence not in _text(html_r.render_html(data, "executive", "en"))

    edited = draft["text"] + "\n\nReviewed and completed by the lead tester."
    saved = _write(
        client, project_id, "executive_summary", "en", edited, from_proposal_id=proposal["id"]
    ).json()
    assert saved["from_proposal_id"] == proposal["id"] and saved["written_by_name"] == "Lia Lead"
    text = _text(html_r.render_html(_dataset(db, project_id), "executive", "en"))
    assert "Reviewed and completed by the lead tester." in text and "Written by Lia Lead" in text
    # A proposal of another project is not taken as this one's start.
    assert (
        _write(client, project_id, "conclusion", "en", "x", from_proposal_id=str(uuid.uuid4()))
    ).status_code == 404


def test_an_api_token_cannot_save_a_text(client, db, make_user, login, scene) -> None:
    lead, target = scene
    login(lead)
    ci = _bearer(_create(client)["token"])
    r = ci.put(
        f"/api/projects/{target.project_id}/report-texts/executive_summary/en",
        json={"text": "Written by a pipeline."},
    )
    assert r.status_code == 403 and "API tokens cannot" in r.json()["detail"]
    assert _dataset(db, target.project_id)["writing"]["executive_summary"] is None


# ── limitations ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize("lang", LANGS)
def test_limitations_are_always_in_the_technical_report_a_persons_text_first(
    client, db, make_user, login, scene, lang
) -> None:
    lead, target = scene
    project_id = target.project_id
    data = _dataset(db, project_id, lang)
    page = _text(html_r.render_html(data, "technical", lang))
    heading, engine = t(lang, "sec.limitations"), t(lang, "lim.engine")
    assert heading in page and engine in page
    words = _docx_text(docx_report.render_docx(data, "technical", lang))
    assert heading in words and engine in words
    for line in firm_text.limitation_lines(data, lang):
        assert line in page and line in words

    login(lead)
    said = (
        "The payment gateway was out of scope by agreement."
        if lang == "en"
        else ("Gerbang pembayaran berada di luar ruang lingkup sesuai kesepakatan.")
    )
    assert _write(client, project_id, "limitations", lang, said).status_code == 200
    page = _text(html_r.render_html(_dataset(db, project_id, lang), "technical", lang))
    assert page.index(said) < page.index(engine)  # the person's text first
    words = _docx_text(docx_report.render_docx(_dataset(db, project_id, lang), "technical", lang))
    assert words.index(said) < words.index(engine)


def test_the_engines_limitations_are_the_figures_the_report_already_states() -> None:
    """Nothing is counted for the section: it reads the scope, the statement
    of coverage, the method paragraph's places and design rules, the coverage
    matrix's summaries and the counts of leads and unseen findings."""
    dataset = {
        "scope": {"all_targets": False, "targets_in_report": 2, "targets_in_project": 5},
        "totality": [
            {"hostname": "a.example.test", "state": "complete"},
            {"hostname": "b.example.test", "state": "incomplete"},
            {"hostname": "c.example.test", "state": "none"},
        ],
        "coverage": {
            "places_known": 40,
            "places_tested": 31,
            "places_not_tested": 9,
            "design_not_tested": 3,
            "design_for_person": 2,
        },
        "methodology": [
            {"summary": {"not_tested": 4, "incomplete": 1, "person": 6}},
            {"summary": {"not_tested": 2, "incomplete": 0, "person": 5}},
        ],
        "stats": {"leads": 7, "not_observed": 2},
    }
    lines = firm_text.limitation_lines(dataset, "en")
    assert lines == [
        "The report covers 2 of the 5 targets registered in the project; the others are not "
        "part of it.",
        "No scan completed for 1 target(s) of the report: c.example.test.",
        "The tests of 1 target(s) did not run to the end: b.example.test.",
        "Of 40 place(s) a value can be put in, 9 were not tested.",
        "Of the method's test cases across the targets, 6 were not tested, 1 did not finish "
        "and 11 are left to a person.",
        "Of the rules the design documents state, 3 were not tested and 2 are left to a person.",
        "7 lead(s) an engine reported without being sure were not reviewed by a person.",
        "2 finding(s) reported earlier were not seen by the latest scan and have not been "
        "verified as fixed.",
    ]
    assert len(firm_text.limitation_lines(dataset, "id")) == len(lines)
    # Its twin: records that hold nothing untested say so, and claim no more.
    clean = {
        "scope": {"all_targets": True},
        "totality": [{"hostname": "a.example.test", "state": "complete"}],
        "coverage": {"places_known": 12, "places_tested": 12, "places_not_tested": 0},
        "methodology": [{"summary": {"not_tested": 0, "incomplete": 0, "person": 0}}],
        "stats": {"leads": 0, "not_observed": 0},
    }
    assert firm_text.limitation_lines(clean, "en") == [t("en", "lim.nothing")]


# ── testers ──────────────────────────────────────────────────────────────────


def test_testers_are_accounts_of_the_firm_and_the_technical_report_lists_them(
    client, db, make_user, login, scene, org
) -> None:
    lead, target = scene
    project_id = target.project_id
    tester = _named(db, make_user(Role.TESTER), "Tomi Tester")
    viewer = make_user(Role.CLIENT_VIEWER, organization_id=org.id)
    login(lead)
    candidates = client.get(f"/api/projects/{project_id}/testers/candidates").json()
    assert {c["name"] for c in candidates} == {"Lia Lead", "Tomi Tester"}

    def add(user, **body):
        return client.post(
            f"/api/projects/{project_id}/testers", json={"user_id": str(user.id), **body}
        )

    first = add(lead, role_in_test="Lead tester", qualifications="OSCP, CREST CRT")
    assert first.status_code == 201 and first.json()["account_role"] == "Lead"
    assert add(tester, role_in_test="Web application testing").status_code == 201
    assert add(tester).status_code == 409  # listed once
    # The client's account is not a tester of the firm.
    assert add(viewer).status_code == 404
    assert (
        client.post(
            f"/api/projects/{project_id}/testers", json={"user_id": str(uuid.uuid4())}
        ).status_code
        == 404
    )

    for lang in LANGS:
        data = _dataset(db, project_id, lang)
        text = _text(html_r.render_html(data, "technical", lang))
        for said in (t(lang, "sec.testers"), "Lia Lead", "Lead tester", "OSCP, CREST CRT"):
            assert said in text, (lang, said)
        assert "Tomi Tester" in text and "Web application testing" in text
        words = _docx_text(docx_report.render_docx(data, "technical", lang))
        assert t(lang, "sec.testers") in words and "OSCP, CREST CRT" in words

    listed = client.get(f"/api/projects/{project_id}/testers").json()
    second = next(row for row in listed if row["name"] == "Tomi Tester")
    patched = client.patch(
        f"/api/projects/{project_id}/testers/{second['id']}",
        json={"role_in_test": "API testing", "qualifications": "OSWE"},
    )
    assert patched.json()["qualifications"] == "OSWE"
    assert client.delete(f"/api/projects/{project_id}/testers/{second['id']}").status_code == 204
    # A tester of another project is not reached through this one.
    assert (
        client.delete(f"/api/projects/{uuid.uuid4()}/testers/{first.json()['id']}").status_code
        == 404
    )
    assert [row["name"] for row in client.get(f"/api/projects/{project_id}/testers").json()] == [
        "Lia Lead"
    ]


def test_a_report_invents_no_tester(db, scene) -> None:
    _lead, target = scene
    data = _dataset(db, target.project_id)
    assert data["testers"] == []
    assert "Testers" not in _text(html_r.render_html(data, "technical", "en"))
    assert "Testers" not in _docx_text(docx_report.render_docx(data, "technical", "en"))


# ── timeline ─────────────────────────────────────────────────────────────────


def _event(db, actor, target, action, **details):
    audit.record(
        db,
        actor=actor,
        action=action,
        entity_type=action.split(".")[0],
        entity_id=uuid.uuid4(),
        project_id=target.project_id if target is not None else None,
        target_id=target.id if target is not None else None,
        details=details,
    )
    db.commit()


@pytest.mark.parametrize("lang", LANGS)
def test_the_timeline_is_what_the_audit_log_holds(
    db, make_user, make_project, make_target, scene, lang
) -> None:
    lead, target = scene
    project = db.get(Project, target.project_id)
    other = _target(db, project, lead, "other.example.test")
    _event(db, lead, target, "project.destructive_authorize")
    _event(db, lead, target, "target.verify.dns_txt", outcome="failed")  # an attempt, not an event
    _event(db, lead, target, "target.verify.dns_txt", outcome="verified")
    _event(db, lead, target, "scan.plan", profile="full", destructive=True)
    _event(db, lead, target, "scan.approve", note="")
    _event(db, lead, target, "scan.executed", status="completed", requests_made=1234)
    _event(db, lead, target, "scan.stop", was_active=True)
    _event(db, lead, target, "finding.retest_done", reproduced=False, status="closed")
    _event(db, lead, other, "scan.plan", profile="quick", destructive=False)
    _event(db, lead, target, "finding.update", status="confirmed")  # not a timeline event

    data = _dataset(db, project.id, lang)
    keys = [entry["key"] for entry in data["timeline"]["entries"]]
    assert keys == [
        "tl.project.destructive_authorize",
        "tl.verified",
        "tl.scan.plan_destructive",
        "tl.scan.approve",
        "tl.scan.completed",
        "tl.scan.stop",
        "tl.retest.not_reproduced",
        "tl.scan.plan",
    ]
    by_key = {entry["key"]: entry for entry in data["timeline"]["entries"]}
    assert by_key["tl.scan.approve"]["who"] == "Lia Lead"
    # The engine ended the run; the audit log names the approver, a timeline nobody.
    assert by_key["tl.scan.completed"]["who"] == ""
    assert by_key["tl.scan.plan"]["target"] == "other.example.test"

    page = _text(html_r.render_html(data, "technical", lang))
    words = _docx_text(docx_report.render_docx(data, "technical", lang))
    for entry in data["timeline"]["entries"]:
        line = firm_text.timeline_what(lang, entry)
        assert line in page and line in words, line
        assert "tl." not in line  # every event has its sentence in this language
    assert t(lang, "sec.timeline") in page and "1,234" in page
    assert firm_text.timeline_when(data["timeline"]["entries"][0]["at"]) in page

    # Narrowed to one target, a report lists that target's events and the project's.
    narrowed = build_dataset(db, project, lang, lead, [target.id])
    assert "tl.scan.plan" not in [e["key"] for e in narrowed["timeline"]["entries"]]
    assert len(narrowed["timeline"]["entries"]) == 7


def test_a_long_timeline_is_capped_and_says_what_it_left_out(db, scene) -> None:
    lead, target = scene
    _event(db, lead, target, "project.destructive_authorize")
    for _ in range(firm.MAX_TIMELINE + 15):
        _event(db, lead, target, "scan.approve", note="")
    data = _dataset(db, target.project_id)
    entries = data["timeline"]["entries"]
    assert len(entries) < firm.MAX_TIMELINE
    assert data["timeline"]["left_out"] == firm.MAX_TIMELINE + 15 + 1 - len(entries)
    # The milestone is kept however much activity follows it.
    assert entries[0]["key"] == "tl.project.destructive_authorize"
    assert t("en", "tl.left_out", n=data["timeline"]["left_out"]) in _text(
        html_r.render_html(data, "technical", "en")
    )


def test_a_project_where_nothing_happened_has_no_timeline(db, scene) -> None:
    _lead, target = scene
    data = _dataset(db, target.project_id)
    assert data["timeline"] == {"entries": [], "left_out": 0}
    assert t("en", "sec.timeline") not in _text(html_r.render_html(data, "technical", "en"))


# ── what was covered against the scope ───────────────────────────────────────


def _scan(db, target, lead, *, hours_ago: int = 1, **over) -> Scan:
    when = datetime.now(UTC) - timedelta(hours=hours_ago)
    scan = Scan(
        **{
            "project_id": target.project_id,
            "target_id": target.id,
            "requested_by": lead.id,
            "status": ScanStatus.COMPLETED,
            "test_classes": ["security_headers"],
            "engines": {"security_headers": {"requests": 3, "complete": True}},
            "started_at": when,
            "finished_at": when,
            "created_at": when,
            **over,
        }
    )
    db.add(scan)
    db.commit()
    return scan


@pytest.mark.parametrize("lang", LANGS)
def test_the_statement_of_coverage_says_for_each_target_whether_its_tests_ran_to_the_end(
    db, make_target, scene, lang
) -> None:
    lead, done = scene
    project = db.get(Project, done.project_id)
    cut = _target(db, project, lead, "cut.example.test")
    _target(db, project, lead, "never.example.test")
    _scan(db, done, lead)
    _scan(db, cut, lead, hours_ago=5)  # an earlier run that finished
    _scan(db, cut, lead, partial_reason="request budget reached")  # the latest did not

    db.expire_all()
    data = build_dataset(db, project, lang, lead)
    states = {row["hostname"]: row["state"] for row in data["totality"]}
    assert states == {
        "api.example.test": "complete",
        "cut.example.test": "incomplete",
        "never.example.test": "none",
    }
    # The cases are the coverage matrix's own summary, not a second count.
    matrix = {m["hostname"]: m["summary"] for m in data["methodology"]}
    for row in data["totality"]:
        assert row["cases"] == matrix[row["hostname"]]
    page = _text(html_r.render_html(data, "technical", lang))
    words = _docx_text(docx_report.render_docx(data, "technical", lang))
    for said in (
        t(lang, "sec.totality"),
        t(lang, "tot.all", m=3),
        t(lang, "tot.state.complete"),
        t(lang, "tot.state.incomplete"),
        t(lang, "tot.state.none"),
    ):
        assert said in page and said in words, said
    # Why a run stopped is the run's own text: the statement says only that it did.
    assert "request budget reached" not in page and "request budget reached" not in words
    person = firm_text.case_counts(matrix["api.example.test"])["person"]
    assert person > 0 and str(person) in page

    narrowed = build_dataset(db, project, lang, lead, [done.id])
    assert [row["hostname"] for row in narrowed["totality"]] == ["api.example.test"]
    assert t(lang, "tot.some", n=1, m=3) in _text(html_r.render_html(narrowed, "technical", lang))
    assert t(lang, "lim.scope", n=1, m=3) in firm_text.limitation_lines(narrowed, lang)


# ── draft, release, versions ─────────────────────────────────────────────────


def test_a_report_is_a_draft_until_a_person_releases_it(
    client, db, make_user, login, scene
) -> None:
    lead, target = scene
    login(lead)
    made = _gen(client, target.project_id, "technical", "docx").json()
    assert made["status"] == "draft" and made["version"] == 1 and made["releasable"] is True
    assert made["released_at"] is None and made["released_by_name"] == ""
    draft = client.get(f"/api/reports/{made['id']}/download")
    assert "-draft.docx" in draft.headers["content-disposition"]
    mark = t("en", "draft.header").upper()
    assert mark in _docx_text(draft.content)

    released = client.post(f"/api/reports/{made['id']}/release")
    assert released.status_code == 200, released.text
    body = released.json()
    assert body["status"] == "released" and body["released_by_name"] == "Lia Lead"
    assert body["released_at"] and body["releasable"] is False
    final = client.get(f"/api/reports/{made['id']}/download")
    assert made["filename"] in final.headers["content-disposition"]
    assert mark not in _docx_text(final.content)
    # What was released is what was generated: the same words, without the mark.
    assert _docx_text(final.content) in _docx_text(draft.content).replace(mark + "\n", "")
    report = db.get(Report, uuid.UUID(made["id"]))
    assert report.released_by == lead.id
    assert db.scalar(select(Report.draft_data).where(Report.id == report.id)) is None
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "report.release")).one()
    assert entry.entity_id == made["id"] and entry.actor_id == lead.id
    # Released once.
    again = client.post(f"/api/reports/{made['id']}/release")
    assert again.status_code == 409 and "already released" in again.json()["detail"]


def test_a_draft_is_marked_on_every_page_of_a_pdf_and_in_every_language(
    client, db, make_user, login, scene
) -> None:
    page = draft_html("<html><body><p>x</p></body></html>", t("id", "draft.mark"))
    assert '<div class="rs-draft" aria-hidden="true">Draf</div>' in page
    assert "position:fixed" in page and page.endswith("</body></html>")
    out = io.BytesIO()
    Document().save(out)
    marked = Document(io.BytesIO(draft_docx(out.getvalue(), t("en", "draft.header"))))
    assert "DRAFT — NOT RELEASED" in "\n".join(
        p.text for s in marked.sections for p in s.header.paragraphs
    )

    lead, target = scene
    login(lead)
    made = _gen(client, target.project_id, "closure", "pdf", "id").json()
    draft = client.get(f"/api/reports/{made['id']}/download").content
    assert draft.startswith(b"%PDF-")
    assert client.post(f"/api/reports/{made['id']}/release").status_code == 200
    final = client.get(f"/api/reports/{made['id']}/download").content
    # Two renditions of one document: the one handed out before release is not
    # the one handed out after.
    assert final.startswith(b"%PDF-") and final != draft
    # A data export is never marked: a draft's bytes are the released ones.
    data_made = _gen(client, target.project_id, "tracker", "csv").json()
    before = client.get(f"/api/reports/{data_made['id']}/download").content
    client.post(f"/api/reports/{data_made['id']}/release")
    assert client.get(f"/api/reports/{data_made['id']}/download").content == before


def test_an_api_token_cannot_release(client, db, make_user, login, scene) -> None:
    lead, target = scene
    login(lead)
    made = _gen(client, target.project_id, "tracker", "json").json()
    ci = _bearer(_create(client)["token"])
    # A token may generate and read; releasing is a person's.
    assert ci.get(f"/api/reports/{made['id']}").json()["status"] == "draft"
    r = ci.post(f"/api/reports/{made['id']}/release")
    assert r.status_code == 403 and "API tokens cannot approve or grant" in r.json()["detail"]
    db.expire_all()
    assert db.get(Report, uuid.UUID(made["id"])).released_at is None
    assert client.post(f"/api/reports/{made['id']}/release").status_code == 200


def test_the_clients_side_sees_and_downloads_released_reports_only(
    client, db, make_user, login, scene, org
) -> None:
    lead, target = scene
    project_id = target.project_id
    login(lead)
    draft = _gen(client, project_id, "technical", "json").json()
    released = _gen(client, project_id, "tracker", "json").json()
    assert client.post(f"/api/reports/{released['id']}/release").status_code == 200
    client.post("/api/auth/logout")

    viewer = make_user(Role.CLIENT_VIEWER, organization_id=org.id)
    pinned_dev = make_user(Role.DEVELOPER, email="dev@client.example", organization_id=org.id)
    for account in (viewer, pinned_dev):
        login(account)
        assert [r["id"] for r in client.get(f"/api/projects/{project_id}/reports").json()] == [
            released["id"]
        ]
        assert [r["id"] for r in client.get("/api/reports").json()] == [released["id"]]
        assert client.get(f"/api/reports/{draft['id']}").status_code == 404
        assert client.get(f"/api/reports/{draft['id']}/download").status_code == 404
        assert client.get(f"/api/reports/{released['id']}").json()["status"] == "released"
        assert client.get(f"/api/reports/{released['id']}/download").status_code == 200
        # And cannot release what they cannot see, or anything else.
        assert client.post(f"/api/reports/{draft['id']}/release").status_code == 403
        client.post("/api/auth/logout")

    # Its twin: the firm's own people see the draft, a developer of the firm too.
    for account in (lead, make_user(Role.DEVELOPER, email="dev@firm.example")):
        login(account)
        listed = {
            r["id"]: r["status"] for r in client.get(f"/api/projects/{project_id}/reports").json()
        }
        assert listed == {draft["id"]: "draft", released["id"]: "released"}
        assert client.get(f"/api/reports/{draft['id']}/download").status_code == 200
        client.post("/api/auth/logout")


def test_generating_again_makes_the_next_version_which_says_what_it_replaces(
    client, db, make_user, login, scene
) -> None:
    lead, target = scene
    project_id = target.project_id
    login(lead)
    first = _gen(client, project_id, "technical", "json").json()
    assert client.post(f"/api/reports/{first['id']}/release").status_code == 200
    kept = client.get(f"/api/reports/{first['id']}/download").content
    second = _gen(client, project_id, "technical", "json").json()
    assert (second["version"], second["replaces_report_id"]) == (2, first["id"])
    assert second["status"] == "draft" and second["filename"].endswith("-technical-en-v2.json")
    # Another deliverable starts at one: another format, language, kind or scope.
    assert _gen(client, project_id, "technical", "sarif").json()["version"] == 1
    assert _gen(client, project_id, "technical", "json", "id").json()["version"] == 1
    assert _gen(client, project_id, "executive", "json").json()["version"] == 1
    # Naming every target of the project is the whole project: the same deliverable.
    narrowed = _gen(client, project_id, "technical", "json", target_ids=[str(target.id)]).json()
    assert (narrowed["version"], narrowed["replaces_report_id"]) == (3, second["id"])

    out = json.loads(client.get(f"/api/reports/{second['id']}/download").content)
    assert out["meta"]["report_version"] == 2
    assert out["meta"]["replaces"]["version"] == 1 and out["meta"]["replaces"]["released"] is True
    # A released report is what it was: a later version changes nothing in it.
    assert client.get(f"/api/reports/{first['id']}/download").content == kept
    listed = {r["id"]: r for r in client.get(f"/api/projects/{project_id}/reports").json()}
    assert listed[first["id"]]["superseded"] is True and listed[first["id"]]["status"] == "released"
    assert listed[second["id"]]["superseded"] is True  # the narrowed one replaced it
    assert listed[narrowed["id"]]["superseded"] is False

    # Only the newest version of a deliverable can be released.
    stale = client.post(f"/api/reports/{second['id']}/release")
    assert stale.status_code == 409 and "newer version" in stale.json()["detail"]
    assert client.post(f"/api/reports/{narrowed['id']}/release").status_code == 200

    # The document itself says which version it is and what it replaces.
    data = _dataset(db, project_id)
    data["meta"]["report_version"] = 2
    data["meta"]["replaces"] = {"version": 1, "generated_at": "2026-11-20T08:00:00+00:00"}
    for lang, said in (
        ("en", "Version 2 · replaces version 1 of 20 Nov 2026"),
        ("id", "Versi 2 · menggantikan versi 1 tertanggal 20 Nov 2026"),
    ):
        for kind in HUMAN_KINDS:
            page = _text(html_r.render_html(data, kind, lang, {} if kind == "delta" else None))
            assert said in page, (kind, lang)
            words = _docx_text(
                docx_report.render_docx(data, kind, lang, {} if kind == "delta" else None)
            )
            assert said in words, (kind, lang)


def test_an_installation_may_ask_that_another_person_releases(
    client, db, make_user, login, scene
) -> None:
    lead, target = scene
    project_id = target.project_id
    admin = make_user(Role.ADMIN)
    tester = make_user(Role.TESTER)
    login(lead)
    # Off by default: whoever generated may release.
    own = _gen(client, project_id, "tracker", "json").json()
    assert own["releasable"] is True
    assert client.post(f"/api/reports/{own['id']}/release").status_code == 200
    client.post("/api/auth/logout")

    login(admin)
    _identity(client, require_separate_releaser=True)
    client.post("/api/auth/logout")
    login(lead)
    made = _gen(client, project_id, "tracker", "csv").json()
    assert made["releasable"] is False
    refused = client.post(f"/api/reports/{made['id']}/release")
    assert refused.status_code == 409 and "another person" in refused.json()["detail"]
    client.post("/api/auth/logout")
    login(tester)
    assert client.get(f"/api/reports/{made['id']}").json()["releasable"] is True
    done = client.post(f"/api/reports/{made['id']}/release").json()
    assert done["status"] == "released" and done["released_by_name"] == "Tester"


def test_reports_from_before_releases_were_recorded_stay_readable(db, scene) -> None:
    """The migration marks what existed as released at the time it was made,
    with no releaser named, and counts versions in the order of generation:
    nobody loses a report they could read."""
    import os

    from alembic.config import Config
    from alembic.script import ScriptDirectory
    from sqlalchemy import text

    from alembic import command
    from app.db import get_engine

    lead, target = scene
    project_id, lead_id = target.project_id, lead.id
    db.close()
    cfg = Config(os.path.join(os.path.dirname(__file__), "..", "alembic.ini"))
    script = ScriptDirectory.from_config(cfg)
    mine = next(r for r in script.walk_revisions() if r.path.endswith("firm_report.py"))
    old = [uuid.uuid4() for _ in range(3)]
    try:
        command.downgrade(cfg, mine.down_revision)
        with get_engine().begin() as conn:
            assert "version" not in {
                row[0]
                for row in conn.execute(
                    text(
                        "SELECT column_name FROM information_schema.columns "
                        "WHERE table_name = 'reports'"
                    )
                )
            }
            for i, (report_id, kind) in enumerate(
                zip(old, ("technical", "technical", "closure"), strict=True)
            ):
                conn.execute(
                    text(
                        "INSERT INTO reports (id, project_id, kind, format, lang, title, filename, "
                        "content_type, size, data, snapshot, finding_count, scope_targets, "
                        "generated_by, created_at) VALUES (:id, :p, :kind, 'pdf', 'en', 't', "
                        "'f.pdf', 'application/pdf', 1, 'x', '{}', 0, '[]', :u, "
                        "now() - make_interval(hours => :age))"
                    ),
                    {"id": report_id, "p": project_id, "kind": kind, "u": lead_id, "age": 10 - i},
                )
    finally:
        command.upgrade(cfg, "head")
    rows = {
        row.id: row
        for row in db.execute(
            select(
                Report.id,
                Report.version,
                Report.replaces_report_id,
                Report.released_at,
                Report.released_by,
                Report.created_at,
            )
        )
    }
    first, second, letter = (rows[i] for i in old)
    assert (first.version, first.replaces_report_id) == (1, None)
    assert (second.version, second.replaces_report_id) == (2, first.id)
    assert (letter.version, letter.replaces_report_id) == (1, None)
    for row in rows.values():
        assert row.released_at == row.created_at and row.released_by is None


def test_a_project_is_deleted_with_what_was_written_for_its_reports(
    client, db, make_user, login, scene
) -> None:
    lead, target = scene
    project_id = target.project_id
    admin = make_user(Role.ADMIN)
    login(admin)
    assert _write(client, project_id, "conclusion", "en", "Retest.").status_code == 200
    added = client.post(f"/api/projects/{project_id}/testers", json={"user_id": str(lead.id)})
    assert added.status_code == 201
    first = _gen(client, project_id, "tracker", "json").json()
    assert client.post(f"/api/reports/{first['id']}/release").status_code == 200
    assert _gen(client, project_id, "tracker", "json").json()["replaces_report_id"] == first["id"]
    # An account listed as a tester is on record: it is disabled, not deleted.
    assert client.delete(f"/api/users/{lead.id}").status_code == 409

    assert client.delete(f"/api/projects/{project_id}").status_code == 204
    db.expire_all()
    assert db.scalars(select(Report)).all() == []
    assert db.scalars(select(ProjectReportText)).all() == []
    assert db.scalars(select(ProjectTester)).all() == []


# ── who accepted which risk ──────────────────────────────────────────────────


def _accept(client, finding: Finding, **body):
    until = (date.today() + timedelta(days=90)).isoformat()
    return client.post(
        f"/api/findings/{finding.id}/risk-accept",
        json={"until": until, "reason": "Compensating control in place", **body},
    )


@pytest.mark.parametrize("lang", LANGS)
def test_by_the_client_is_said_only_of_an_acceptance_recorded_on_behalf_of_someone(
    client, db, make_user, login, scene, lang
) -> None:
    lead, target = scene
    project_id = target.project_id
    one = _finding(db, target, "Missing rate limit", severity=Severity.MEDIUM)
    two = _finding(db, target, "Weak cipher offered", severity=Severity.LOW)
    login(lead)
    accepted = _accept(client, one)
    assert accepted.status_code == 200 and accepted.json()["risk_accepted_on_behalf_of"] == ""

    by_client = ("by the client", "oleh klien", "the client's")
    formal = "formally risk-accepted" if lang == "en" else "diterima sebagai risiko secara formal"
    who = t(lang, "accept.by", n=1, name="Lia Lead", role="Lead")

    def documents() -> list[tuple[str, str]]:
        data = _dataset(db, project_id, lang)
        out = []
        for kind in HUMAN_KINDS:
            delta = {} if kind == "delta" else None
            out.append((kind, _text(html_r.render_html(data, kind, lang, delta))))
            out.append((kind, _docx_text(docx_report.render_docx(data, kind, lang, delta))))
        return out

    for kind, text in documents():
        for phrase in by_client:
            assert phrase not in text, (kind, phrase)
        if kind == "closure":
            # The letter says the risk is formally accepted, and by whom.
            assert formal in text and who in text, kind
        if kind == "technical":
            assert t(lang, "sec.acceptances") in text and "Lia Lead" in text, kind

    # Recorded as accepted on behalf of the client's person: that is what is quoted.
    stated = _accept(client, two, on_behalf_of="  Budi Santoso,   CISO of Acme Corp ")
    assert stated.json()["risk_accepted_on_behalf_of"] == "Budi Santoso, CISO of Acme Corp"
    quoted = t(
        lang,
        "accept.client",
        n=1,
        client="Budi Santoso, CISO of Acme Corp",
        name="Lia Lead",
        role="Lead",
    )
    assert ("by the client" in quoted) or ("oleh klien" in quoted)
    for kind, text in documents():
        if kind == "closure":
            assert quoted in text and who in text, kind
        if kind in ("technical", "executive"):
            assert "Budi Santoso, CISO of Acme Corp" in text, kind
    entry = db.scalars(
        select(AuditLog)
        .where(AuditLog.action == "finding.risk_accept")
        .order_by(AuditLog.id.desc())
    ).first()
    assert entry.details["on_behalf_of"] == "Budi Santoso, CISO of Acme Corp"


def test_an_acceptance_without_a_name_does_not_keep_an_earlier_one(
    client, db, make_user, login, scene
) -> None:
    lead, target = scene
    finding = _finding(db, target, "Missing rate limit")
    login(lead)
    assert _accept(client, finding, on_behalf_of="Budi Santoso").status_code == 200
    reopened = client.patch(f"/api/findings/{finding.id}", json={"status": "reopened"})
    assert reopened.status_code == 200, reopened.text
    assert _accept(client, finding).json()["risk_accepted_on_behalf_of"] == ""
    assert "the client" not in closure_summary(
        "en",
        _dataset(db, target.project_id)["stats"],
        _dataset(db, target.project_id)["acceptances"],
    )
    assert _accept(client, finding, on_behalf_of="x" * 201).status_code == 422


def test_the_capacity_named_is_the_accepting_accounts_role_and_the_firms(db) -> None:
    rows = [
        {"accepted_by": "Lia Lead", "capacity": "Lead", "on_behalf_of": ""},
        {"accepted_by": "Lia Lead", "capacity": "Lead", "on_behalf_of": ""},
        {"accepted_by": "", "capacity": "", "on_behalf_of": ""},
        {"accepted_by": "", "capacity": "", "on_behalf_of": "Budi Santoso"},
    ]
    said = firm_text.acceptance_text("en", rows, FIRM)
    assert said == (
        "Of the risk acceptances: 2 accepted by Lia Lead (Lead, Northwind Security). "
        "1 with no accepting person on record. "
        "1 accepted by the client, in the person of Budi Santoso."
    )
    assert firm_text.acceptance_text("en", []) == ""
    assert "oleh klien" in firm_text.acceptance_text("id", rows[3:])
    assert "oleh klien" not in firm_text.acceptance_text("id", rows[:3])


# ── the letter: a closure only when nothing is open ──────────────────────────


@pytest.mark.parametrize("lang", LANGS)
def test_the_letter_is_a_closure_letter_only_when_no_finding_is_open(
    client, db, make_user, login, scene, lang
) -> None:
    lead, target = scene
    project_id = target.project_id
    login(lead)
    status_title, closure_title = t(lang, "title.status_letter"), t(lang, "title.closure")

    data = _dataset(db, project_id, lang)
    stats = data["stats"]
    assert stats["open"] == 2 and stats["resolved"] == 1
    page = html_r.render_html(data, "closure", lang)
    text = _text(page)
    words = _docx_text(docx_report.render_docx(data, "closure", lang))
    for said in (text, words):
        assert status_title in said and closure_title not in said
        assert t(lang, "status.subject", eng=data["project"]["name"]) in said
        assert t(lang, "closure.open_some", open=2) in said
    assert f"<title>{status_title}</title>" in page
    not_a_closure = "It is not a closure" if lang == "en" else "bukan penutupan"
    assert not_a_closure in text and not_a_closure in words
    # Its own preconditions, in figures: confirmed, fixed and verified, accepted, open.
    strip = page[page.index('<div class="sumstrip">') : page.index('<div class="cbar">')]
    assert re.findall(r"<b>(\d+)</b>", strip) == ["3", "1", "0", "2"]
    assert t(lang, "closure.open") in strip
    made = _gen(client, project_id, "closure", "docx", lang).json()
    assert made["title"] == status_title

    # Nothing open: one fixed and verified, one accepted, one closed before.
    findings = list(db.scalars(select(Finding).where(Finding.project_id == project_id)))
    for finding in findings:
        if finding.status == FindingStatus.OPEN:
            assert _accept(client, finding).status_code == 200
        elif finding.status == FindingStatus.IN_PROGRESS:
            finding.status = FindingStatus.CLOSED
    db.commit()
    data = _dataset(db, project_id, lang)
    assert data["stats"]["open"] == 0
    page = html_r.render_html(data, "closure", lang)
    text = _text(page)
    words = _docx_text(docx_report.render_docx(data, "closure", lang))
    for said in (text, words):
        assert closure_title in said and status_title not in said
        assert t(lang, "closure.subject", eng=data["project"]["name"]) in said
        assert t(lang, "closure.open_none") in said and not_a_closure not in said
    assert re.findall(
        r"<b>(\d+)</b>",
        page[page.index('<div class="sumstrip">') : page.index('<div class="cbar">')],
    ) == ["3", "2", "1", "0"]
    assert _gen(client, project_id, "closure", "docx", lang).json()["title"] == closure_title


def test_the_letter_says_non_destructive_only_where_no_scan_changed_a_target(db, scene) -> None:
    _lead, target = scene
    data = _dataset(db, target.project_id)
    assert "was non-destructive" in _text(html_r.render_html(data, "closure", "en"))
    data["coverage"]["destructive"] = True
    for lang in LANGS:
        text = _text(html_r.render_html(data, "closure", lang))
        assert t(lang, "closure.body3_destructive") in text
        assert t(lang, "closure.body3") not in text
    assert "non-destructive" not in _docx_text(docx_report.render_docx(data, "closure", "en"))


# ── the export for SysReptor ─────────────────────────────────────────────────

# reptor's predefined finding fields and what each holds (reptor/settings.py,
# DEFAULT_PROJECT_DESIGN, read at reptor 0.39): the rules its own check of an
# uploaded finding applies.
_REPTOR_FIELDS = {
    "title": str,
    "cvss": str,
    "summary": str,
    "description": str,
    "precondition": str,
    "impact": str,
    "recommendation": str,
    "short_recommendation": str,
    "retest_notes": str,
    "references": list,
    "affected_components": list,
    "severity": ("info", "low", "medium", "high", "critical"),
    "retest_status": ("open", "resolved", "partial", "changed", "accepted", "new"),
    "owasp_top10_2021": tuple(f"A{n:02d}_2021" for n in range(1, 11)),
    "wstg_category": (
        "INFO",
        "CONF",
        "IDNT",
        "ATHN",
        "ATHZ",
        "SESS",
        "INPV",
        "ERRH",
        "CRYP",
        "BUSL",
        "CLNT",
        "APIT",
    ),
}


def _reptor_accepts(item: dict) -> None:
    assert set(item) == {"status", "data"} and item["status"] == "in-progress"
    for key, value in item["data"].items():
        rule = _REPTOR_FIELDS[key]  # a field SysReptor does not predefine fails here
        if isinstance(rule, tuple):
            assert value in rule, (key, value)
        elif rule is list:
            assert isinstance(value, list) and all(isinstance(x, str) for x in value), key
        else:
            assert isinstance(value, str), key
    assert item["data"]["title"]


def test_the_sysreptor_export_is_a_list_of_findings_reptor_reads(
    client, db, make_user, login, scene
) -> None:
    lead, target = scene
    hostile = _finding(
        db,
        target,
        "![x](http://attacker.example/p.png) <img src=x> *bold* [link](javascript:1)",
        severity=Severity.HIGH,
        description="Reflected <script>alert(1)</script> in `q`",
        evidence="GET /search?q=``` HTTP/1.1\n```\nHTTP/1.1 200 OK",
    )
    _finding(db, target, "Not a finding", FindingStatus.FALSE_POSITIVE)
    hostile.cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
    db.commit()
    login(lead)
    made = _gen(client, target.project_id, "technical", "sysreptor")
    assert made.status_code == 201, made.text
    assert made.json()["filename"].endswith("-technical-en.sysreptor.json")
    items = json.loads(client.get(f"/api/reports/{made.json()['id']}/download").content)
    assert isinstance(items, list) and len(items) == 4  # the false positive is left out
    for item in items:
        _reptor_accepts(item)
    by_title = {item["data"]["title"]: item["data"] for item in items}
    assert "Not a finding" not in by_title
    data = by_title[hostile.title]  # a title is a plain string: kept as it is
    assert data["cvss"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
    assert data["severity"] == "high" and data["owasp_top10_2021"] == "A03_2021"
    assert data["affected_components"] == ["https://api.example.test/search (q)"]
    # Text from a target is shown as text: nothing in it is Markdown or HTML.
    assert data["summary"] == r"Reflected \<script\>alert(1)\</script\> in \`q\`"
    # Evidence sits in a fence longer than any run of backticks inside it.
    assert "````\nGET /search?q=``` HTTP/1.1\n```\nHTTP/1.1 200 OK\n````" in data["description"]
    assert by_title["Old banner"]["retest_status"] == "resolved"
    assert "retest_status" not in by_title["Verbose errors"]
    # A finding with no vector says so in the way SysReptor does.
    assert by_title["Old banner"]["cvss"] in ("n/a",) or by_title["Old banner"]["cvss"].startswith(
        "CVSS:"
    )
    # It is an export of the technical report only.
    for kind in ("executive", "tracker", "closure", "delta"):
        assert _gen(client, target.project_id, kind, "sysreptor").status_code == 400, kind


def test_a_sysreptor_finding_holds_only_what_the_importer_predefines() -> None:
    row = {
        "ref": "RS-001",
        "title": "SQL injection",
        "description": "",
        "severity": "critical",
        "status": "risk_accepted",
        "cvss3_vector": "",
        "cvss4_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "cwe": "CWE-89",
        "cwe_name": "SQL injection",
        "cve": "",
        "owasp_category": "",
        "endpoint": "https://shop.example.test/orders",
        "param": "",
        "base_url": "https://shop.example.test",
        "target_hostname": "shop.example.test",
        "evidence": "",
        "proof": [],
        "remediation": "Use parameterized queries.",
        "references": ["https://owasp.org/x", "https://owasp.org/x"],
        "mitigation": {
            "action": "Parameterize\n the   query.",
            "references": ["https://owasp.org/x"],
        },
    }
    item = sysreptor.finding(row)
    _reptor_accepts(item)
    data = item["data"]
    assert data["cvss"].startswith("CVSS:4.0/") and data["retest_status"] == "accepted"
    assert "owasp_top10_2021" not in data and "cwe" not in data
    assert "CWE-89 (SQL injection)" in data["description"]
    assert data["references"] == ["https://owasp.org/x"]
    assert data["short_recommendation"] == "Parameterize the query."
    assert data["recommendation"] == "Use parameterized queries."
    assert data["affected_components"] == ["https://shop.example.test/orders"]
    assert sysreptor.finding({**row, "cvss4_vector": ""})["data"]["cvss"] == "n/a"
