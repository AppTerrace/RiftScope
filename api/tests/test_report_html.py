"""The PDF reports' HTML: the Signal layout renders for every kind and language,
carries everything it needs inside the document, and survives awkward input."""

import re

import pytest

from app.enums import FindingStatus, Severity
from app.models import Project, Target, User
from app.rbac import Role
from app.reporting import delta as delta_mod
from app.reporting import html as html_r
from app.reporting import html_css, theme
from app.reporting.dataset import build_dataset
from tests.test_report_integrity import _finding

KINDS = ("executive", "technical", "delta", "closure")


@pytest.fixture
def data(db, make_user, make_target):
    make_user(Role.LEAD)
    target = make_target(ready=True)
    _finding(db, target, "SQL injection in order search", severity=Severity.CRITICAL)
    _finding(db, target, "Verbose errors", FindingStatus.IN_PROGRESS, severity=Severity.LOW)
    _finding(db, target, "Old banner", FindingStatus.CLOSED, severity=Severity.INFO)
    db.expire_all()
    project = db.get(Project, target.project_id)
    return build_dataset(db, project, "en", db.query(User).first())


@pytest.mark.parametrize("lang", ["en", "id"])
@pytest.mark.parametrize("kind", KINDS)
def test_every_kind_renders_in_both_languages(data, kind, lang) -> None:
    delta = delta_mod.compute_delta(data, {}) if kind == "delta" else None
    page = html_r.render_html(data, kind, lang, delta)
    assert page.startswith("<!doctype html>")
    assert "RiftScope" in page and "Q4 External Assessment" in page
    # Findings are open here, so the letter is headed a status letter, not a
    # closure (tests/test_report_firm.py holds the rule).
    title = "title.status_letter" if kind == "closure" else f"title.{kind}"
    assert html_r.t(lang, title) in page


@pytest.mark.parametrize("kind", KINDS)
def test_the_document_loads_nothing_from_outside(data, kind) -> None:
    """The API runs air-gapped and Chromium is handed one string: fonts are
    embedded, and no stylesheet, script, image or font points at a URL."""
    page = html_r.render_html(data, kind, "en", delta_mod.compute_delta(data, {}))
    assert '@font-face{font-family:"Geist"' in page
    assert '@font-face{font-family:"Geist Mono"' in page
    assert "<script" not in page and "<link" not in page and "<img" not in page
    assert not re.search(r"url\((?!data:font/woff2;base64,|#)", page)
    assert not re.search(r"\b(src|href)\s*=", page)


def test_severity_and_status_colours_come_from_the_theme(data) -> None:
    page = html_r.render_html(data, "technical", "en")
    critical, _ = theme.SEVERITY["critical"]
    assert f'class="chip" style="background:{critical};' in page
    assert theme.STATUS_COLOR["in_remediation"] in page  # the in-progress finding's tag


def test_text_from_findings_is_escaped(db, make_user, make_target) -> None:
    make_user(Role.LEAD)
    target = make_target(ready=True)
    _finding(
        db,
        target,
        '<script>alert(1)</script> & "quotes"',
        description="<img src=x onerror=alert(1)>",
        evidence="GET /search?q=<svg/onload=1> HTTP/1.1\nHost: x",
    )
    db.expire_all()
    data = build_dataset(db, db.get(Project, target.project_id), "en", db.query(User).first())
    for kind in KINDS:
        page = html_r.render_html(data, kind, "en", delta_mod.compute_delta(data, {}))
        assert "<script>alert(1)" not in page and "<img src=x" not in page
        assert "<svg/onload" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_r.render_html(data, "technical", "en")


def test_listing_marks_the_tested_parameter_and_escapes_around_it() -> None:
    out = html_r._listing("GET /s?a=1&q=<b>'x HTTP/1.1\nHTTP/1.1 200 OK\n# note\nbody  // why", "q")
    assert "<mark>&lt;b&gt;&#x27;x</mark>" in out
    assert out.count('class="ln rq"') == 1 and out.count('class="ln rs"') == 1
    assert '<div class="ln c"># note</div>' in out
    assert '<span class="c">  // why</span>' in out
    # A parameter the request does not carry marks nothing.
    assert "<mark>" not in html_r._listing("GET /s?a=1 HTTP/1.1", "q")


def test_cover_names_a_few_targets_and_counts_the_rest(db, make_user, make_target) -> None:
    make_user(Role.LEAD)
    first = make_target(ready=True)
    for i in range(7):
        db.add(
            Target(
                project_id=first.project_id,
                type="web_app",
                label=f"t{i}",
                base_url=f"https://h{i}.example.test",
                hostname=f"h{i}.example.test",
                verification_token=f"tok{i}",
                created_by=first.created_by,
            )
        )
    db.commit()
    db.expire_all()
    data = build_dataset(db, db.get(Project, first.project_id), "en", db.query(User).first())
    cover = html_r._cover(data, "en", "executive")
    assert cover.count('<span class="mono">') == 5
    assert "+3 more" in cover and "Targets · 8" in cover


def test_delta_without_a_base_or_changes_still_renders(data) -> None:
    page = html_r.render_html(data, "delta", "en")  # no delta computed at all
    assert "Change (Delta) Report" in page and "No material changes" in page
    # Against an empty base everything open is new, and the bars add up to it.
    delta = delta_mod.compute_delta(data, {})
    page = html_r.render_html(data, "delta", "en", delta)
    assert delta["open_now"] == 2 and "How 0 became 2" in page
    assert "<b>+2</b><em>2</em>" in page


def test_waterfall_axis_fits_the_largest_total() -> None:
    assert [html_r._axis_step(n) for n in (0, 5, 6, 38, 50, 51, 400, 2600)] == [
        1,
        1,
        2,
        10,
        10,
        20,
        100,
        1000,
    ]


def test_long_titles_step_the_cover_title_down() -> None:
    assert html_r._title_class("Executive Summary") == ""
    assert html_r._title_class("Technical Security Assessment Report") == "long"
    assert html_r._title_class("Laporan Teknis Penilaian Keamanan Berkala Organisasi") == "xlong"
    assert (
        html_r._title_class("Zusammenfassungsbericht") == "long"
    )  # one word too wide at full size


def test_footer_text_cannot_break_out_of_the_stylesheet() -> None:
    css = html_css.stylesheet('a "quoted" \\ footer\nline', "Title")
    assert 'content:"a \\"quoted\\" \\\\ footer line"' in css
