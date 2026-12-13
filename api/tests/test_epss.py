"""EPSS beside the known-exploited flag (review item S4).

A finding that names a CVE shows FIRST's EPSS score of it — the probability of
exploitation activity in the next 30 days, its percentile and the day it was
made — from the vulnerability feed the installation has (the ``cve-db``
package's ``exploitation.jsonl``), the way it gets the known-exploited mark.
Nothing is fetched to show it. Without the data it is "not known", never zero;
a score older than EPSS_STALE_DAYS says how old it is; and it changes neither
severity nor priority."""

from __future__ import annotations

import io
import json
import uuid
from datetime import date, timedelta
from pathlib import Path

import pytest

from app import exploitation
from app.config import get_settings
from app.enums import Confidence, FindingStatus, ScanEngine, Severity
from app.models import Finding
from app.offline import packages
from app.rbac import Role
from app.scanning import cve_feed
from tests import defpack

SCORED_ON = date(2026, 11, 27)
# Lines as the Update Server's vuln-feed writes them (canonical JSON, sorted by
# CVE); the scores are EPSS's of 27 November 2026.
EXPLOITATION = "".join(
    json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n"
    for rec in [
        {
            "cve": "CVE-2014-0160",
            "epss": 0.99999,
            "percentile": 0.99998,
            "kev": True,
            "kev_added": "2022-05-04",
        },
        {"cve": "CVE-2019-11358", "epss": 0.8682, "percentile": 0.99828},
        {"cve": "CVE-2020-11022", "epss": 0.99215, "percentile": 0.99963},
        {
            "cve": "CVE-2021-44228",
            "epss": 0.99999,
            "percentile": 1.0,
            "kev": True,
            "kev_added": "2021-12-10",
        },
        # Listed by CISA, not scored by EPSS (yet).
        {"cve": "CVE-2099-0001", "kev": True, "kev_added": "2026-11-27"},
    ]
)


def _sources(epss_on: date = SCORED_ON) -> str:
    return json.dumps(
        {
            "format": "riftscope-vulnerability-feed/1",
            "built_at": "2026-11-28T02:00:00+00:00",
            "sources": [
                {
                    "id": "cisa-kev",
                    "name": "Known Exploited Vulnerabilities Catalog",
                    "licence": "CC0-1.0",
                    "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                    "date": "2026-11-27",
                    "version": "2026.11.27",
                    "entries": 3,
                },
                {
                    "id": "first-epss",
                    "name": "Exploit Prediction Scoring System (EPSS)",
                    "licence": "Free to use; attribution requested",
                    "url": "https://epss.empiricalsecurity.com/epss_scores-2026-11-27.csv.gz",
                    "date": epss_on.isoformat(),
                    "version": "v2026.06.15",
                    "entries": 4,
                },
            ],
        }
    )


def _write(tmp_path, exploitation: str = EXPLOITATION, sources: str | None = None) -> str:
    path = tmp_path / cve_feed.EXPLOITATION_FILE
    path.write_text(exploitation)
    (tmp_path / cve_feed.SOURCES_FILE).write_text(sources if sources is not None else _sources())
    return str(path)


# ── Reading the feed ─────────────────────────────────────────────────────────


def test_the_feeds_scores_and_dates_are_read(tmp_path) -> None:
    table = cve_feed.exploitation_in(_write(tmp_path))
    assert table is not None and len(table) == 5
    log4j = table.epss("cve-2021-44228")
    assert (log4j.cve, log4j.score, log4j.percentile, log4j.scored_on) == (
        "CVE-2021-44228",
        0.99999,
        1.0,
        SCORED_ON,
    )
    # A finding naming several CVEs shows the highest score of them.
    assert table.epss_of("CVE-2019-11358, CVE-2020-11022").cve == "CVE-2020-11022"
    # Listed by CISA and not scored: no EPSS, still known to be exploited.
    assert table.epss("CVE-2099-0001") is None
    assert table.listed() == {"CVE-2014-0160", "CVE-2021-44228", "CVE-2099-0001"}
    assert table.kev_added("CVE-2021-44228") == date(2021, 12, 10)
    assert table.kev_added("CVE-2020-11022") is None
    assert table.epss("CVE-2023-0001") is None and table.epss_of("no cve here") is None
    assert table.source("cisa-kev").licence == "CC0-1.0"


def test_lines_out_of_format_are_left_out_and_nothing_fails(tmp_path) -> None:
    body = (
        EXPLOITATION
        + "not json\n"
        + '{"cve": "CVE-2099-0002"}\n'
        + '{"cve": "x", "epss": 0.1, "percentile": 0.1}\n'
    )
    table = cve_feed.exploitation_in(_write(tmp_path, body))
    assert len(table) == 5 and table.skipped == 3
    assert cve_feed.usable_exploitation_file(str(tmp_path / cve_feed.EXPLOITATION_FILE)) == (5, 8)
    assert cve_feed.exploitation_in(None) is None
    assert cve_feed.exploitation_in(str(tmp_path / "missing.jsonl")) is None
    # No sources.json: the scores stand, their day is not known.
    (tmp_path / cve_feed.SOURCES_FILE).unlink()
    (tmp_path / cve_feed.EXPLOITATION_FILE).write_text(EXPLOITATION + "\n")
    assert cve_feed.exploitation_in(str(tmp_path / cve_feed.EXPLOITATION_FILE)).epss_date is None


@pytest.mark.parametrize(
    "line",
    [
        *EXPLOITATION.encode().splitlines(keepends=True),
        b'{"cve":"CVE-2099-0001","epss":0.5}\n',
        b'{"cve":"CVE-2099-0001"}\n',
        b'{"cve":"CVE-2099-0001","epss":1.5,"percentile":0.5}\n',
        b'{"cve":"CVE-2099-0001","kev":true,"kev_added":"2026-02-30"}\n',
        b'{"cve":"CVE-2099-0001","epss":5e-05,"percentile":0.01}\n',
    ],
)
def test_the_quick_reading_of_a_line_is_the_parsers(line) -> None:
    """A line is read without the JSON parser when it is in the feed's own form:
    what that reading makes of it is what the parser makes of it."""
    assert cve_feed._fast(line) in (None, cve_feed._line(json.loads(line)))
    if line in EXPLOITATION.encode().splitlines(keepends=True):
        assert cve_feed._fast(line) is not None


def test_a_finding_shows_the_score_and_its_day_or_nothing_or_not_known(tmp_path) -> None:
    table = cve_feed.exploitation_in(_write(tmp_path))
    today = SCORED_ON + timedelta(days=1)
    shown = cve_feed.epss_view(table, "CVE-2021-44228", today)
    assert shown.known and shown.score == 0.99999 and shown.scored_on == SCORED_ON
    assert (shown.age_days, shown.stale) == (1, False)
    # Names no CVE: nothing to show.
    assert cve_feed.epss_view(table, "", today) is None
    assert cve_feed.epss_view(table, "jquery 1.8.3", today) is None
    # Names one the feed does not score, or there is no feed: not known, not 0.
    assert cve_feed.epss_view(table, "CVE-2023-0001", today) == cve_feed.EpssView(known=False)
    assert cve_feed.epss_view(None, "CVE-2021-44228", today) == cve_feed.EpssView(known=False)


def test_data_older_than_the_stated_age_says_how_old_it_is(tmp_path) -> None:
    table = cve_feed.exploitation_in(_write(tmp_path))
    edge = SCORED_ON + timedelta(days=cve_feed.EPSS_STALE_DAYS)
    assert not cve_feed.epss_view(table, "CVE-2021-44228", edge).stale
    old = cve_feed.epss_view(table, "CVE-2021-44228", edge + timedelta(days=15))
    assert old.stale and old.age_days == cve_feed.EPSS_STALE_DAYS + 15


# ── Kept on the finding, as it stood when the finding was stored ─────────────

NEWER = Path(__file__).parent / "fixtures" / "vuln_feed"


def test_scores_of_model_version_5_are_read_with_their_model_and_day() -> None:
    """FIRST: "EPSS v5 (v2026.06.15): started publishing 2026-06-15"; its file
    has the three fields every version's has (https://www.first.org/epss/data).
    The feed names the model in ``sources.json``, and a score is kept with
    it."""
    table = cve_feed.exploitation_in(str(NEWER / cve_feed.EXPLOITATION_FILE))
    assert table is not None and table.skipped == 0
    assert (table.epss_model, table.epss_date) == ("v2026.06.15", date(2026, 12, 10))
    scored = table.epss("CVE-2021-44228")
    assert (scored.score, scored.percentile) == (0.94358, 0.99955)
    # A model this reader has never heard of is kept as the feed names it.
    later = json.loads((NEWER / cve_feed.SOURCES_FILE).read_text())
    later["sources"][1]["version"] = "v2028.01.01"
    assert cve_feed.Exploitation([], cve_feed._sources_of(later)).epss_model == "v2028.01.01"
    # No sources file: scores, with no model and no day claimed.
    assert cve_feed.Exploitation([], ()).epss_model == ""


def _kept(f: Finding) -> tuple:
    return (f.epss_score, f.epss_percentile, f.epss_model_version, f.epss_scored_on)


def _use(monkeypatch, table) -> None:
    monkeypatch.setattr(cve_feed, "exploitation", lambda db: table)
    monkeypatch.setattr(
        cve_feed, "exploited", lambda db: table.listed() if table is not None else frozenset()
    )


def _scan_stores(db, target, cve: str) -> Finding:
    from app.scanning.normalize import RawFinding, normalize
    from app.scanning.runner import upsert_findings

    raw = RawFinding(
        title="Known-vulnerable JavaScript library: jQuery 3.4.1",
        description="d",
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        cwe="CWE-1395",
        owasp_category="A06:2021",
        cvss_vector="",
        endpoint="/",
        cve=cve,
    )
    upsert_findings(
        db,
        project_id=target.project_id,
        target_id=target.id,
        findings=[normalize(raw, str(target.id))],
    )
    db.commit()
    return db.query(Finding).filter(Finding.target_id == target.id).one()


def test_a_scan_keeps_the_score_with_its_model_and_day(db, make_target, monkeypatch) -> None:
    newer = cve_feed.exploitation_in(str(NEWER / cve_feed.EXPLOITATION_FILE))
    _use(monkeypatch, newer)
    target = make_target(ready=True)
    stored = _scan_stores(db, target, "CVE-2020-11022")
    as_stored = (0.31007, 0.96512, "v2026.06.15", date(2026, 12, 10))
    assert _kept(stored) == as_stored
    # EPSS changes neither the rating nor the priority.
    assert (stored.severity, stored.known_exploited) == (Severity.MEDIUM, False)

    # The next run finds a feed that scores nothing: what was kept for these
    # CVEs stays, and says its own day.
    _use(monkeypatch, None)
    assert _kept(_scan_stores(db, target, "CVE-2020-11022")) == as_stored

    # A later feed scores it again: the newer score, model and day are kept.
    later = cve_feed.Exploitation(
        [cve_feed._line({"cve": "CVE-2020-11022", "epss": 0.4, "percentile": 0.97})],
        (cve_feed.FeedSource("first-epss", "EPSS", "", date(2027, 1, 5), "v2027.01.01"),),
    )
    _use(monkeypatch, later)
    assert _kept(_scan_stores(db, target, "CVE-2020-11022")) == (
        0.4,
        0.97,
        "v2027.01.01",
        date(2027, 1, 5),
    )


def test_a_score_kept_for_other_cves_is_not_left_on_the_finding(
    client, db, make_user, login, make_target, monkeypatch
) -> None:
    _use(monkeypatch, cve_feed.exploitation_in(str(NEWER / cve_feed.EXPLOITATION_FILE)))
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    made = client.post(
        f"/api/targets/{target.id}/findings",
        json={"title": "jQuery 3.4.1", "severity": "medium", "cve": "CVE-2020-11022"},
    )
    assert made.status_code == 201, made.text
    written = db.get(Finding, made.json()["id"])
    assert _kept(written) == (0.31007, 0.96512, "v2026.06.15", date(2026, 12, 10))
    # The person names a CVE the feed does not score: the other CVE's score
    # is not this one's.
    edit = f"/api/findings/{written.id}/text"
    assert client.patch(edit, json={"cve": "CVE-2023-0001"}).status_code == 200
    db.refresh(written)
    assert _kept(written) == (None, None, "", None)
    # And one it scores.
    assert client.patch(edit, json={"cve": "CVE-2021-44228"}).status_code == 200
    db.refresh(written)
    assert _kept(written) == (0.94358, 0.99955, "v2026.06.15", date(2026, 12, 10))
    # No CVE at all: nothing is kept.
    assert client.patch(edit, json={"cve": ""}).status_code == 200
    db.refresh(written)
    assert _kept(written) == (None, None, "", None)


# ── Installed with the cve-db package, shown on the finding ──────────────────


@pytest.fixture
def installed(tmp_path, monkeypatch, client, make_user, login):
    """An admin, a license, and the feed installed from a v2 bundle."""
    from tests.test_definitions import _import, _license, _results

    monkeypatch.setattr(get_settings(), "offline_data_dir", str(tmp_path / "offline"))
    packages.forget_parsed()
    login(make_user(Role.ADMIN))
    _license(client)

    def install(files: dict[str, str], sequence: int = 1) -> dict:
        return _results(_import(client, defpack.package("cve-db", files, sequence=sequence)))

    return install


def _finding(db, target, cve: str, **kw) -> Finding:
    f = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint="fp-" + uuid.uuid4().hex[:10],
        title=kw.get("title", "Known-vulnerable JavaScript library: jQuery 3.4.1"),
        description="d",
        severity=kw.get("severity", Severity.MEDIUM),
        confidence=Confidence.MEDIUM,
        engine=ScanEngine.BASELINE,
        cwe="CWE-1395",
        owasp_category="A06:2021",
        endpoint="/",
        param="js-library:jquery",
        evidence="e",
        cvss_vector="",
        cvss_score=6.1,
        test_class="client_scripts",
        cve=cve,
        status=FindingStatus.CONFIRMED,
    )
    if kw.get("stored", True):
        # As every place that stores a finding does (app/exploitation.py).
        exploitation.feed(db).keep(f)
    db.add(f)
    db.commit()
    return f


def test_a_feed_of_exploitation_data_alone_installs(installed, db) -> None:
    got = installed({cve_feed.EXPLOITATION_FILE: EXPLOITATION, cve_feed.SOURCES_FILE: _sources()})
    assert got["cve-db"]["outcome"] == "installed", got
    table = cve_feed.exploitation(db)
    assert table is not None and table.epss_date == SCORED_ON
    # The catalogue in the feed is the known-exploited mark, records or none.
    assert "CVE-2099-0001" in cve_feed.exploited(db)
    assert cve_feed.active_path(db) is None  # no records to match versions with


def test_an_exploitation_file_with_nothing_usable_is_refused(installed, db) -> None:
    got = installed({cve_feed.EXPLOITATION_FILE: "not json\n", cve_feed.SOURCES_FILE: _sources()})
    assert got["cve-db"]["outcome"] == "refused" and got["cve-db"]["code"] == "validation"
    assert cve_feed.exploitation(db) is None


def test_the_finding_page_shows_the_score_the_finding_keeps_with_its_day_and_model(
    installed, client, db, make_target
) -> None:
    records = json.dumps({"cve": "CVE-2020-11022", "product": "jquery", "affected": ["3.4.1"]})
    files = {
        "cve-db.jsonl": records + "\n",
        cve_feed.EXPLOITATION_FILE: EXPLOITATION,
        cve_feed.SOURCES_FILE: _sources(),
    }
    target = make_target(ready=True)
    # Stored before any feed was installed: it keeps nothing.
    early = _finding(db, target, "CVE-2021-44228", title="Stored before the feed")
    got = installed(files)
    assert got["cve-db"]["outcome"] == "installed", got
    scored = _finding(db, target, "CVE-2019-11358, CVE-2020-11022")
    body = client.get(f"/api/findings/{scored.id}").json()
    epss = body["epss"]
    # Several CVEs: the highest score of theirs. The feed in use still gives
    # that score to one of them, so it is named.
    assert epss["known"] is True and epss["cve"] == "CVE-2020-11022"
    assert (epss["score"], epss["percentile"], epss["scored_on"], epss["model_version"]) == (
        0.99215,
        0.99963,
        "2026-11-27",
        "v2026.06.15",
    )
    assert epss["stale_after_days"] == cve_feed.EPSS_STALE_DAYS
    assert epss["age_days"] == (date.today() - SCORED_ON).days
    # The feed in use says the same today: nothing more to show.
    assert epss["now"] is None
    # EPSS changes neither the rating nor the priority the engine proposed.
    assert body["severity"] == "medium" and body["priority"] is None
    one = _finding(db, target, "CVE-2021-44228", title="Log4Shell")
    shown = client.get(f"/api/findings/{one.id}").json()
    assert shown["epss"]["cve"] == "CVE-2021-44228" and shown["epss"]["score"] == 0.99999
    # The catalogue's day and version stand beside the flag.
    assert (
        shown["known_exploited"],
        shown["kev_added_on"],
        shown["kev_catalog_version"],
        shown["kev_catalog_date"],
    ) == (True, "2021-12-10", "2026.11.27", "2026-11-27")

    # A finding that names no CVE shows nothing; one whose CVE the feed does
    # not score shows "not known".
    plain = _finding(db, target, "", title="Missing security header")
    assert client.get(f"/api/findings/{plain.id}").json()["epss"] is None
    unscored = _finding(db, target, "CVE-2023-0001")
    assert client.get(f"/api/findings/{unscored.id}").json()["epss"] == {
        "known": False,
        "cve": "",
        "score": None,
        "percentile": None,
        "scored_on": None,
        "model_version": "",
        "age_days": None,
        "stale": False,
        "stale_after_days": cve_feed.EPSS_STALE_DAYS,
        "now": None,
    }

    # The one stored before the feed keeps nothing, and is told what the feed
    # in use says today, as that and nothing else.
    before = client.get(f"/api/findings/{early.id}").json()
    assert before["epss"]["known"] is False and before["epss"]["score"] is None
    assert before["epss"]["now"] == {
        "cve": "CVE-2021-44228",
        "score": 0.99999,
        "percentile": 1.0,
        "scored_on": "2026-11-27",
        "model_version": "v2026.06.15",
    }
    assert before["known_exploited"] is False and before["kev_added_on"] is None

    # A newer feed arrives. What the finding keeps is what it was rated with;
    # today's value is beside it, named as today's.
    later = EXPLOITATION.replace('"epss":0.99215', '"epss":0.5')
    assert later != EXPLOITATION
    newer = {
        **files,
        cve_feed.EXPLOITATION_FILE: later,
        cve_feed.SOURCES_FILE: _sources(SCORED_ON + timedelta(days=9)),
    }
    assert installed(newer, sequence=2)["cve-db"]["outcome"] == "installed"
    epss = client.get(f"/api/findings/{scored.id}").json()["epss"]
    assert (epss["score"], epss["scored_on"]) == (0.99215, "2026-11-27")
    assert epss["now"] == {
        "cve": "CVE-2019-11358",
        "score": 0.8682,
        "percentile": 0.99828,
        "scored_on": "2026-12-06",
        "model_version": "v2026.06.15",
    }


def test_without_a_feed_epss_is_not_known(client, make_user, login, db, make_target) -> None:
    login(make_user(Role.ADMIN))
    target = make_target(ready=True)
    f = _finding(db, target, "CVE-2021-44228")
    epss = client.get(f"/api/findings/{f.id}").json()["epss"]
    assert epss["known"] is False and epss["now"] is None


# ── In the report, in English and Indonesian ─────────────────────────────────


def _row(**over) -> dict:
    return {
        "cve": "CVE-2021-44228",
        "known_exploited": True,
        "epss": {
            "known": True,
            "cve": "CVE-2021-44228",
            "score": 0.99999,
            "percentile": 1.0,
            "scored_on": "2026-11-27",
            "age_days": 1,
            "stale": False,
        },
        **over,
    }


def test_the_reports_words_for_epss_in_both_languages() -> None:
    from app.reporting.html import _fmt_dt
    from app.reporting.i18n import epss_percent, epss_text

    assert epss_percent(0.99999) == "99.9%"  # never rounded up to 100%
    assert epss_percent(0.04753) == "4.75%" and epss_percent(0.00043) == "0.043%"
    en = epss_text(_row(), "en", _fmt_dt)
    assert en == (
        "Known exploited (CISA catalogue) · 99.9% chance of exploitation in 30 days · "
        "percentile 100.0 · as of 27 Nov 2026"
    )
    idn = epss_text(_row(), "id", _fmt_dt)
    assert idn.startswith("Diketahui dieksploitasi (katalog CISA) · peluang dieksploitasi 99.9%")
    assert "persentil 100.0" in idn and "per 27 Nov 2026" in idn
    old = _row(known_exploited=False, epss={**_row()["epss"], "age_days": 45, "stale": True})
    assert epss_text(old, "en", _fmt_dt).endswith("(45 days old)")
    assert epss_text(old, "id", _fmt_dt).endswith("(45 hari yang lalu)")
    unknown = _row(known_exploited=False, epss={"known": False})
    assert epss_text(unknown, "en", _fmt_dt) == "Not known"
    assert epss_text(unknown, "id", _fmt_dt) == "Tidak diketahui"
    several = _row(cve="CVE-2019-11358, CVE-2021-44228")
    assert "CVE-2021-44228: 99.9%" in epss_text(several, "en", _fmt_dt)
    # Several CVEs and a feed that has moved on: which one scored it is not kept.
    unnamed = _row(cve="CVE-2019-11358, CVE-2021-44228", epss={**_row()["epss"], "cve": ""})
    assert "highest of its CVEs: 99.9%" in epss_text(unnamed, "en", _fmt_dt)
    assert "tertinggi di antara CVE-nya: " in epss_text(unnamed, "id", _fmt_dt)


def test_the_report_says_the_model_the_catalogue_entry_and_what_the_feed_says_now() -> None:
    from app.reporting.html import _fmt_dt
    from app.reporting.i18n import epss_text

    now = {
        "cve": "CVE-2021-44228",
        "score": 0.5,
        "percentile": 0.97,
        "scored_on": "2026-12-06",
        "model_version": "v2026.06.15",
    }
    kept = _row(
        known_exploited_added_on="2021-12-10",
        known_exploited_catalog_version="2026.11.27",
        known_exploited_catalog_date="2026-11-27",
        epss={**_row()["epss"], "model_version": "v2025.03.14", "now": now},
    )
    assert epss_text(kept, "en", _fmt_dt) == (
        "Known exploited (CISA catalogue 2026.11.27, added 10 Dec 2021) · "
        "99.9% chance of exploitation in 30 days · percentile 100.0 · as of 27 Nov 2026"
        " · EPSS model v2025.03.14 · now 50.0%, percentile 97.0 (scores of 06 Dec 2026)"
    )
    assert epss_text(kept, "id", _fmt_dt) == (
        "Diketahui dieksploitasi (katalog CISA 2026.11.27, ditambahkan 10 Dec 2021) · "
        "peluang dieksploitasi 99.9% dalam 30 hari · persentil 100.0 · per 27 Nov 2026"
        " · model EPSS v2025.03.14 · kini 50.0%, persentil 97.0 (skor per 06 Dec 2026)"
    )
    # The feed says the same as the finding keeps: nothing is said twice.
    same = _row(epss={**_row()["epss"], "model_version": "v2026.06.15", "now": None})
    assert " now " not in epss_text(same, "en", _fmt_dt)
    # Kept nothing, and the feed in use scores it today: that is today's value.
    late = _row(known_exploited=False, epss={"known": False, "now": {**now, "scored_on": None}})
    assert epss_text(late, "en", _fmt_dt) == "Not known · now 50.0%, percentile 97.0"
    # A mark from a feed that carries no catalogue: the flag alone.
    bare = _row(known_exploited_added_on=None, known_exploited_catalog_version="")
    assert epss_text(bare, "en", _fmt_dt).startswith("Known exploited (CISA catalogue) · ")


def test_the_technical_report_prints_it_with_the_finding_facts(installed, db, make_target) -> None:
    from docx import Document

    from app.models import Project, User
    from app.reporting import docx_report, firm_text, machine
    from app.reporting import html as html_r
    from app.reporting.dataset import build_dataset
    from tests import export_check

    installed({cve_feed.EXPLOITATION_FILE: EXPLOITATION, cve_feed.SOURCES_FILE: _sources()})
    target = make_target(ready=True)
    _finding(db, target, "CVE-2021-44228", title="Log4Shell in the search service")
    _finding(db, target, "", title="Missing security header")
    db.expire_all()  # read back as stored (the fixture leaves plain strings in place)
    project = db.get(Project, target.project_id)
    for lang, words, day in (
        ("en", "chance of exploitation in 30 days", "as of 27 Nov 2026 · EPSS model v2026.06.15"),
        ("id", "peluang dieksploitasi", "per 27 Nov 2026 · model EPSS v2026.06.15"),
    ):
        data = build_dataset(db, project, lang, db.query(User).first())
        rows = {f["title"]: f for f in data["findings"]}
        assert rows["Log4Shell in the search service"]["epss"]["known"] is True
        assert rows["Missing security header"]["epss"] is None
        page = html_r.render_html(data, "technical", lang)
        assert words in page and day in page
        assert page.count(words) == 1  # the finding without a CVE has no EPSS fact
        doc = Document(io.BytesIO(docx_report.render_docx(data, "technical", lang)))
        text = "\n".join(c.text for t in doc.tables for row in t.rows for c in row.cells)
        assert "EPSS" in text and words in text and day in text
        # On CISA's catalogue: the day it was added and the catalogue read.
        listed = rows["Log4Shell in the search service"]
        assert listed["known_exploited"] is True
        assert (
            listed["known_exploited_added_on"],
            listed["known_exploited_catalog_version"],
            listed["known_exploited_catalog_date"],
        ) == ("2021-12-10", "2026.11.27", "2026-11-27")
        entry = (
            "CISA catalogue 2026.11.27, added 10 Dec 2021"
            if lang == "en"
            else "katalog CISA 2026.11.27, ditambahkan 10 Dec 2021"
        )
        assert entry in page and entry in text
        # The manifest names EPSS with the model version the scores are of.
        (epss,) = [e for e in data["standards"] if e["standard"] == "epss"]
        assert (epss["version"], epss["findings"]) == ("v2026.06.15", 1)
        assert epss["as_of"] == "2026-11-27"
        (row,) = [r for r in firm_text.standards_rows(data, "en") if r["title"] == "EPSS"]
        assert row["version"] == "v2026.06.15" and "model version shown" in row["about"]
        # The JSON export carries the same, and passes its schema (the suite
        # holds every export it writes to the schema it names).
        exported = json.loads(machine.json_bytes(export_check.whole(data)))
        assert exported["meta"]["schema_version"] == "1.2"
        out = {f["title"]: f for f in exported["findings"]}["Log4Shell in the search service"]
        assert out["epss"]["model_version"] == "v2026.06.15" and out["epss"]["now"] is None
        assert out["known_exploited_added_on"] == "2021-12-10"
        assert out["known_exploited_catalog_version"] == "2026.11.27"
