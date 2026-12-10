"""A newer CVE feed held against the versions already on record
(app/scanning/rematch.py): what it files, that it files it once, what it
leaves alone, and that nothing of it is a request to a target."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app import entitlements, sarif, suppressions, sweeps
from app.apk import checks as apk_checks
from app.apk import components as apk_components
from app.apk import rules as apk_rules
from app.config import get_settings
from app.db import get_sessionmaker
from app.enums import FindingStatus, ProjectStatus, Severity, TestClass
from app.models import (
    ApkAnalysis,
    AuditLog,
    CveFeedRematch,
    Finding,
    NotificationChannel,
    NotificationDelivery,
    Project,
    TargetFact,
)
from app.offline import packages
from app.rbac import Role
from app.scanning import checks, cve_feed, rematch, runner
from app.scanning import settings as scan_settings
from app.scanning.normalize import fingerprint, normalize
from tests import defpack
from tests.test_definitions import _import, _license

OKHTTP = "com.squareup.okhttp3:okhttp"
POM = "META-INF/maven/com.squareup.okhttp3/okhttp/pom.properties"

CVE_A = {
    "cve": "CVE-2099-1001",
    "product": "okhttp",
    "severity": "medium",
    "cwe": "CWE-295",
    "summary": "Certificate pinning can be bypassed in OkHttp before 3.12.1.",
    "version_end_excluding": "3.12.1",
}
CVE_B = {
    "cve": "CVE-2099-1002",
    "match_tokens": ["com.squareup.okhttp3:okhttp"],
    "severity": "medium",
    "summary": "A crafted response crashes OkHttp before 3.14.",
    "version_end_excluding": "3.14.0",
    "kev": True,
}
NGINX = {
    "cve": "CVE-2099-2001",
    "product": "nginx",
    "severity": "medium",
    "summary": "A request smuggling flaw in nginx before 1.20.",
    "version_end_excluding": "1.20.0",
}


@pytest.fixture(autouse=True)
def _data_dir(tmp_path, monkeypatch):
    """Installed packages go in a directory of the test's own, and no feed is
    kept from one test to the next."""
    monkeypatch.setattr(get_settings(), "offline_data_dir", str(tmp_path / "offline"))
    packages.forget_parsed()
    rematch.forget_feed()
    yield
    rematch.forget_feed()


@pytest.fixture
def admin(client, make_user, login):
    user = make_user(Role.ADMIN)
    login(user)
    _license(client)
    return user


def _feed(client, *records: dict, sequence: int) -> None:
    lines = "".join(json.dumps(r) + "\n" for r in records)
    r = _import(client, defpack.package("cve-db", {"cve-db.jsonl": lines}, sequence=sequence))
    assert r.status_code == 201, r.text
    assert r.json()["packages"][0]["outcome"] == "installed", r.text


def _app(
    db,
    make_target,
    user,
    libraries: list[dict],
    *,
    platform="android",
    package="com.example.shop",
    **over,
):
    target = make_target(ready=True)
    target.type = "mobile_app"
    target.base_url, target.hostname = f"{platform}://{package}", package
    build = ApkAnalysis(
        project_id=target.project_id,
        target_id=target.id,
        filename="shop.apk",
        size=10,
        sha256="ab" * 32,
        package=package,
        platform=platform,
        version_name="3.4.1",
        report={"libraries": libraries, "library_count": len(libraries), **over},
        uploaded_by=user.id,
    )
    db.add(build)
    db.commit()
    return target


def _banner(db, target, value: str, *, at: datetime | None = None, by="response header") -> None:
    when = at or datetime.now(UTC)
    db.add(
        TargetFact(
            target_id=target.id,
            kind="technology",
            value=value,
            place="",
            seen_by=by,
            first_seen_at=when,
            last_seen_at=when,
        )
    )
    db.commit()


def _channel(db, user) -> None:
    db.add(
        NotificationChannel(
            name="Ops",
            kind="webhook",
            url="https://hooks.example.test/x",
            events=["cve_feed.matched"],
            created_by=user.id,
        )
    )
    db.commit()


def _pass(db) -> dict:
    """Ticks until the feed in use is passed; what the ticks did, summed."""
    total = {"targets": 0, "new": 0}
    for _ in range(20):
        out = rematch.tick(db)
        db.expire_all()
        if not out or "skipped" in out:
            return {**total, **out}
        for key in total:
            total[key] += out.get(key, 0)
    raise AssertionError("the pass did not end")


def _findings(db, target) -> list[Finding]:
    db.expire_all()
    return list(
        db.scalars(select(Finding).where(Finding.target_id == target.id).order_by(Finding.cve))
    )


def _again(db) -> None:
    """Forget that the feed in use was passed, as if the pass had been cut short."""
    for run in db.scalars(select(CveFeedRematch)):
        run.finished_at = None
        run.counts = {}
    db.commit()


def _actions(db, *names: str) -> list[AuditLog]:
    db.expire_all()
    return [e for e in db.scalars(select(AuditLog).order_by(AuditLog.id)) if e.action in names]


# ── A mobile app's newest build ──────────────────────────────────────────────


def test_a_newer_feed_files_what_it_matches_in_the_newest_build_once(
    client, admin, make_target, db
) -> None:
    libs = [
        # As an analysis of before the names were kept listed it …
        {"name": OKHTTP, "version": "3.12.0", "source": POM},
        # … and as one lists it now.
        {
            "name": "zlib",
            "version": "1.2.11",
            "source": "lib/arm64-v8a/libz.so",
            "names": ["zlib"],
        },
    ]
    target = _app(db, make_target, admin, libs)
    _channel(db, admin)
    assert rematch.tick(db) == {}  # no feed: nothing to pass

    _feed(client, CVE_A, sequence=1)
    assert _pass(db) == {"targets": 1, "new": 1}
    [a] = _findings(db, target)
    # Filed as the build's own analysis files it …
    assert a.cve == "CVE-2099-1001" and a.engine.value == "apk"
    assert a.test_class == "apk_components"
    assert a.endpoint == "apk://com.example.shop/libraries"
    assert a.param == f"vulnerable_component:{OKHTTP}:CVE-2099-1001"
    assert a.title == f"Known-vulnerable library: {OKHTTP} 3.12.0 (CVE-2099-1001)"
    assert a.cwe == "CWE-295" and a.severity == Severity.MEDIUM
    assert a.status == FindingStatus.OPEN and a.known_exploited is False
    # … and marked: from the feed, seen by nothing.
    assert a.feed_matched_at is not None and a.times_seen == 0
    assert a.first_scan_id is None and a.last_scan_id is None
    assert a.evidence.startswith(f"{OKHTTP} 3.12.0  (identified from {POM})\n")
    assert "From the CVE feed (cve-db 2026.11.01.1)" in a.evidence
    assert "analysed on" in a.evidence and "(version 3.4.1)" in a.evidence
    assert "nothing was sent anywhere" in a.evidence

    # One notification for the target, and the pass on record and audited.
    [told] = db.scalars(select(NotificationDelivery))
    assert told.event == "cve_feed.matched"
    assert told.payload["counts"] == {
        "new": 1,
        "by_severity": {"medium": 1},
        "known_exploited": 0,
        "suppressed_by_rule": 0,
    }
    assert told.payload["source"] == "feed" and told.payload["feed"] == "cve-db 2026.11.01.1"
    [run] = db.scalars(select(CveFeedRematch))
    assert run.feed_key == "cve-db:1" and run.finished_at is not None
    assert run.counts == {"targets": 1, "targets_matched": 1, "new": 1, "builds": 1}
    matched, ended = _actions(db, "cve_feed.matched", "cve_feed.rematch")
    assert matched.target_id == target.id and matched.actor_id is None
    assert matched.details["new"] == 1 and matched.details["requests_sent"] == 0
    assert matched.details["finding_ids"] == [str(a.id)]
    assert ended.entity_id == "cve-db:1" and ended.details["new"] == 1

    # The same feed is not passed again; made again all the same, it files
    # nothing twice and tells nobody twice.
    assert rematch.tick(db) == {}
    _again(db)
    assert _pass(db) == {"targets": 1, "new": 0}
    assert len(_findings(db, target)) == 1
    assert len(list(db.scalars(select(NotificationDelivery)))) == 1
    [run] = db.scalars(select(CveFeedRematch))
    assert run.counts == {"targets": 1, "on_file": 1, "builds": 1}

    # A newer feed knows one more, which is known to be exploited: that one
    # is filed, and the first is left exactly as it was.
    before = (a.updated_at, a.times_seen, a.feed_matched_at)
    _feed(client, CVE_A, CVE_B, sequence=2)
    assert _pass(db) == {"targets": 1, "new": 1}
    a, b = _findings(db, target)
    assert (a.updated_at, a.times_seen, a.feed_matched_at) == before
    assert b.cve == "CVE-2099-1002" and b.known_exploited is True and b.feed_matched_at
    assert b.priority != a.priority  # a band higher, as for any known-exploited finding
    told = list(db.scalars(select(NotificationDelivery).order_by(NotificationDelivery.created_at)))
    assert len(told) == 2 and told[1].payload["counts"]["known_exploited"] == 1
    assert [f["known_exploited"] for f in told[1].payload["findings"]] == [True]
    assert {r.feed_key for r in db.scalars(select(CveFeedRematch))} == {"cve-db:1", "cve-db:2"}


def test_a_finding_from_the_feed_becomes_an_ordinary_one_when_a_build_sees_it(
    client, admin, make_target, db
) -> None:
    target = _app(db, make_target, admin, [{"name": OKHTTP, "version": "3.12.0", "source": POM}])
    _feed(client, CVE_A, sequence=1)
    _pass(db)
    [filed] = _findings(db, target)
    assert filed.feed_matched_at is not None

    # The next build's analysis reports the same library and CVE.
    feed = cve_feed.load_active(db)
    lib = apk_components.Library(OKHTTP, "3.12.0", POM, apk_components.names_of(OKHTTP, POM))
    [hit] = feed.match_component(lib.names, lib.version, lib.name)
    raw = apk_checks.component_finding(
        apk_rules.effective(), apk_rules.base_rules(), "com.example.shop", lib, hit
    )
    new, reopened, hit_rows = runner.upsert_findings(
        db,
        project_id=target.project_id,
        target_id=target.id,
        findings=[normalize(raw, str(target.id))],
    )
    db.commit()
    assert new == [] and reopened == [] and [f.id for f in hit_rows] == [filed.id]
    [seen] = _findings(db, target)
    assert seen.feed_matched_at is None and seen.times_seen == 1
    # What it says is what the build showed: the note of the feed is gone.
    assert "From the CVE feed" not in seen.evidence


def test_what_a_person_decided_stands_and_nothing_is_reopened_or_rerated(
    client, admin, make_target, db
) -> None:
    libs = [{"name": OKHTTP, "version": "3.12.0", "source": POM}]
    target = _app(db, make_target, admin, libs)
    _feed(client, CVE_A, CVE_B, sequence=1)
    _pass(db)
    a, b = _findings(db, target)
    # A person calls one a false positive and confirms another severity for
    # the other, then closes it.
    a.status = FindingStatus.FALSE_POSITIVE
    b.severity, b.severity_confirmed, b.status = Severity.LOW, True, FindingStatus.CLOSED
    db.commit()

    # A newer feed rates both critical.
    worse = [{**CVE_A, "severity": "critical"}, {**CVE_B, "severity": "critical"}]
    _feed(client, *worse, sequence=2)
    assert _pass(db) == {"targets": 1, "new": 0}
    a, b = _findings(db, target)
    assert a.status == FindingStatus.FALSE_POSITIVE and a.severity == Severity.MEDIUM
    assert (b.status, b.severity, b.severity_confirmed) == (
        FindingStatus.CLOSED,
        Severity.LOW,
        True,
    )
    assert _actions(db, "finding.reopened") == []
    assert len(_actions(db, "cve_feed.matched")) == 1  # the first pass's alone


def test_a_false_positive_rule_marks_a_match_as_it_marks_any_new_finding(
    client, admin, make_target, db
) -> None:
    libs = [{"name": OKHTTP, "version": "3.12.0", "source": POM}]
    first = _app(db, make_target, admin, libs)
    _feed(client, CVE_A, sequence=1)
    _pass(db)
    [seen] = _findings(db, first)
    # "This is a false positive, here and from now on in this organization."
    suppressions.create_rule(db, seen, admin, reason="Shaded, not reachable")
    db.commit()

    # Another app of the organization bundles the same library.
    project = db.get(Project, first.project_id)
    second = _app(
        db,
        lambda **_: _second_target(db, project, admin),
        admin,
        libs,
        package="com.example.second",
    )
    _channel(db, admin)
    _again(db)
    _pass(db)
    [marked] = _findings(db, second)
    assert marked.status == FindingStatus.FALSE_POSITIVE
    assert marked.suppressed_by_rule_id is not None and marked.feed_matched_at is not None
    # Counted, not announced: nobody is told of what a rule already answered.
    assert list(db.scalars(select(NotificationDelivery))) == []
    [run] = db.scalars(select(CveFeedRematch))
    assert run.counts["marked_by_rule"] == 1


def _second_target(db, project, user):
    from app.models import Target

    target = Target(
        project_id=project.id,
        type="mobile_app",
        label="Second app",
        base_url="https://second.example.test",
        hostname="second.example.test",
        verification_token="t",
        created_by=user.id,
    )
    db.add(target)
    db.commit()
    return target


def test_only_what_the_list_says_for_certain_is_matched(client, admin, make_target, db) -> None:
    libs = [
        # A name that is not a coordinate, from a file that is no marker file
        # and names no library known by its version string: not matched.
        {"name": "okhttp", "version": "3.12.0", "source": "classes2.dex"},
        # Which part is the group cannot be told.
        {"name": "a:b:okhttp", "version": "3.12.0", "source": POM},
        "not a library",
        {"name": OKHTTP, "version": "3.12.0"},
    ]
    target = _app(db, make_target, admin, libs, library_count=507)
    _feed(client, CVE_A, sequence=1)
    assert _pass(db) == {"targets": 1, "new": 0}
    assert _findings(db, target) == []
    [run] = db.scalars(select(CveFeedRematch))
    # Said, not hidden: four could not be named, and the analysis listed
    # fewer libraries than it counted.
    assert run.counts == {
        "targets": 1,
        "builds": 1,
        "libraries_unnamed": 4,
        "libraries_not_listed": 503,
    }


def test_the_names_of_a_library_are_worked_out_exactly_as_the_analysis_had_them() -> None:
    class Archive:
        files = {
            "META-INF/androidx.core_core.version": b"1.9.0\n",
            "META-INF/kotlinx_coroutines_core.version": b"1.6.4",
            "META-INF/com.google.android.material_material.version": b"1.8.0",
            POM: b"groupId=com.squareup.okhttp3\nartifactId=okhttp\nversion=3.12.0\n",
            "META-INF/maven/org.example/core/pom.properties": b"version=2.0\n",
            "play-services-base.properties": b"version=18.1.0\nclient=play-services-base\n",
            "firebase-auth.properties": b"version=21.0.1\nclient=firebase-auth\n",
            "billing.properties": b"version=5.0.0\n",
        }
        names = list(files)

        def read(self, name: str, limit: int) -> bytes:
            return self.files[name][:limit]

    libs = apk_components.Libraries()
    libs.read_markers(Archive())  # type: ignore[arg-type]
    libs.scan("lib/arm64-v8a/libssl.so", b"OpenSSL 1.1.1k  25 Mar 2021")
    libs.scan("classes.dex", b"okhttp/4.9.0 libcurl/7.79.1 ")
    found = libs.all()
    assert len(found) == 11
    for lib in found:
        assert apk_components.names_of(lib.name, lib.source) == lib.names, lib
    # Where the two do not say, nothing is said.
    assert apk_components.names_of("okhttp", "classes.dex") is None
    assert apk_components.names_of("g:a:b", POM) is None


def test_an_ios_build_and_a_rule_switched_off_file_nothing(client, admin, make_target, db) -> None:
    libs = [{"name": OKHTTP, "version": "3.12.0", "source": POM}]
    ios = _app(db, make_target, admin, libs, platform="ios")
    _feed(client, CVE_A, sequence=1)
    # Its analysis does not match frameworks against a feed; neither does this.
    assert _pass(db)["new"] == 0 and _findings(db, ios) == []

    ios.base_url = "android://com.example.shop"
    build = db.scalar(select(ApkAnalysis))
    build.platform = "android"
    settings = scan_settings.load(db)
    rule = apk_rules.rule_id(apk_checks.component_key("x", "CVE-0000-0000"))
    scan_settings.save(
        db,
        settings.model_copy(update={"apk_rules": {rule: apk_rules.ApkRuleOverride(enabled=False)}}),
        admin.id,
    )
    db.commit()
    _again(db)
    assert _pass(db)["new"] == 0 and _findings(db, ios) == []


# ── A web target's banner ────────────────────────────────────────────────────


def test_the_banner_the_newest_scan_recorded_is_read_as_the_banner_check_reads_it(
    client, admin, make_target, db
) -> None:
    target = make_target(ready=True)
    target.base_url = "https://api.example.test/shop"
    now = datetime.now(UTC)
    _banner(db, target, "server: nginx/1.18.0", at=now)
    # What the catalogue recognised is not matched: the fact does not say
    # which mark gave the version, nor how exact it was.
    _banner(db, target, "nginx 1.18", at=now, by="product catalogue")
    # A header an older scan saw may be gone.
    _banner(db, target, "x-powered-by: nginx/1.14.0", at=now - timedelta(days=3))
    _channel(db, admin)
    _feed(client, NGINX, sequence=1)
    assert _pass(db) == {"targets": 1, "new": 1}
    [f] = _findings(db, target)
    assert f.test_class == TestClass.BANNER_DISCLOSURE.value and f.engine.value == "baseline"
    assert (f.endpoint, f.param, f.cwe) == ("/shop", "banner:nginx", "CWE-1395")
    assert f.owasp_category == "A06:2021" and f.cve == "CVE-2099-2001"
    assert f.title == "Known-vulnerable version: nginx/1.18.0 (CVE-2099-2001)"
    assert f.evidence.startswith("server: nginx/1.18.0\nFrom the CVE feed (cve-db 2026.11.01.1)")
    assert "Nothing was sent to the target." in f.evidence
    assert f.feed_matched_at is not None and f.times_seen == 0 and f.last_scan_id is None
    [run] = db.scalars(select(CveFeedRematch))
    assert run.counts == {"targets": 1, "targets_matched": 1, "new": 1, "banners": 1}
    assert len(list(db.scalars(select(NotificationDelivery)))) == 1

    # The scan that next reads the banner files the very same finding.
    [(_, hits)] = checks.banner_versions("nginx/1.18.0", cve_feed.load_active(db).match).items()
    live = checks.banner_finding("server", "nginx/1.18.0", "/shop", "nginx", hits)
    live.test_class = TestClass.BANNER_DISCLOSURE.value
    new, _, seen = runner.upsert_findings(
        db,
        project_id=target.project_id,
        target_id=target.id,
        findings=[normalize(live, str(target.id))],
    )
    db.commit()
    assert new == [] and [s.id for s in seen] == [f.id]
    [f] = _findings(db, target)
    assert f.feed_matched_at is None and f.times_seen == 1
    assert f.evidence == "server: nginx/1.18.0"


def test_a_banner_is_not_matched_where_that_would_be_a_guess(
    client, admin, make_target, db
) -> None:
    target = make_target(ready=True)
    # Cut where the scan cuts a fact: it may not be the banner as it was read.
    cut = ("server: nginx/1.18.0 " + "x" * 300)[:200]
    _banner(db, target, cut)
    _feed(client, NGINX, sequence=1)
    assert _pass(db)["new"] == 0

    # A version the banner check knows by heart needs no feed: the scan's
    # own finding, not one to file from here.
    db.query(TargetFact).delete()
    _banner(db, target, "server: Apache/2.4.49 (Unix)")
    _again(db)
    assert _pass(db)["new"] == 0 and _findings(db, target) == []

    # A banner finding on file for the product is left as it is, whatever the
    # feed now knows of the version.
    db.query(TargetFact).delete()
    _banner(db, target, "server: nginx/1.18.0")
    earlier = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint=fingerprint(str(target.id), "/", "banner:nginx", "CWE-1395"),
        title="Known-vulnerable version: nginx/1.18.0 (CVE-2021-23017)",
        description="",
        severity=Severity.HIGH,
        engine_severity=Severity.HIGH,
        confidence="medium",
        cvss_vector="",
        cvss_score=0,
        cwe="CWE-1395",
        cve="CVE-2021-23017",
        endpoint="/",
        param="banner:nginx",
        evidence="server: nginx/1.18.0",
        engine="baseline",
        test_class="banner_disclosure",
        status=FindingStatus.RISK_ACCEPTED,
        last_seen_at=datetime.now(UTC),
    )
    db.add(earlier)
    db.commit()
    _again(db)
    assert _pass(db)["new"] == 0
    [kept] = _findings(db, target)
    assert kept.cve == "CVE-2021-23017" and kept.status == FindingStatus.RISK_ACCEPTED
    [run] = db.scalars(select(CveFeedRematch))
    assert run.counts["on_file"] == 1

    # With the banner check switched off, a scan would file none: nor this.
    db.delete(kept)
    settings = scan_settings.load(db)
    scan_settings.save(
        db, settings.model_copy(update={"disabled_checks": ("banner_disclosure",)}), admin.id
    )
    db.commit()
    _again(db)
    assert _pass(db)["new"] == 0 and _findings(db, target) == []


# ── Where and when it runs ───────────────────────────────────────────────────


def test_it_needs_definition_updates_and_passes_the_feed_once_the_edition_has_them(
    client, admin, make_target, db, monkeypatch, community
) -> None:
    target = _app(db, make_target, admin, [{"name": OKHTTP, "version": "3.12.0", "source": POM}])
    _feed(client, CVE_A, sequence=1)
    real = entitlements.current
    monkeypatch.setattr(entitlements, "current", lambda _db: entitlements.community())
    assert "skipped" in rematch.tick(db)
    assert _findings(db, target) == [] and list(db.scalars(select(CveFeedRematch))) == []
    monkeypatch.setattr(entitlements, "current", real)
    assert _pass(db)["new"] == 1


def test_a_pass_is_made_a_slice_at_a_time_and_taken_up_where_it_stopped(
    client, admin, make_target, make_project, db
) -> None:
    libs = [{"name": OKHTTP, "version": "3.12.0", "source": POM}]
    first = _app(db, make_target, admin, libs)
    project = db.get(Project, first.project_id)
    second = _second_target(db, project, admin)
    db.add(
        ApkAnalysis(
            project_id=project.id,
            target_id=second.id,
            filename="b.apk",
            size=1,
            sha256="cd" * 32,
            package="com.example.second",
            report={"libraries": libs},
            uploaded_by=admin.id,
        )
    )
    # A closed project's findings are its record: left alone.
    closed = make_project(status=ProjectStatus.CLOSED)
    shut = _second_target(db, closed, admin)
    db.add(
        ApkAnalysis(
            project_id=closed.id,
            target_id=shut.id,
            filename="c.apk",
            size=1,
            sha256="ef" * 32,
            package="com.example.shut",
            report={"libraries": libs},
            uploaded_by=admin.id,
        )
    )
    db.commit()
    _channel(db, admin)
    _feed(client, CVE_A, sequence=1)

    # No time at all: one target a tick, the next tick the next.
    assert rematch.tick(db, budget=0) == {"targets": 1, "new": 1}
    [run] = db.scalars(select(CveFeedRematch))
    assert run.finished_at is None and run.counts["after"] in (str(first.id), str(second.id))
    assert rematch.tick(db, budget=0) == {"targets": 1, "new": 1}
    assert rematch.tick(db, budget=0) == {"targets": 0, "new": 0}
    db.expire_all()
    [run] = db.scalars(select(CveFeedRematch))
    assert run.finished_at is not None and "after" not in run.counts
    assert run.counts["targets"] == 2 and run.counts["new"] == 2
    assert len(_findings(db, first)) == len(_findings(db, second)) == 1
    assert _findings(db, shut) == []
    # One notification a target, not one a finding nor one a tick.
    told = list(db.scalars(select(NotificationDelivery)))
    assert sorted(t.payload["target"]["id"] for t in told) == sorted(
        [str(first.id), str(second.id)]
    )


def test_the_housekeeping_thread_makes_the_pass(client, admin, make_target, db) -> None:
    target = _app(db, make_target, admin, [{"name": OKHTTP, "version": "3.12.0", "source": POM}])
    _feed(client, CVE_A, sequence=1)
    job = {"cve_feed_rematch": sweeps.MINUTE_JOBS["cve_feed_rematch"]}
    assert sweeps.run_once(get_sessionmaker(), job) == {
        "cve_feed_rematch": {"targets": 1, "new": 1}
    }
    assert len(_findings(db, target)) == 1


# ── Where the mark shows ─────────────────────────────────────────────────────


def test_the_mark_shows_in_the_finding_the_list_the_report_and_the_exports(
    client, admin, make_target, db
) -> None:
    target = _app(db, make_target, admin, [{"name": OKHTTP, "version": "3.12.0", "source": POM}])
    _feed(client, CVE_A, sequence=1)
    _pass(db)
    [f] = _findings(db, target)

    one = client.get(f"/api/findings/{f.id}").json()
    assert one["feed_matched_at"] is not None and one["times_seen"] == 0
    rows = client.get("/api/findings", params={"target_id": str(target.id)}).json()
    rows = rows["items"] if isinstance(rows, dict) else rows
    assert [r["feed_matched_at"] is not None for r in rows] == [True]

    from app.reporting import dataset as report_dataset
    from app.reporting import html as report_html

    project = db.get(Project, target.project_id)
    # Nobody has looked at it and no engine saw it: a lead, listed apart, and
    # said to come from the feed where an engine would be named.
    data = report_dataset.build_dataset(db, project, "en", admin)
    assert data["findings"] == []
    [lead] = data["leads"]
    assert lead["id"] == str(f.id) and lead["feed_matched_at"] is not None
    page = report_html.render_html(data, "technical", "en")
    assert "Medium · CVE feed, not observed" in page
    # Confirmed by a person, it is in the body, and still not called seen.
    f.status = FindingStatus.CONFIRMED
    db.commit()
    data = report_dataset.build_dataset(db, project, "en", admin)
    [row] = data["findings"]
    assert row["feed_matched_at"] is not None
    page = report_html.render_html(data, "technical", "en")
    assert "from the CVE feed, matched against a version on record; not re-observed" in page
    assert "seen 0 times" not in page

    doc = sarif.build([f], {target.id: target})
    [result] = doc["runs"][0]["results"]
    assert result["properties"]["feedMatchedAt"] == f.feed_matched_at.isoformat()
