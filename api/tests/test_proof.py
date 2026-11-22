"""A finding keeps the request and the answer that showed it
(app/scanning/exchanges.py): masked before anything is stored, cut to size,
shown with the finding, and never holding a session.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.models import FindingExchange
from app.rbac import Role
from app.scanning import exchanges
from app.scanning.auth import Scrubber
from app.scanning.exchanges import Exchange, Proof
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import ScopedHttpClient
from tests.test_scans import _ready_scannable_target, _run_full_scan

SESSION = "s3ss10n-0f-th3-sc4n-4bcdef"


def _client(answers, **kw) -> ScopedHttpClient:
    """The scan's client with a stand-in sender: ``answers(method, url,
    headers, body)`` gives (status, headers, text)."""
    now = datetime.now(UTC)
    ctx = EgressContext(
        allowed_hosts=frozenset({"app.test"}),
        allowed_ports=frozenset({443}),
        window_start=now - timedelta(hours=1),
        window_end=now + timedelta(hours=1),
        allow_destructive=True,
    )

    def sender(method, url, timeout, headers=None, body=None):
        return answers(method, url, headers or {}, body)

    return ScopedHttpClient(
        ctx,
        rate_limiter=RateLimiter(1000),
        resolver=lambda host: ["93.184.216.34"],
        sender=sender,
        **kw,
    )


def _exchange(**kw) -> Exchange:
    base = {
        "method": "GET",
        "url": "https://app.test/item?id=5",
        "request_headers": {"User-Agent": "RiftScope"},
        "request_body": None,
        "status": 200,
        "response_headers": {"content-type": "text/html"},
        "response_text": "<html>ok</html>",
    }
    return Exchange(**{**base, **kw})


# ── What the client keeps ────────────────────────────────────────────────────


def test_every_answer_carries_the_request_it_answers() -> None:
    client = _client(lambda m, u, h, b: (200, {"Content-Type": "text/html"}, "<p>hello</p>"))
    resp = client.request("POST", "https://app.test/save", {"X-Probe": "1"}, body=b"a=1")
    ex = resp.exchange
    assert ex is not None and ex is client.exchanges[-1]
    assert (ex.method, ex.url, ex.status) == ("POST", "https://app.test/save", 200)
    assert ex.request_headers["X-Probe"] == "1" and ex.request_body == b"a=1"
    assert ex.response_text == "<p>hello</p>" and ex.seq == 1
    for n in range(exchanges.REMEMBERED + 5):
        client.get(f"https://app.test/p{n}")
    # Bounded: a long run does not hold every answer it was given.
    assert len(client.exchanges) == exchanges.REMEMBERED
    assert client.exchanges[-1].seq == exchanges.REMEMBERED + 6


def test_a_check_that_names_no_proof_is_given_its_last_request_at_that_address() -> None:
    recent = [
        _exchange(url="https://app.test/search?q=a", seq=1),
        _exchange(url="https://app.test/other", seq=2),
        _exchange(url="https://app.test/search?sort=x", seq=3),
    ]
    # The one that carries the finding's parameter, where one does…
    (found,) = exchanges.observed(recent, "/search", "q")
    assert found.exchange.seq == 1 and found.role == exchanges.OBSERVED
    # …otherwise the newest at that address; and nothing where none was made.
    assert exchanges.observed(recent, "/search")[0].exchange.seq == 3
    assert exchanges.observed(recent, "https://app.test/search?x=1")[0].exchange.seq == 3
    assert exchanges.observed(recent, "/nowhere", "q") == []


# ── Masking ──────────────────────────────────────────────────────────────────


def test_a_session_is_masked_wherever_it_travels() -> None:
    scrub = Scrubber((), (SESSION,))
    ex = _exchange(
        method="POST",
        url=f"https://app.test/save?token={SESSION}&id=5",
        request_headers={
            "User-Agent": "RiftScope",
            "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.e30.abc",
            "Cookie": f"sid={SESSION}; lang=en",
            "X-Api-Key": "k-123456789",
            "X-Probe": f"echo {SESSION}",
        },
        request_body=f"comment=hello&sid={SESSION}".encode(),
        response_headers={
            "content-type": "text/html",
            "set-cookie": f"sid={SESSION}; Path=/; HttpOnly\ncsrf=abcdef123456; Path=/",
        },
        response_text=f"<html>your session is {SESSION}</html>",
    )
    row = exchanges.stored(Proof(ex, note=f"sent with {SESSION}"), scrub)
    text = repr(row)
    assert SESSION not in text and "eyJhbGciOiJIUzI1NiJ9" not in text
    assert "k-123456789" not in text and "abcdef123456" not in text
    headers = dict(row["request_headers"])
    # What a replay needs is still there: which cookies, which scheme.
    assert headers["Cookie"] == f"sid={exchanges.MASK}; lang={exchanges.MASK}"
    assert headers["Authorization"] == f"Bearer {exchanges.MASK}"
    assert headers["X-Api-Key"] == exchanges.MASK
    answered = dict(row["response_headers"])
    assert answered["set-cookie"].startswith(f"sid={exchanges.MASK}; Path=/; HttpOnly")
    assert "id=5" in row["url"] and "comment=hello" in row["request_body"]


def test_a_session_renewed_since_is_masked_by_the_mask_of_its_moment() -> None:
    """The client's mask is rebuilt when a session is renewed; the old value
    was in the answers of its time, and is masked there by the mask they
    were sent under."""
    then = Scrubber((), ("old-session-value-123",))
    now = Scrubber((), ("new-session-value-456",))
    ex = _exchange(response_text="old-session-value-123 and new-session-value-456", scrub=then)
    row = exchanges.stored(Proof(ex), now)
    assert "old-session" not in row["response_body"] and "new-session" not in row["response_body"]


def test_no_account_s_secret_is_stored_with_a_scan_s_findings() -> None:
    """Seeded: each account's session is put into the address, a header, the
    body and the answer of a request sent as it. None may be in what is kept."""
    from app.enums import TargetAuthKind
    from app.scanning.auth import AuthSession, build_auth_spec

    secrets = {"": "own-" + "a" * 20, "second": "second-" + "b" * 20, "third": "third-" + "c" * 20}

    def answers(method, url, headers, body):
        said = headers.get("Authorization", "")
        return 200, {"Set-Cookie": f"echo={said[7:]}; Path=/"}, f"you sent {said} to {url}"

    def session(secret: str) -> AuthSession:
        spec = build_auth_spec(
            kind=TargetAuthKind.HEADER,
            config={"header_name": "Authorization"},
            secret={"header_value": f"Bearer {secret}"},
        )
        return AuthSession(spec, "https://app.test")

    own = session(secrets[""])
    client = _client(answers, auth=own)
    others = {label: session(secret) for label, secret in secrets.items() if label}
    for label, s in others.items():
        client.sign_in(s, label)
    kept = []
    for label, secret in secrets.items():
        resp = client.request(
            "GET",
            f"https://app.test/me?as={secret}",
            {"X-Echo": secret},
            session=others.get(label),
        )
        assert resp.exchange is not None and resp.exchange.who == label
        kept.append(exchanges.stored(Proof(resp.exchange), client.masked))
    stored = repr(kept)
    for secret in secrets.values():
        assert secret not in stored
    assert stored.count(exchanges.MASK) >= 9


# ── Size ─────────────────────────────────────────────────────────────────────


def test_what_is_kept_is_cut_to_size_around_what_matters() -> None:
    marker = "MARK-OF-THE-FINDING"
    long_answer = "a" * 40_000 + marker + "b" * 40_000
    ex = _exchange(
        method="POST",
        request_body=b"x" * 50_000,
        response_text=long_answer,
        request_headers={f"X-H{n}": "v" * 600 for n in range(40)},
    )
    row = exchanges.stored(Proof(ex, around=marker), exchanges.no_mask)
    assert len(row["request_body"]) == exchanges.MAX_REQUEST_BODY and row["request_body_cut"]
    assert row["request_body_bytes"] == 50_000
    assert len(row["response_body"]) == exchanges.MAX_RESPONSE_BODY and row["response_body_cut"]
    assert marker in row["response_body"] and row["response_body_bytes"] == len(long_answer)
    assert row["request_headers"][-1] == ["…", "further headers not kept"]
    assert sum(len(n) + len(v) for n, v in row["request_headers"]) <= exchanges.MAX_HEADERS + 64
    # Without anything to cut around, the beginning is what is kept.
    head = exchanges.stored(Proof(ex), exchanges.no_mask)
    assert head["response_body"] == long_answer[: exchanges.MAX_RESPONSE_BODY]
    binary = exchanges.stored(Proof(_exchange(request_body=b"\x00\x01\x02" * 100)), lambda t: t)
    assert binary["request_body"] == "[a body of 300 bytes that is not text]"


# ── A whole scan ─────────────────────────────────────────────────────────────


def test_a_scan_s_findings_keep_what_showed_them(
    client, make_user, login, db, make_project, vuln_server
) -> None:
    login(make_user(Role.LEAD))
    target = _ready_scannable_target(db, make_project, vuln_server)
    scan = _run_full_scan(client, str(target.id), intensity="active")
    assert scan["status"] == "completed", scan
    found = client.get(f"/api/targets/{target.id}/findings").json()
    by_title = {f["title"]: f for f in found}
    banner = next(f for t, f in by_title.items() if "ersion" in t and "server" in t.lower())
    proof = client.get(f"/api/findings/{banner['id']}/proof").json()
    assert proof["screenshot"] is None
    (ex,) = proof["exchanges"][:1]
    assert ex["role"] in (exchanges.PROOF, exchanges.OBSERVED) and ex["method"] == "GET"
    assert ex["status"] == 200 and ex["scan_id"] == scan["id"]
    # The answer that held the banner is the one kept.
    assert "Apache/2.4.49 (Unix)" in dict(ex["response_headers"])["server"]
    # The cookie the page set is a session to anyone who reads this later.
    assert dict(ex["response_headers"])["set-cookie"].startswith(f"sid={exchanges.MASK}")
    assert ex["curl"].startswith("curl -i -X GET 'http://localhost:")
    # Most findings of a run have theirs.
    with_proof = db.scalars(select(FindingExchange.finding_id).distinct()).all()
    assert len(with_proof) >= len(found) // 2
    # As a file a proxy opens.
    r = client.get(f"/api/findings/{banner['id']}/proof.har")
    assert r.status_code == 200 and r.headers["content-disposition"].endswith('.har"')
    entry = r.json()["log"]["entries"][0]
    assert r.json()["log"]["version"] == "1.2"
    assert entry["request"]["method"] == "GET" and entry["response"]["status"] == 200
    assert client.get(f"/api/findings/{banner['id']}/screenshot").status_code == 404

    # A second scan's proof replaces the first's: not one more copy each run.
    before = db.scalar(select(FindingExchange.id).where(FindingExchange.finding_id == banner["id"]))
    again = _run_full_scan(client, str(target.id), intensity="active")
    db.expire_all()
    rows = db.scalars(
        select(FindingExchange).where(FindingExchange.finding_id == banner["id"])
    ).all()
    assert len(rows) <= exchanges.MAX_PER_FINDING and all(
        str(r.scan_id) == again["id"] for r in rows
    )
    assert before not in {r.id for r in rows}


def _poll(client, finding_id: str, statuses: tuple[str, ...], timeout: float = 20.0) -> dict:
    import time

    deadline = time.time() + timeout
    while time.time() < deadline:
        f = client.get(f"/api/findings/{finding_id}").json()
        if f["status"] in statuses:
            return f
        time.sleep(0.2)
    raise AssertionError(f"finding stayed {f['status']}")


def test_a_retest_keeps_what_it_saw_beside_the_scan_s(
    client, make_user, login, db, make_project, vuln_server
) -> None:
    login(make_user(Role.LEAD))
    target = _ready_scannable_target(db, make_project, vuln_server)
    _run_full_scan(client, str(target.id), intensity="active")
    found = client.get(f"/api/targets/{target.id}/findings").json()
    header = next(f for f in found if f["title"].startswith("Missing security header"))
    assert client.post(f"/api/findings/{header['id']}/retest", json={}).status_code == 200
    _poll(client, header["id"], ("reopened", "closed"))
    kept = client.get(f"/api/findings/{header['id']}/proof").json()["exchanges"]
    roles = [ex["role"] for ex in kept]
    # The scan's own, then the retest's: a before and an after.
    assert roles[-1] == exchanges.RETEST and roles[0] != exchanges.RETEST
    assert kept[-1]["scan_id"] is None and kept[-1]["status"] == 200
    # A second retest replaces the first's; the scan's stays.
    client.post(f"/api/findings/{header['id']}/retest", json={})
    _poll(client, header["id"], ("reopened", "closed"))
    again = client.get(f"/api/findings/{header['id']}/proof").json()["exchanges"]
    assert [ex["role"] for ex in again] == roles
    assert again[-1]["id"] != kept[-1]["id"] and again[0]["id"] == kept[0]["id"]


def test_the_technical_report_prints_the_request_and_the_answer(
    client, make_user, login, db, make_project, vuln_server
) -> None:
    import json

    from app.models import Project, User
    from app.reporting import html as html_report
    from app.reporting.dataset import build_dataset

    login(make_user(Role.LEAD))
    target = _ready_scannable_target(db, make_project, vuln_server)
    _run_full_scan(client, str(target.id), intensity="active")
    r = client.post(
        f"/api/projects/{target.project_id}/reports",
        json={"kind": "technical", "format": "json", "lang": "en"},
    )
    assert r.status_code == 201, r.text
    data = json.loads(client.get(f"/api/reports/{r.json()['id']}/download").content)
    shown = [f for f in data["findings"] if f["proof"]]
    assert shown, "no finding of the report carries its proof"
    first = shown[0]["proof"][0]
    assert first["request"].startswith("GET http://localhost:") and "HTTP 200" in first["answer"]
    assert "User-Agent:" in first["request"]
    # In both printed reports, in both languages, without a renderer failing.
    db.expire_all()  # read the target as the database has it, not as this test made it
    project, user = db.get(Project, target.project_id), db.query(User).first()
    for lang, label in (("en", "Request sent"), ("id", "Permintaan yang dikirim")):
        dataset = build_dataset(db, project, lang, user, with_proof=True)
        page = html_report.render_html(dataset, "technical", lang, None, None)
        assert label in page and "User-Agent" in page
    r = client.post(
        f"/api/projects/{target.project_id}/reports",
        json={"kind": "technical", "format": "docx", "lang": "id"},
    )
    assert r.status_code == 201, r.text
    # A report that is not the tester's own carries none of it.
    r = client.post(
        f"/api/projects/{target.project_id}/reports",
        json={"kind": "executive", "format": "json", "lang": "en"},
    )
    summary = json.loads(client.get(f"/api/reports/{r.json()['id']}/download").content)
    assert not any(f.get("proof") for f in summary["findings"])


def test_a_printed_request_is_cut_to_what_a_page_holds() -> None:
    from app.reporting.proof import printed

    text = "\n".join(f"line {n}" for n in range(100)) + "\n" + "x" * 500
    out = printed(text, 10).split("\n")
    assert len(out) == 11 and out[-1] == "… 91 more line(s) kept, not printed"
    assert len(printed("y" * 500, 5)) < 240


def test_a_screenshot_is_stored_only_where_the_project_keeps_them(db, make_project) -> None:
    from app.enums import Confidence, ScanEngine, Severity
    from app.models import FindingScreenshot, Target
    from app.scanning.normalize import NormalizedFinding
    from app.scanning.runner import upsert_findings

    project = make_project()
    target = Target(
        project_id=project.id,
        type="web_app",
        label="t",
        base_url="https://app.test",
        hostname="app.test",
        verification_token="x",
        created_by=project.created_by,
    )
    db.add(target)
    db.commit()
    jpeg = b"\xff\xd8" + b"0" * 2000

    def finding(shot) -> NormalizedFinding:
        return NormalizedFinding(
            fingerprint="f" * 64,
            title="Reflected input",
            description="",
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            cwe="CWE-79",
            owasp_category="",
            cvss_vector="",
            cvss_score=0.0,
            endpoint="/search",
            param="q",
            evidence="",
            engine=ScanEngine.BASELINE,
            screenshot=shot,
        )

    def store(shot) -> list:
        upsert_findings(db, project_id=project.id, target_id=target.id, findings=[finding(shot)])
        db.commit()
        return list(db.scalars(select(FindingScreenshot)).all())

    assert store(None) == []
    # Not a picture, or too large a one: left out, and the finding is kept.
    assert store((b"<html>", "text/html")) == []
    assert store((b"\xff\xd8" + b"0" * exchanges.MAX_SCREENSHOT, "image/jpeg")) == []
    (kept,) = store((jpeg, "image/jpeg"))
    assert kept.size == len(jpeg) and kept.content_type == "image/jpeg"
    # One a finding: the next run's replaces it.
    (newer,) = store((jpeg + b"1", "image/jpeg"))
    assert newer.id != kept.id and newer.size == len(jpeg) + 1


def test_proof_is_served_within_the_reader_s_scope(
    client, make_user, login, db, make_project, vuln_server
) -> None:
    from app.models import Organization

    lead = make_user(Role.LEAD)
    login(lead)
    target = _ready_scannable_target(db, make_project, vuln_server)
    _run_full_scan(client, str(target.id), intensity="active")
    fid = client.get(f"/api/targets/{target.id}/findings").json()[0]["id"]
    assert client.get(f"/api/findings/{fid}/proof").status_code == 200
    client.post("/api/auth/logout")
    assert client.get(f"/api/findings/{fid}/proof").status_code == 401
    # A client's viewer of another organization sees none of it.
    other = Organization(name="Another client")
    db.add(other)
    db.commit()
    login(make_user(Role.CLIENT_VIEWER, organization_id=other.id))
    for path in ("proof", "proof.har", "screenshot"):
        assert client.get(f"/api/findings/{fid}/{path}").status_code == 404


def test_keeping_screenshots_is_a_project_s_choice_and_off_until_made(
    client, make_user, login, make_project, db
) -> None:
    from app.models import AuditLog

    project = make_project()
    login(make_user(Role.ADMIN))
    assert client.get(f"/api/projects/{project.id}").json()["keep_screenshots"] is False
    r = client.patch(f"/api/projects/{project.id}", json={"keep_screenshots": True})
    assert r.status_code == 200 and r.json()["keep_screenshots"] is True
    # Who switched it on is on record.
    entry = db.scalars(
        select(AuditLog).where(AuditLog.action == "project.update").order_by(AuditLog.id.desc())
    ).first()
    assert entry is not None and entry.details == {"keep_screenshots": "True"}
    client.post("/api/auth/logout")
    login(make_user(Role.TESTER))
    r = client.patch(f"/api/projects/{project.id}", json={"keep_screenshots": False})
    assert r.status_code == 403
