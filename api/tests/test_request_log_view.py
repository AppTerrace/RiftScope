"""The request log read across scans (plan of 10 December, Part D): the
query every route goes through (app/request_log.py), the routes for a scan,
a target and a pentest, who may read them, and the CSV a filtered list is
taken away as.
"""

from __future__ import annotations

import csv
import io
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app import audit, rbac, request_log
from app.enums import (
    Confidence,
    ScanEngine,
    ScanIntensity,
    ScanProfile,
    ScanStatus,
    Severity,
)
from app.models import (
    AuditLog,
    Finding,
    FindingExchange,
    Organization,
    Pentest,
    Scan,
    ScanRequest,
    Target,
)
from app.rbac import Role
from app.request_log import BadRequest, Filters, Scope
from app.scanning import egress_proxy, exchanges, policy, transport

HOST = "https://shop.example.test"


def _scan(db, target, *, age_hours: float = 1, pentest=None, round_no=None, **kw) -> Scan:
    made = datetime.now(UTC) - timedelta(hours=age_hours)
    scan = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=target.created_by,
        status=kw.pop("status", ScanStatus.COMPLETED),
        profile=ScanProfile.FULL,
        intensity=ScanIntensity.ACTIVE,
        created_at=made,
        started_at=made,
        finished_at=made + timedelta(minutes=5),
        pentest_id=pentest.id if pentest is not None else None,
        round=round_no,
        **kw,
    )
    db.add(scan)
    db.flush()
    return scan


def _log(db, scan, seq: int, path: str = "/", **over) -> ScanRequest:
    row = ScanRequest(
        scan_id=scan.id,
        seq=seq,
        check=over.pop("check", "crawl"),
        method=over.pop("method", "GET"),
        url=over.pop("url", f"{HOST}{path}"),
        allowed=over.pop("allowed", True),
        status=over.pop("status", 200),
        reasons=over.pop("reasons", []),
        elapsed_ms=over.pop("elapsed_ms", 12),
    )
    assert not over
    db.add(row)
    return row


def _refused(db, scan, seq: int, reason: str, **over) -> ScanRequest:
    return _log(
        db, scan, seq, allowed=False, status=None, reasons=[reason], elapsed_ms=None, **over
    )


def _keys(page) -> list[tuple[uuid.UUID, int]]:
    return [r.key for r in page.rows]


@pytest.fixture
def logged(db, make_target):
    """A target with three scans — the two newest are rounds of a pentest —
    and a second target with one. Fourteen requests of the first target."""
    target = make_target(ready=True)
    other = Target(
        project_id=target.project_id,
        type="web_app",
        label="Back office",
        base_url="https://office.example.test",
        hostname="office.example.test",
        verification_token="riftscope-site-verification=OTHER",
        created_by=target.created_by,
    )
    db.add(other)
    pentest = Pentest(project_id=target.project_id, target_id=target.id, status="open")
    db.add(pentest)
    db.flush()
    old = _scan(db, target, age_hours=30)
    one = _scan(db, target, age_hours=20, pentest=pentest, round_no=1)
    two = _scan(db, target, age_hours=10, pentest=pentest, round_no=2)
    elsewhere = _scan(db, other, age_hours=5)

    _log(db, old, 1, "/")
    _log(db, old, 2, "/login", status=302)
    _log(db, old, 3, "/admin/users", status=403, check="access_matrix")
    _refused(
        db,
        old,
        4,
        "cdn.example.net is not in the project scope",
        url="https://cdn.example.net/app.js",
    )

    _log(db, one, 1, "/")
    _log(db, one, 2, "/api/users?page=2", check="api_exposure")
    _log(db, one, 3, "/api/users/7", status=404, check="api_exposure")
    _log(db, one, 4, "/api/orders", method="POST", status=500, check="input_validation")
    _log(db, one, 5, "/slow", status=None, reasons=["timed out"], elapsed_ms=30000)

    _log(db, two, 1, "/api/users/8", check="api_exposure")
    _refused(db, two, 2, "outside the authorization window", check="api_exposure")
    _refused(db, two, 3, "logout link skipped", path="/logout")
    _log(
        db,
        two,
        4,
        url="tcp://shop.example.test:8443",
        method="TCP",
        status=0,
        check="network_services",
    )
    _log(db, two, 5, "/api/health", status=204, check="api_exposure")

    _log(db, elsewhere, 1, "/")
    _refused(db, elsewhere, 2, "outside the authorization window")
    db.commit()
    return {
        "target": target,
        "other": other,
        "pentest": pentest,
        "old": old,
        "one": one,
        "two": two,
        "elsewhere": elsewhere,
    }


# ── Scopes ───────────────────────────────────────────────────────────────────


def test_a_target_s_log_is_every_scan_of_it_newest_first_and_nothing_of_another(db, logged) -> None:
    page = request_log.query(db, Scope.target(logged["target"].id))
    two, one, old = logged["two"].id, logged["one"].id, logged["old"].id
    assert _keys(page) == (
        [(two, s) for s in (5, 4, 3, 2, 1)]
        + [(one, s) for s in (5, 4, 3, 2, 1)]
        + [(old, s) for s in (4, 3, 2, 1)]
    )
    assert page.counts.total == 14 and page.next_cursor is None
    assert [s.id for s in page.scans] == [two, one, old]
    # A row says which round of a pentest its scan is.
    assert {r.round for r in page.rows if r.scan_id == two} == {2}
    assert {r.round for r in page.rows if r.scan_id == old} == {None}


def test_a_pentest_s_log_is_its_rounds_and_one_scan_s_is_its_own(db, logged) -> None:
    rounds = request_log.query(db, Scope.pentest(logged["pentest"].id))
    assert {r.scan_id for r in rounds.rows} == {logged["one"].id, logged["two"].id}
    assert rounds.counts.total == 10
    alone = request_log.query(db, Scope.scan(logged["old"].id))
    assert _keys(alone) == [(logged["old"].id, s) for s in (4, 3, 2, 1)]
    assert alone.counts.total == 4


def test_the_order_can_be_turned_round(db, logged) -> None:
    page = request_log.query(db, Scope.target(logged["target"].id), newest_first=False)
    assert _keys(page)[:5] == [(logged["old"].id, s) for s in (1, 2, 3, 4)] + [
        (logged["one"].id, 1)
    ]
    assert _keys(page)[-1] == (logged["two"].id, 5)


# ── Filters ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("filters", "expected"),
    [
        (
            Filters(check="api_exposure"),
            {("two", 5), ("two", 2), ("two", 1), ("one", 3), ("one", 2)},
        ),
        (Filters(method="POST"), {("one", 4)}),
        (Filters(method="TCP"), {("two", 4)}),
        (Filters(band="2xx"), {("two", 5), ("two", 1), ("one", 2), ("one", 1), ("old", 1)}),
        (Filters(band="3xx"), {("old", 2)}),
        (Filters(band="4xx"), {("one", 3), ("old", 3)}),
        (Filters(band="5xx"), {("one", 4)}),
        # Sent, with no status: not the refused ones, which were never sent.
        (Filters(band="none"), {("one", 5)}),
        (Filters(band="other"), {("two", 4)}),
        (Filters(allowed=False), {("two", 3), ("two", 2), ("old", 4)}),
        (
            Filters(allowed=True, check="api_exposure"),
            {("two", 5), ("two", 1), ("one", 3), ("one", 2)},
        ),
        (Filters(path_prefix="/api/users"), {("two", 1), ("one", 3), ("one", 2)}),
        # Written without its slash, and with a query: the path is what counts.
        (Filters(path_prefix="api/users?page=9"), {("two", 1), ("one", 3), ("one", 2)}),
        (Filters(path_prefix="/api/users/"), {("two", 1), ("one", 3)}),
        # With its scheme, the start of the whole address.
        (Filters(path_prefix="https://cdn.example.net"), {("old", 4)}),
        (Filters(path_prefix="tcp://shop"), {("two", 4)}),
        (Filters(path_prefix="/nowhere"), set()),
        (Filters(band="4xx", check="access_matrix"), {("old", 3)}),
    ],
)
def test_filters_keep_the_rows_they_say(db, logged, filters, expected) -> None:
    page = request_log.query(db, Scope.target(logged["target"].id), filters)
    names = {logged[k].id: k for k in ("old", "one", "two")}
    assert {(names[r.scan_id], r.seq) for r in page.rows} == expected
    assert page.counts.total == len(expected)


def test_one_scan_or_round_of_the_scope_can_be_chosen_and_no_other(db, logged) -> None:
    target = Scope.target(logged["target"].id)
    page = request_log.query(db, target, Filters(scan_id=logged["one"].id))
    assert _keys(page) == [(logged["one"].id, s) for s in (5, 4, 3, 2, 1)]
    with pytest.raises(BadRequest):
        request_log.query(db, target, Filters(scan_id=logged["elsewhere"].id))
    with pytest.raises(BadRequest):
        request_log.query(
            db, Scope.pentest(logged["pentest"].id), Filters(scan_id=logged["old"].id)
        )


def test_a_band_that_is_none_is_refused() -> None:
    with pytest.raises(BadRequest):
        Filters(band="6xx")


def test_a_path_filter_does_not_look_into_the_query(db, logged) -> None:
    """The query is where a link carries its keys, masked in what is shown: a
    filter that matched there would tell what the mask hides."""
    scan = logged["two"]
    _log(db, scan, 6, "/download?token=s3cr3t-value")
    db.commit()
    target = Scope.target(logged["target"].id)
    hit = request_log.query(db, target, Filters(path_prefix="/download"))
    assert [r.seq for r in hit.rows] == [6]
    for guess in ("/download?token=s", "/download?token=x"):
        # Both guesses read the same: the path alone was compared.
        assert [r.seq for r in request_log.query(db, target, Filters(path_prefix=guess)).rows] == [
            6
        ]


# ── Counts ───────────────────────────────────────────────────────────────────


def test_counts_are_of_the_filtered_set(db, logged) -> None:
    c = request_log.query(db, Scope.target(logged["target"].id)).counts
    assert c.total == 14 and c.refused == 3
    assert c.bands == {"2xx": 5, "3xx": 1, "4xx": 2, "5xx": 1, "none": 1, "other": 1}
    # The bands are of what was sent: with the refused they make the total.
    assert sum(c.bands.values()) + c.refused == c.total
    assert c.scans == {logged["two"].id: 5, logged["one"].id: 5, logged["old"].id: 4}
    assert c.checks == {
        "crawl": 6,
        "api_exposure": 5,
        "access_matrix": 1,
        "input_validation": 1,
        "network_services": 1,
    }
    assert c.methods == {"GET": 12, "POST": 1, "TCP": 1}
    assert c.refused_why == {"out_of_scope": 1, "outside_window": 1, "logout_link": 1}


def test_each_filter_s_own_count_is_taken_without_it(db, logged) -> None:
    """So a page can say what choosing another value would show."""
    target = Scope.target(logged["target"].id)
    c = request_log.query(db, target, Filters(check="api_exposure", band="2xx")).counts
    assert c.total == 3
    # The other bands of the same check, though 2xx is the one chosen.
    assert c.bands == {"2xx": 3, "3xx": 0, "4xx": 1, "5xx": 0, "none": 0, "other": 0}
    # The refused of the same check: a refused request has no band.
    assert c.refused == 1 and c.refused_why == {"outside_window": 1}
    # The other checks, with the band kept.
    assert c.checks == {"api_exposure": 3, "crawl": 2}
    assert c.scans == {logged["two"].id: 2, logged["one"].id: 1}

    refused = request_log.query(db, target, Filters(allowed=False)).counts
    assert refused.total == 3 and refused.refused == 3
    assert set(refused.bands.values()) == {0}  # nothing refused was answered
    sent = request_log.query(db, target, Filters(allowed=True)).counts
    assert sent.total == 11 and sent.refused == 3


def test_counting_can_be_left_out_of_a_further_page(db, logged) -> None:
    page = request_log.query(db, Scope.target(logged["target"].id), limit=3, counts=False)
    assert page.counts is None and len(page.rows) == 3 and page.next_cursor


# ── The cursor ───────────────────────────────────────────────────────────────


def _read_all(db, scope, filters=None, *, limit=4, newest_first=True, between=None):
    seen: list[tuple[uuid.UUID, int]] = []
    cursor = None
    while True:
        page = request_log.query(db, scope, filters, cursor, limit, newest_first=newest_first)
        seen += _keys(page)
        cursor = page.next_cursor
        if cursor is None:
            return seen
        if between is not None:
            between(len(seen))


def test_pages_join_without_a_row_twice_or_a_row_missed(db, logged) -> None:
    target = Scope.target(logged["target"].id)
    whole = _keys(request_log.query(db, target))
    for limit in (1, 3, 4, 5, 13, 14):
        assert _read_all(db, target, limit=limit) == whole
        assert _read_all(db, target, limit=limit, newest_first=False) == whole[::-1]
    refused = Filters(allowed=False)
    assert _read_all(db, target, refused, limit=1) == _keys(request_log.query(db, target, refused))


def test_a_read_newest_first_is_not_disturbed_by_a_scan_that_is_still_writing(db, logged) -> None:
    """What a running scan adds is newer than any cursor: the pages after
    the first neither repeat a row nor lose one that was there."""
    target = Scope.target(logged["target"].id)
    before = _keys(request_log.query(db, target))
    running = logged["two"]

    def write_more(read: int) -> None:
        last = db.scalar(
            select(ScanRequest.seq)
            .where(ScanRequest.scan_id == running.id)
            .order_by(ScanRequest.seq.desc())
            .limit(1)
        )
        for seq in range(last + 1, last + 4):
            _log(db, running, seq, f"/later/{seq}")
        db.commit()

    seen = _read_all(db, target, limit=3, between=write_more)
    assert seen == before
    assert len(set(seen)) == len(seen)
    # The next read from the top has them.
    assert request_log.query(db, target).counts.total > len(before)


def test_a_read_in_send_order_follows_a_scan_that_is_still_writing(db, logged) -> None:
    """Oldest first, what the newest scan adds comes after the cursor: the
    read goes on into it, as the scan page follows one scan."""
    scan = Scope.scan(logged["two"].id)
    added: list[int] = []

    def write_more(read: int) -> None:
        if len(added) < 4:
            seq = 6 + len(added)
            _log(db, logged["two"], seq, f"/later/{seq}")
            db.commit()
            added.append(seq)

    seen = _read_all(db, scan, limit=2, newest_first=False, between=write_more)
    assert [seq for _, seq in seen] == [1, 2, 3, 4, 5, *added]


def test_a_cursor_that_is_not_of_these_requests_is_refused(db, logged) -> None:
    target = Scope.target(logged["target"].id)
    for bad in ("nonsense", f"{logged['elsewhere'].id}.1", f"{uuid.uuid4()}.3", "1.2.3"):
        with pytest.raises(BadRequest):
            request_log.query(db, target, cursor=bad)


def test_the_limit_is_held_to_the_most_one_read_returns(db, logged, monkeypatch) -> None:
    monkeypatch.setattr(request_log, "MAX_LIMIT", 5)
    page = request_log.query(db, Scope.target(logged["target"].id), limit=1000)
    assert len(page.rows) == 5 and page.next_cursor


# ── What a row shows ─────────────────────────────────────────────────────────


def test_an_address_is_masked_as_it_is_read(db, logged) -> None:
    """The log is stored with the run's own credentials masked and no more:
    a key the target put in a link is masked here."""
    scan = logged["two"]
    _log(db, scan, 6, "/export?api_key=AKfj39dkLLs0291kd&page=2")
    _log(db, scan, 7, "/reset/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl")
    _log(db, scan, 8, "/me?email=jane.doe@example.com")
    db.commit()
    rows = {r.seq: r for r in request_log.query(db, Scope.scan(scan.id)).rows}
    assert rows[6].url == f"{HOST}/export?api_key=[REDACTED:secret]&page=2"
    assert rows[7].url == f"{HOST}/reset/[REDACTED:jwt]"
    assert rows[8].url == f"{HOST}/me?email=[REDACTED:email]"
    assert rows[1].url == f"{HOST}/api/users/8"  # nothing to mask: as stored


def _real_refusals() -> list[tuple[str, str]]:
    """Reasons as the engine writes them today, each with the label's code."""
    now = datetime.now(UTC)
    ctx = policy.EgressContext(
        allowed_hosts=frozenset({"shop.example.test"}),
        window_start=now - timedelta(hours=2),
        window_end=now - timedelta(hours=1),
        allowed_ports=frozenset({443}),
    )
    out_of_scope, port, window, unresolved = policy.evaluate(
        ctx, "cdn.example.net", [], now, 8443
    ).reasons
    inside = policy.EgressContext(
        allowed_hosts=frozenset({"shop.example.test"}),
        window_start=now - timedelta(hours=1),
        window_end=now + timedelta(hours=1),
    )
    (private,) = policy.evaluate(inside, "shop.example.test", ["10.0.0.5"], now, 443).reasons
    (metadata,) = policy.evaluate(
        inside, "shop.example.test", ["169.254.169.254"], now, 443
    ).reasons
    return [
        (out_of_scope, "out_of_scope"),
        (port, "port_out_of_scope"),
        (window, "outside_window"),
        (unresolved, "unresolved"),
        (private, "internal_address"),
        (metadata, "metadata_address"),
        ("10.0.0.9 is outside the network range in scope", "out_of_scope"),
        (
            "10.0.0.9 is on this installation's list of addresses no scan may reach "
            "(RS_SCAN_DENIED_NETWORKS): no project can allow it",
            "denied_network",
        ),
        ("excluded path skipped", "excluded_path"),
        ("target scan settings: paths under /admin are excluded from scans", "excluded_path"),
        ("logout link skipped", "logout_link"),
        ("logout link", "logout_link"),
        (transport.ACTION_LINK_SKIPPED, "state_changing_link"),
        (f"{transport.ACTION_LINK} (delete)", "state_changing_link"),
        (transport.ENV_PROXY, "env_proxy"),
        ("not the target, and not a sign-in host of its login", "not_sign_in_host"),
        (egress_proxy.BUDGET_SPENT, "budget"),
        ("the method is not allowed: this scan sends GET, HEAD and OPTIONS only", "method"),
        ("the method is not one a scan sends", "method"),
        ("the request could not be relayed as sent (Bad Request)", "not_relayed"),
        ("something the engine has not said before", "refused"),
    ]


def test_why_a_request_was_refused_is_a_label_and_never_the_run_s_words() -> None:
    for reason, code in _real_refusals():
        (said,) = request_log.why(False, None, [reason])
        assert said.code == code, reason
        assert said.label == request_log.LABELS[code]
        # Not a host, an address or a setting's name of the reason itself.
        for part in ("cdn.example.net", "10.0.0", "169.254", "RS_", "8443", "/admin"):
            assert part not in said.label
    # Two reasons of one kind are said once; a refusal with none is still one.
    twice = request_log.why(False, None, ["a.test is not in the project scope"] * 2)
    assert [w.code for w in twice] == ["out_of_scope"]
    assert [w.code for w in request_log.why(False, None, [])] == ["refused"]


def test_a_request_that_got_no_answer_says_so_in_a_label() -> None:
    cases = {
        "closed": "closed",
        "no answer": "no_answer",
        "filtered": "no_answer",
        "The read operation timed out": "no_answer",
        "handshake refused": "handshake_refused",
        "[Errno 111] Connection refused": "connection_refused",
        "[Errno 104] Connection reset by peer": "connection_reset",
        "Network is unreachable": "unreachable",
        "No route to host": "unreachable",
        "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed": "tls",
        "HTTPConnectionPool(host='10.1.2.3', port=80): something new": "failed",
    }
    for reason, code in cases.items():
        (said,) = request_log.why(True, None, [reason])
        assert said.code == code, reason
        assert "10.1.2.3" not in said.label and "Errno" not in said.label
    # An answered request has nothing to explain, whatever was noted.
    assert request_log.why(True, 200, ["noted"]) == ()
    # Sent through an engine's proxy: no status and no reason on record.
    assert request_log.why(True, None, []) == ()


# ── A request that is a finding's proof ──────────────────────────────────────


def _finding(db, target, scan, title: str = "SQL injection in the search") -> Finding:
    f = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint=uuid.uuid4().hex,
        title=title,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        engine=ScanEngine.BASELINE,
        test_class="active_sql_injection",
        endpoint="/search",
        first_scan_id=scan.id,
        last_scan_id=scan.id,
        last_seen_at=datetime.now(UTC),
    )
    db.add(f)
    db.flush()
    return f


def _kept(db, finding, scan, url: str, *, role=exchanges.PROOF, status=500, elapsed_ms=41) -> None:
    db.add(
        FindingExchange(
            finding_id=finding.id,
            scan_id=scan.id,
            position=0,
            role=role,
            method="GET",
            url=url,
            status=status,
            elapsed_ms=elapsed_ms,
        )
    )


def test_the_one_row_a_kept_proof_matches_links_to_its_finding(db, logged) -> None:
    target, scan = logged["target"], logged["two"]
    _log(db, scan, 6, "/search?q=1'", status=500, elapsed_ms=41)
    _log(db, scan, 7, "/search?q=1", status=200, elapsed_ms=18)
    finding = _finding(db, target, scan)
    _kept(db, finding, scan, f"{HOST}/search?q=1'")
    _kept(
        db, finding, scan, f"{HOST}/search?q=1", role=exchanges.COMPARED, status=200, elapsed_ms=18
    )
    db.commit()
    page = request_log.query(db, Scope.target(target.id))
    links = request_log.proof_links(db, page.rows)
    assert set(links) == {(scan.id, 6), (scan.id, 7)}
    (proof,) = links[(scan.id, 6)]
    assert (proof.finding_id, proof.role, proof.title, proof.severity) == (
        finding.id,
        "proof",
        finding.title,
        "high",
    )
    assert links[(scan.id, 7)][0].role == "compared"


def test_a_proof_is_matched_through_the_mask(db, logged) -> None:
    """The stored proof's address was masked when it was kept; the log's is
    masked as it is read. They are compared masked."""
    target, scan = logged["target"], logged["two"]
    _log(db, scan, 6, "/search?token=AbCd1234EfGh&q=1'", status=500, elapsed_ms=41)
    finding = _finding(db, target, scan)
    _kept(db, finding, scan, f"{HOST}/search?token=[REDACTED:secret]&q=1'")
    db.commit()
    links = request_log.proof_links(db, request_log.query(db, Scope.scan(scan.id)).rows)
    assert set(links) == {(scan.id, 6)}


def test_two_requests_alike_are_not_told_apart_and_neither_is_linked(db, logged) -> None:
    """A stored proof has no sequence number. Where two rows of the scan's
    log are alike in everything both hold, nothing says which it was."""
    target, scan = logged["target"], logged["two"]
    _log(db, scan, 6, "/search?q=1'", status=500, elapsed_ms=41)
    _log(db, scan, 7, "/search?q=1'", status=500, elapsed_ms=41)
    finding = _finding(db, target, scan)
    _kept(db, finding, scan, f"{HOST}/search?q=1'")
    db.commit()
    assert request_log.proof_links(db, request_log.query(db, Scope.scan(scan.id)).rows) == {}
    # The twin need not be on the page for the match to be in doubt.
    first = request_log.query(db, Scope.scan(scan.id), limit=1)
    assert [r.seq for r in first.rows] == [7]
    assert request_log.proof_links(db, first.rows) == {}


def test_a_proof_of_another_scan_or_another_answer_is_no_match(db, logged) -> None:
    target, scan = logged["target"], logged["two"]
    _log(db, scan, 6, "/search?q=1'", status=500, elapsed_ms=41)
    _log(db, logged["one"], 6, "/search?q=1'", status=500, elapsed_ms=41)
    finding = _finding(db, target, scan)
    _kept(db, finding, scan, f"{HOST}/search?q=1'", status=200)  # another status
    _kept(db, finding, scan, f"{HOST}/search?q=1'", elapsed_ms=40)  # another time
    _kept(db, finding, scan, f"{HOST}/search?q=2'")  # another address
    db.commit()
    assert request_log.proof_links(db, request_log.query(db, Scope.target(target.id)).rows) == {}


def test_a_real_scan_s_proofs_are_found_in_its_log(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    """Against the test application: every link the route gives is to the
    row that holds the kept request — same method, address, status."""
    from tests.test_reports import _ready_scannable_target
    from tests.test_reports import _scan as run_scan

    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.LEAD))
    run_scan(client, target.id)
    kept = db.scalars(select(FindingExchange)).all()
    assert kept, "the scan kept no proof to look for"

    linked: dict[tuple[str, int], list[dict]] = {}
    cursor = None
    while True:
        at = f"&cursor={cursor}" if cursor else ""
        page = client.get(f"/api/targets/{target.id}/requests?limit=500{at}").json()
        for row in page["rows"]:
            if row["findings"]:
                linked[(row["scan_id"], row["seq"])] = [row, *row["findings"]]
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert linked, "no row of the log was linked to a finding"
    by_finding = {}
    for ex in kept:
        by_finding.setdefault(str(ex.finding_id), []).append(ex)
    for row, *findings in linked.values():
        for f in findings:
            assert any(
                (ex.method, ex.url, ex.status, ex.elapsed_ms, ex.role)
                == (row["method"], row["url"], row["status"], row["elapsed_ms"], f["role"])
                for ex in by_finding[f["id"]]
            )
    # Every kept request that one row of the log matches is linked.
    for ex in kept:
        alike = db.scalars(
            select(ScanRequest).where(
                ScanRequest.scan_id == ex.scan_id,
                ScanRequest.method == ex.method,
                ScanRequest.status == ex.status,
                ScanRequest.elapsed_ms == ex.elapsed_ms,
            )
        ).all()
        same = [r for r in alike if request_log.shown_url(r.url) == ex.url]
        if len(same) == 1:
            row = linked[(str(ex.scan_id), same[0].seq)]
            assert str(ex.finding_id) in {f["id"] for f in row[1:]}


# ── The routes: who may read ─────────────────────────────────────────────────


def _urls(logged) -> list[str]:
    return [
        f"/api/targets/{logged['target'].id}/requests",
        f"/api/targets/{logged['target'].id}/requests.csv",
        f"/api/pentests/{logged['pentest'].id}/requests",
        f"/api/pentests/{logged['pentest'].id}/requests.csv",
        f"/api/scans/{logged['two'].id}/requests",
    ]


@pytest.mark.parametrize("role", [Role.ADMIN, Role.LEAD, Role.TESTER, Role.DEVELOPER])
def test_whoever_may_read_targets_reads_the_log(client, logged, make_user, login, role) -> None:
    login(make_user(role, email="reader@example.test"))
    for url in _urls(logged):
        assert client.get(url).status_code == 200, url


def test_a_client_viewer_reads_none_of_it_as_before(client, logged, make_user, login, org) -> None:
    """The request log of a scan has always asked for the right to read
    targets, which a client viewer does not have — its own client's too."""
    login(make_user(Role.CLIENT_VIEWER, organization_id=org.id))
    for url in _urls(logged):
        assert client.get(url).status_code == 403, url


def test_nobody_reads_it_without_signing_in(client, logged) -> None:
    for url in _urls(logged):
        assert client.get(url).status_code == 401, url


@pytest.mark.parametrize("role", [Role.TESTER, Role.DEVELOPER, Role.LEAD])
def test_a_user_pinned_to_another_client_finds_nothing(
    client, db, logged, make_user, login, role
) -> None:
    elsewhere = Organization(name="Other Client", notes="")
    db.add(elsewhere)
    db.commit()
    login(make_user(role, email="pinned@other.test", organization_id=elsewhere.id))
    for url in _urls(logged):
        assert client.get(url).status_code == 404, url


def test_a_user_pinned_to_the_client_reads_its_log(client, logged, make_user, login, org) -> None:
    login(make_user(Role.TESTER, email="pinned@acme.test", organization_id=org.id))
    for url in _urls(logged):
        assert client.get(url).status_code == 200, url
    body = client.get(f"/api/targets/{logged['target'].id}/requests").json()
    assert body["counts"]["total"] == 14


def test_a_scan_of_another_target_cannot_be_asked_for_through_this_one(
    client, logged, make_user, login
) -> None:
    login(make_user(Role.TESTER))
    r = client.get(f"/api/targets/{logged['target'].id}/requests?scan={logged['elsewhere'].id}")
    assert r.status_code == 422, r.text
    r = client.get(f"/api/pentests/{logged['pentest'].id}/requests?scan={logged['old'].id}")
    assert r.status_code == 422, r.text
    assert client.get(f"/api/pentests/{uuid.uuid4()}/requests").status_code == 404
    assert client.get(f"/api/targets/{uuid.uuid4()}/requests").status_code == 404


# ── The routes: what they answer ─────────────────────────────────────────────


def test_a_target_s_requests_as_the_route_gives_them(client, db, logged, make_user, login) -> None:
    target, scan = logged["target"], logged["two"]
    _log(db, scan, 6, "/search?q=1'&api_key=AKfj39dkLLs0291kd", status=500, elapsed_ms=41)
    finding = _finding(db, target, scan)
    _kept(db, finding, scan, f"{HOST}/search?q=1'&api_key=[REDACTED:secret]")
    db.commit()
    login(make_user(Role.TESTER))
    body = client.get(f"/api/targets/{target.id}/requests?limit=4").json()
    assert [(r["round"], r["seq"]) for r in body["rows"]] == [(2, 6), (2, 5), (2, 4), (2, 3)]
    first, _, _, refused = body["rows"]
    assert first["url"] == f"{HOST}/search?q=1'&api_key=[REDACTED:secret]"
    assert first["findings"] == [
        {"id": str(finding.id), "title": finding.title, "severity": "high", "role": "proof"}
    ]
    assert refused["allowed"] is False and refused["status"] is None
    assert refused["why"] == [{"code": "logout_link", "label": "Sign-out link, not followed"}]
    # The run's own words are not in the answer.
    assert "reasons" not in refused and "logout link skipped" not in str(body)
    assert body["counts"]["total"] == 15 and body["counts"]["refused"] == 3
    assert sorted(body["counts"]["refused_why"], key=lambda w: w["code"]) == [
        {"code": "logout_link", "label": "Sign-out link, not followed", "count": 1},
        {"code": "out_of_scope", "label": "Out of scope", "count": 1},
        {"code": "outside_window", "label": "Outside the authorization window", "count": 1},
    ]
    assert body["counts"]["scans"][str(scan.id)] == 6
    assert [s["round"] for s in body["scans"]] == [2, 1, None]
    assert body["export_cap"] == request_log.EXPORT_CAP and body["kept_days"] == 180

    # The page after it, without counting again.
    more = client.get(
        f"/api/targets/{target.id}/requests?limit=4&counts=false&cursor={body['next_cursor']}"
    ).json()
    assert [(r["round"], r["seq"]) for r in more["rows"]] == [(2, 2), (2, 1), (1, 5), (1, 4)]
    assert more["counts"] is None


def test_the_routes_take_the_filters(client, logged, make_user, login) -> None:
    login(make_user(Role.TESTER))
    base = f"/api/targets/{logged['target'].id}/requests"

    def seqs(query: str) -> list[tuple[int | None, int]]:
        r = client.get(f"{base}?{query}")
        assert r.status_code == 200, r.text
        return [(row["round"], row["seq"]) for row in r.json()["rows"]]

    assert seqs("allowed=false") == [(2, 3), (2, 2), (None, 4)]
    assert seqs("band=4xx") == [(1, 3), (None, 3)]
    assert seqs("method=POST") == [(1, 4)]
    assert seqs("check=access_matrix") == [(None, 3)]
    assert seqs("path=/api/users") == [(2, 1), (1, 3), (1, 2)]
    assert seqs(f"scan={logged['one'].id}&band=2xx") == [(1, 2), (1, 1)]
    assert seqs("order=oldest&allowed=false") == [(None, 4), (2, 2), (2, 3)]
    pentest = client.get(f"/api/pentests/{logged['pentest'].id}/requests?allowed=false").json()
    assert [(r["round"], r["seq"]) for r in pentest["rows"]] == [(2, 3), (2, 2)]
    assert pentest["counts"]["total"] == 2
    for bad in ("band=6xx", "limit=0", "limit=501", "order=sideways", "cursor=nonsense", "scan=x"):
        assert client.get(f"{base}?{bad}").status_code == 422, bad


def test_the_link_to_a_finding_is_for_those_who_may_read_findings(
    client, db, logged, make_user, login, monkeypatch
) -> None:
    target, scan = logged["target"], logged["two"]
    _log(db, scan, 6, "/search?q=1'", status=500, elapsed_ms=41)
    _kept(db, _finding(db, target, scan), scan, f"{HOST}/search?q=1'")
    db.commit()
    login(make_user(Role.DEVELOPER))
    url = f"/api/targets/{target.id}/requests?limit=1"
    assert client.get(url).json()["rows"][0]["findings"]
    without = rbac.ROLE_PERMISSIONS[Role.DEVELOPER] - {rbac.Permission.FINDINGS_READ}
    monkeypatch.setitem(rbac.ROLE_PERMISSIONS, Role.DEVELOPER, without)
    assert client.get(url).json()["rows"][0]["findings"] == []


def test_the_scan_page_s_route_answers_as_it_always_has(
    client, db, logged, make_user, login
) -> None:
    """A plain list in send order, followed with ``after``: what the scan
    page polls. The filters narrow it; the address is masked."""
    scan = logged["two"]
    _log(db, scan, 6, "/export?api_key=AKfj39dkLLs0291kd")
    db.commit()
    login(make_user(Role.TESTER))
    base = f"/api/scans/{scan.id}/requests"
    rows = client.get(base).json()
    assert isinstance(rows, list) and [r["seq"] for r in rows] == [1, 2, 3, 4, 5, 6]
    assert set(rows[0]) == {
        "seq",
        "check",
        "method",
        "url",
        "allowed",
        "status",
        "reasons",
        "elapsed_ms",
        "created_at",
    }
    assert rows[1]["reasons"] == ["outside the authorization window"]
    assert rows[5]["url"] == f"{HOST}/export?api_key=[REDACTED:secret]"
    assert [r["seq"] for r in client.get(f"{base}?after=4").json()] == [5, 6]
    assert [r["seq"] for r in client.get(f"{base}?after=1&limit=2").json()] == [2, 3]
    assert client.get(f"{base}?after=6").json() == []
    assert [r["seq"] for r in client.get(f"{base}?allowed=false").json()] == [2, 3]
    assert [r["seq"] for r in client.get(f"{base}?check=api_exposure&band=2xx").json()] == [1, 5]
    assert [r["seq"] for r in client.get(f"{base}?path=/api").json()] == [1, 5]
    assert [r["seq"] for r in client.get(f"{base}?path=/api&after=1").json()] == [5]


def test_the_scan_page_s_route_still_gives_pages_larger_than_the_query_s_own(
    client, db, logged, make_user, login, monkeypatch
) -> None:
    monkeypatch.setattr(request_log, "MAX_LIMIT", 2)
    login(make_user(Role.TESTER))
    rows = client.get(f"/api/scans/{logged['two'].id}/requests?limit=4").json()
    assert [r["seq"] for r in rows] == [1, 2, 3, 4]


# ── The export ───────────────────────────────────────────────────────────────


def _csv(response) -> list[list[str]]:
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("text/csv")
    text = response.content.decode("utf-8-sig")
    return list(csv.reader(io.StringIO(text)))


def test_the_export_is_the_filtered_list_in_the_order_it_was_sent(
    client, db, logged, make_user, login
) -> None:
    target, scan = logged["target"], logged["two"]
    _log(db, scan, 6, "/export?api_key=AKfj39dkLLs0291kd")
    db.commit()
    login(make_user(Role.TESTER))
    r = client.get(f"/api/targets/{target.id}/requests.csv")
    head, *rows = _csv(r)
    assert head == list(request_log.CSV_COLUMNS)
    assert [(row[0], row[2]) for row in rows][:5] == [
        (str(logged["old"].id), "1"),
        (str(logged["old"].id), "2"),
        (str(logged["old"].id), "3"),
        (str(logged["old"].id), "4"),
        (str(logged["one"].id), "1"),
    ]
    assert len(rows) == 15
    assert r.headers["x-total-count"] == "15" and r.headers["x-row-count"] == "15"
    assert r.headers["x-row-cap"] == str(request_log.EXPORT_CAP)
    assert r.headers["cache-control"] == "no-store"
    assert (
        f'filename="riftscope-requests-target-{target.id}.csv"' in r.headers["content-disposition"]
    )
    by = {(row[0], row[2]): dict(zip(head, row, strict=True)) for row in rows}
    refused = by[(str(logged["old"].id), "4")]
    assert refused["outcome"] == "refused" and refused["reason"] == "Out of scope"
    assert refused["address"] == "https://cdn.example.net/app.js" and refused["status"] == ""
    unanswered = by[(str(logged["one"].id), "5")]
    assert unanswered["outcome"] == "sent" and unanswered["reason"] == "No answer"
    answered = by[(str(logged["one"].id), "4")]
    assert (answered["round"], answered["method"], answered["status"], answered["ms"]) == (
        "1",
        "POST",
        "500",
        "12",
    )
    # Masked as on the page, and never the run's own words.
    assert by[(str(scan.id), "6")]["address"] == f"{HOST}/export?api_key=[REDACTED:secret]"
    whole = r.content.decode("utf-8-sig")
    assert "AKfj39dkLLs0291kd" not in whole
    assert "is not in the project scope" not in whole and "timed out" not in whole

    # The same filters as the list.
    _, *only = _csv(client.get(f"/api/targets/{target.id}/requests.csv?allowed=false"))
    assert [(row[1], row[2]) for row in only] == [("", "4"), ("2", "2"), ("2", "3")]
    _, *rounds = _csv(client.get(f"/api/pentests/{logged['pentest'].id}/requests.csv?band=2xx"))
    assert [(row[1], row[2]) for row in rounds] == [
        ("1", "1"),
        ("1", "2"),
        ("2", "1"),
        ("2", "5"),
        ("2", "6"),
    ]
    assert client.get(f"/api/targets/{target.id}/requests.csv?band=6xx").status_code == 422


def test_the_export_stops_at_its_cap_and_says_so(
    client, logged, make_user, login, monkeypatch
) -> None:
    monkeypatch.setattr(request_log, "EXPORT_CAP", 6)
    monkeypatch.setattr(request_log, "_EXPORT_PAGE", 4)
    login(make_user(Role.TESTER))
    target = logged["target"]
    r = client.get(f"/api/targets/{target.id}/requests.csv")
    _, *rows = _csv(r)
    # The oldest six: the first scan's four and two of the next.
    assert [(row[1], row[2]) for row in rows] == [
        ("", "1"),
        ("", "2"),
        ("", "3"),
        ("", "4"),
        ("1", "1"),
        ("1", "2"),
    ]
    assert r.headers["x-total-count"] == "14"
    assert r.headers["x-row-count"] == "6" and r.headers["x-row-cap"] == "6"
    assert f"riftscope-requests-target-{target.id}-first-6.csv" in r.headers["content-disposition"]
    # The list says the same cap, for the page to state.
    assert client.get(f"/api/targets/{target.id}/requests").json()["export_cap"] == 6
    # Under the cap, the file's name says nothing of one.
    small = client.get(f"/api/targets/{target.id}/requests.csv?allowed=false")
    assert "first" not in small.headers["content-disposition"]


@pytest.mark.parametrize(
    "start",
    ['=HYPERLINK("http://evil.test","x")', "+cmd|' /C calc'!A0", "-2+3", "@SUM(1+1)", "\tx", "\rx"],
)
def test_an_address_a_spreadsheet_would_run_opens_as_text(
    client, db, logged, make_user, login, start
) -> None:
    """An engine's request through the scope proxy is logged with the address
    and the method it asked with, whatever they are."""
    scan = logged["two"]
    _log(db, scan, 6, url=start, method="=1+1", check="@zap")
    db.commit()
    login(make_user(Role.TESTER))
    r = client.get(f"/api/scans/{scan.id}/requests")
    assert r.status_code == 200
    head, *rows = _csv(
        client.get(f"/api/targets/{logged['target'].id}/requests.csv?scan={scan.id}")
    )
    row = dict(zip(head, next(x for x in rows if x[2] == "6"), strict=True))
    assert row["address"] == "'" + start
    assert row["method"] == "'=1+1" and row["check"] == "'@zap"
    # No cell of the file starts a formula.
    for line in rows:
        for cell in line:
            assert not cell.startswith(("=", "+", "-", "@", "\t", "\r")), cell


def test_taking_the_log_as_a_file_is_written_to_the_audit_log(
    client, db, logged, make_user, login
) -> None:
    tester = make_user(Role.TESTER)
    login(tester)
    target = logged["target"]
    client.get(f"/api/targets/{target.id}/requests.csv?allowed=false&path=/logout")
    client.get(f"/api/pentests/{logged['pentest'].id}/requests.csv")
    # Reading a page of it is not an export.
    client.get(f"/api/targets/{target.id}/requests")
    db.expire_all()
    taken = db.scalars(
        select(AuditLog).where(AuditLog.action == "requests.export").order_by(AuditLog.id)
    ).all()
    assert [(e.entity_type, e.entity_id) for e in taken] == [
        ("target", str(target.id)),
        ("pentest", str(logged["pentest"].id)),
    ]
    first, second = taken
    assert first.actor_id == tester.id and first.target_id == target.id
    assert first.details == {
        "format": "csv",
        "rows": 1,
        "of": 1,
        "allowed": "false",
        "path": "/logout",
    }
    assert second.details == {"format": "csv", "rows": 10, "of": 10}
    assert "requests.export" in audit.READ_ACTIONS
