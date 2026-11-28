"""Callbacks by DNS (app/oast/dns.py): the responder against real packets on
loopback — a name under the zone, a name outside it, what is not a question,
a flood — and what a lookup is worth to the check that planted the name."""

import asyncio
import contextlib
import socket
import struct
import threading
import time
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
import pytest
from sqlalchemy import text

from app.config import get_settings
from app.enums import Confidence, Severity, TestClass
from app.oast import dns as oast_dns
from app.oast import store, tokens
from app.oast.session import OobSession
from app.scanning import active_probes as probes
from app.scanning.checks import CheckContext, run_check

from .test_active_probes import BASE, _client, _q

ZONE = "oast.example.test"
ADDRESS = "203.0.113.7"


@contextmanager
def responder():
    """The responder on a loopback port of its own, in a thread; what it was
    asked to write down is ``heard``."""
    heard: list[tuple[str, str, str]] = []

    def record(token: str, source: str, asked: str) -> bool:
        heard.append((token, source, asked))
        return True

    loop = asyncio.new_event_loop()
    server = oast_dns.Responder(ZONE, ADDRESS, record)
    started = threading.Event()

    def run() -> None:
        asyncio.set_event_loop(loop)
        loop.run_until_complete(server.start("127.0.0.1", 0))
        started.set()
        loop.run_forever()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    assert started.wait(5)
    server.heard = heard  # type: ignore[attr-defined]
    try:
        yield server
    finally:
        asyncio.run_coroutine_threadsafe(server.stop(), loop).result(5)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(5)
        loop.close()


def ask(server, name: str, rdtype: str = "A", *, tcp: bool = False) -> dns.message.Message:
    query = dns.message.make_query(name, rdtype)
    send = dns.query.tcp if tcp else dns.query.udp
    return send(query, "127.0.0.1", port=server.port, timeout=3)


def raw(server, packet: bytes, wait: float = 0.4) -> bytes | None:
    """One UDP packet as it is, and what came back (None: nothing did)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(wait)
        sock.sendto(packet, ("127.0.0.1", server.port))
        try:
            return sock.recvfrom(4096)[0]
        except TimeoutError:
            return None


def settle(server, expected: int) -> None:
    """Wait for what was asked to be written down (it is, after the answer)."""
    for _ in range(500):
        if len(server.heard) >= expected and server.hits >= expected:
            return
        threading.Event().wait(0.02)


# ── The responder ────────────────────────────────────────────────────────────


def test_a_name_under_the_zone_is_answered_and_its_lookup_written_down() -> None:
    token = tokens.mint()
    with responder() as server:
        answer = ask(server, f"{token}.{ZONE}")
        assert answer.rcode() == dns.rcode.NOERROR
        (rrset,) = answer.answer
        assert [r.address for r in rrset] == [ADDRESS] and rrset.ttl == oast_dns.TTL
        # Authoritative, and no recursion on offer.
        assert answer.flags & dns.flags.AA and not answer.flags & dns.flags.RA
        settle(server, 1)
        assert server.heard == [(token, "127.0.0.1", f"A {token}.{ZONE}")]

        # A resolver that mixes the case of what it asks, and one asked for a
        # name below the token's, are heard the same.
        mixed = "".join(c.upper() if i % 2 else c for i, c in enumerate(f"{token}.{ZONE}"))
        assert ask(server, mixed).answer and ask(server, f"www.{token}.{ZONE}").answer
        settle(server, 3)
        assert [t for t, _s, _a in server.heard] == [token] * 3
        assert server.hits == 3


def test_a_name_under_the_zone_that_is_not_ours_is_answered_and_written_nowhere() -> None:
    forged = "0123456789abcdef0123" + "0" * 12  # shaped like a token; not signed by this key
    with responder() as server:
        for name in (f"ns.{ZONE}", f"{forged}.{ZONE}", ZONE):
            assert [r.address for r in ask(server, name).answer[0]] == [ADDRESS]
        threading.Event().wait(0.2)
        assert server.heard == [] and server.unknown == 3 and server.hits == 0


def test_a_name_outside_the_zone_is_refused_and_never_looked_up() -> None:
    token = tokens.mint()
    with responder() as server:
        for name in (
            "example.com",
            f"{token}.elsewhere.test",
            # Ends in the zone's letters, and is not under it.
            f"{token}.evil-{ZONE}",
            f"{ZONE}.evil.test",
        ):
            answer = ask(server, name)
            assert answer.rcode() == dns.rcode.REFUSED, name
            assert answer.answer == [] and answer.authority == [] and answer.additional == []
            assert not answer.flags & dns.flags.RA and not answer.flags & dns.flags.AA
        threading.Event().wait(0.2)
        assert server.heard == [] and server.refused == 4


def test_types_it_has_no_record_of_get_an_empty_answer_not_an_error() -> None:
    token = tokens.mint()
    with responder() as server:
        for rdtype in ("AAAA", "TXT", "MX"):
            answer = ask(server, f"{token}.{ZONE}", rdtype)
            assert answer.rcode() == dns.rcode.NOERROR and answer.answer == []
            assert answer.authority[0].rdtype == dns.rdatatype.SOA
        # The lookup is a lookup whatever was asked for: an AAAA question is
        # how a server that prefers IPv6 begins.
        # (Each question is written down as it is answered, from the listener's
        # own threads: in no set order.)
        settle(server, 3)
        assert sorted(a.split()[0] for _t, _s, a in server.heard) == ["AAAA", "MX", "TXT"]
        # The zone's own records, for whoever checks the delegation.
        assert ask(server, ZONE, "NS").answer[0][0].target.to_text() == f"ns.{ZONE}."
        assert ask(server, ZONE, "SOA").answer[0].rdtype == dns.rdatatype.SOA


def test_what_is_not_a_question_is_dropped_and_the_responder_goes_on() -> None:
    token = tokens.mint()
    good = dns.message.make_query(f"{token}.{ZONE}", "A").to_wire()
    with responder() as server:
        response = dns.message.make_response(dns.message.from_wire(good)).to_wire()
        pointer = good[:12] + b"\xc0\x0c" + good[-4:]  # a name that points at itself
        two = good[:4] + struct.pack("!H", 2) + good[6:]  # says it holds two questions
        update = good[:2] + struct.pack("!H", 0x2800) + good[4:]  # an UPDATE, not a query
        # One label, written to read as a name under the zone.
        one = f"x.{ZONE}".encode()
        dotted = good[:12] + bytes([len(one)]) + one + b"\x00" + good[-4:]
        dropped = (
            b"",
            b"\x00",
            b"not dns at all, just some text sent to port 53",
            good[:14],  # cut off inside the name
            good[:-3],  # cut off inside the question
            response,  # an answer: never answered, whoever is said to have sent it
            pointer,
            dotted,
            two,
            update,
            good + b"\x00" * 600,  # larger than a question may be
        )
        for packet in dropped:
            assert raw(server, packet) is None, packet[:20]
        assert server.heard == [] and server.malformed == len(dropped)
        assert server.answered == 0
        # It is still there.
        assert ask(server, f"{token}.{ZONE}").answer


def test_an_answer_is_never_much_larger_than_its_question() -> None:
    """Whoever forges a source address gets nothing worth forging it for."""
    token = tokens.mint()
    long_name = ".".join(["a" * 60] * 2 + [token, ZONE])
    for name, rdtype in (
        (f"{token}.{ZONE}", "A"),
        (long_name, "A"),
        (long_name, "TXT"),
        ("x.test", "A"),
    ):
        query = dns.message.make_query(name, rdtype).to_wire()
        reply = oast_dns.respond(query, ZONE, ADDRESS)
        assert reply.data is not None
        assert len(reply.data) <= len(query) + 110 and len(reply.data) <= 512
        dns.message.from_wire(reply.data)  # and is a well-formed message
    # An A answer is its question and one sixteen-byte record.
    query = dns.message.make_query(f"{token}.{ZONE}", "A").to_wire()
    assert len(oast_dns.respond(query, ZONE, ADDRESS).data) == len(query) + 16


def test_a_flood_from_one_source_is_answered_at_a_limited_rate() -> None:
    token = tokens.mint()
    packet = dns.message.make_query(f"{token}.{ZONE}", "A").to_wire()
    with responder() as server, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(0.5)
        began = time.monotonic()
        for sent in range(600):
            sock.sendto(packet, ("127.0.0.1", server.port))
            if sent % 50 == 49:
                threading.Event().wait(0.005)  # let it read: a flood it never sees proves nothing
        answers = 0
        try:
            while True:
                sock.recvfrom(4096)
                answers += 1
        except TimeoutError:
            pass
        lasted = time.monotonic() - began
        # What one source may save up, and what accrues while the flood lasts.
        allowed = oast_dns.BURST_PER_SOURCE + oast_dns.RATE_PER_SOURCE * (lasted + 1)
        assert 0 < answers <= allowed
        assert answers == server.answered
        # The rest of what arrived was dropped, unanswered.
        assert server.limited + server.answered <= 600
        if lasted < 5:  # (a machine too busy to send a flood proves nothing of one)
            assert server.limited >= 300
        # A lookup is written down no more often than it is answered.
        threading.Event().wait(0.3)
        assert len(server.heard) <= answers


def test_the_limits_are_token_buckets_per_source_and_in_all() -> None:
    clock = [0.0]
    limiter = oast_dns._Limiter(lambda: clock[0])
    allowed = sum(limiter.allow("198.51.100.1") for _ in range(1000))
    assert allowed == int(oast_dns.BURST_PER_SOURCE)
    # Another source is not held back by the first…
    assert limiter.allow("198.51.100.2")
    # …and the first is served again as time passes, at its rate.
    clock[0] += 1.0
    assert sum(limiter.allow("198.51.100.1") for _ in range(1000)) == int(oast_dns.RATE_PER_SOURCE)
    # Thousands of sources at once meet the limit in all.
    clock[0] += 100.0
    many = sum(limiter.allow(f"10.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}") for i in range(20_000))
    assert many <= oast_dns.RATE_IN_ALL
    assert len(limiter._sources) <= oast_dns.MAX_SOURCES


def test_it_answers_over_tcp_too_and_closes_on_what_is_too_large() -> None:
    token = tokens.mint()
    with responder() as server:
        answer = ask(server, f"{token}.{ZONE}", tcp=True)
        assert [r.address for r in answer.answer[0]] == [ADDRESS]
        assert ask(server, "example.com", tcp=True).rcode() == dns.rcode.REFUSED
        settle(server, 1)
        assert len(server.heard) == 1
        with socket.create_connection(("127.0.0.1", server.port), timeout=3) as conn:
            conn.sendall(struct.pack("!H", 60_000) + b"\x00" * 100)
            # Closed, nothing said — or reset, for what it had not read.
            with contextlib.suppress(ConnectionResetError):
                assert conn.recv(100) == b""


# ── The name a probe carries, and where its lookup is kept ───────────────────


def test_a_probe_s_address_is_a_name_under_the_zone_only_where_one_is_configured(
    monkeypatch,
) -> None:
    settings = get_settings()
    token = tokens.mint()
    assert tokens.dns_zone() == ""
    assert tokens.url_for(token, "http://203.0.113.7:8787") == f"http://203.0.113.7:8787/c/{token}"
    assert tokens.url_for(token, "http://203.0.113.7:8787", ZONE) == (
        f"http://{token}.{ZONE}:8787/c/{token}"
    )
    assert (
        tokens.url_for(token, "https://cb.example.test", ZONE)
        == f"https://{token}.{ZONE}/c/{token}"
    )

    # A zone without the address its names resolve to is no zone; neither is
    # one that is not a domain name.
    monkeypatch.setattr(settings, "oast_dns_zone", f"{ZONE}.")
    assert tokens.dns_zone() == ""
    monkeypatch.setattr(settings, "oast_dns_answer", ADDRESS)
    assert tokens.dns_zone() == ZONE
    for bad in ("localhost", "bad zone.test", "-x.test", "a" * 70 + ".test"):
        monkeypatch.setattr(settings, "oast_dns_zone", bad)
        assert tokens.dns_zone() == "", bad
    monkeypatch.setattr(settings, "oast_dns_zone", ZONE)
    monkeypatch.setattr(settings, "oast_dns_answer", "not-an-address")
    assert tokens.dns_zone() == ""

    assert tokens.token_in_name(f"{token}.{ZONE}.", ZONE) == token
    assert tokens.token_in_name(f"{token}.{ZONE}", "") is None
    assert tokens.token_in_name(f"{token}.other.test", ZONE) is None
    assert tokens.token_in_name(f"{'0' * 32}.{ZONE}", ZONE) is None


def test_a_lookup_is_stored_like_a_request_and_has_room_of_its_own(db) -> None:
    token = tokens.mint()
    for _ in range(store.MAX_HITS_PER_TOKEN + 3):
        store.record(db, token, "198.51.100.53", "DNS", f"A {token}.{ZONE}", "", store.DNS)
    # A resolver that asks eight times does not use up the request's room.
    assert store.record(db, token, "203.0.113.9", "GET", f"/c/{token}", "curl/8") is True
    hits = store.hits_for(db, [token])[token]
    assert [h.kind for h in hits] == ["dns"] * store.MAX_HITS_PER_TOKEN + ["http"]
    assert hits[0].method == "DNS" and hits[0].path == f"A {token}.{ZONE}"

    # The heartbeat says whether DNS is answered: a name is handed over only then.
    assert store.answering_dns(db) is False
    store.beat(db, 8787)
    assert store.listening(db) is True and store.answering_dns(db) is False
    store.beat(db, 8787, None, 5353)
    assert store.answering_dns(db) is True


# ── What a lookup is worth ───────────────────────────────────────────────────


def _session(hits, *, answered: bool = True):
    return OobSession(
        "http://callback.test:8787",
        lambda wanted: {t: h for t, h in hits().items() if t in wanted},
        lambda: True,
        grace=0.0,
        sleep=lambda s: None,
        zone=ZONE,
        zone_answered=lambda: answered,
    )


def _hit(token: str, kind: str, remote: str = "198.51.100.53") -> store.Hit:
    at = datetime.now(UTC) + timedelta(seconds=1)
    if kind == store.DNS:
        return store.Hit(token, at, remote, "DNS", f"A {token}.{ZONE}", "", store.DNS)
    return store.Hit(token, at, remote, "GET", f"/c/{token}", "curl/8")


def _server(heard: dict, *, resolves: bool, fetches: bool, remote: str = "93.184.216.34"):
    """A server handed an address in ``url``: it looks the name up, fetches
    the address, both, or neither."""

    def handler(m, u, h):
        value = _q(u, "url")
        if value.startswith("http://") and f".{ZONE}:8787/c/" in value:
            token = value.rsplit("/", 1)[1]
            assert value == f"http://{token}.{ZONE}:8787/c/{token}"
            if resolves:
                heard.setdefault(token, []).append(_hit(token, store.DNS))
            if fetches:
                heard.setdefault(token, []).append(_hit(token, store.HTTP, remote))
        return 200, {"Content-Type": "application/json"}, "{}"

    return handler


def _run(handler, session):
    ctx = CheckContext(oob=session)
    client = _client(handler)
    found = run_check(
        TestClass.OUT_OF_BAND, client, f"{BASE}/api/preview?url=https://x.test/a", ctx
    )
    return found, ctx


def test_a_server_that_only_resolves_is_seen_and_filed_as_a_lead() -> None:
    heard: dict = {}
    session = _session(lambda: heard)
    found, ctx = _run(_server(heard, resolves=True, fetches=False), session)
    # Not yet: the request that says more usually follows the lookup.
    assert found == []
    (lead,) = list(probes.settle(ctx))
    assert (lead.param, lead.endpoint, lead.cwe) == ("url", "/api/preview", "CWE-918")
    assert lead.test_class == "out_of_band"
    # A lead: low confidence, and not rated as a fetch is.
    assert lead.confidence == Confidence.LOW and lead.severity == Severity.MEDIUM
    assert "looked up" in lead.title and "possible" in lead.title
    assert "DNS responder was asked for A " in lead.evidence
    assert "No request for the address arrived" in lead.evidence
    assert "a resolver" in lead.description
    # …and once.
    assert list(probes.settle(ctx)) == []

    from app import triage
    from app.enums import FindingStatus

    assert triage.is_lead(FindingStatus.OPEN, lead.confidence) is True


def test_a_lookup_followed_by_the_request_is_the_finding_it_always_was() -> None:
    heard: dict = {}
    session = _session(lambda: heard)
    found, _ctx = _run(_server(heard, resolves=True, fetches=True), session)
    (finding,) = found
    assert finding.severity == Severity.HIGH and finding.confidence == Confidence.HIGH
    assert "fetches the address" in finding.title
    assert "the callback listener received GET /c/" in finding.evidence
    assert "looked up by DNS as well (1 lookup(s))" in finding.evidence


def test_a_request_that_comes_after_the_lead_raises_it_to_the_same_finding() -> None:
    from app.scanning.normalize import normalize

    heard: dict = {}
    session = _session(lambda: heard)
    _found, ctx = _run(_server(heard, resolves=True, fetches=False), session)
    (lead,) = list(probes.settle(ctx))
    token = next(iter(heard))
    heard[token].append(_hit(token, store.HTTP))
    (finding,) = list(probes.settle(ctx))
    assert finding.confidence != Confidence.LOW and finding.severity == Severity.HIGH
    # One weakness at one place: the store takes the second for the first.
    assert normalize(lead, "t").fingerprint == normalize(finding, "t").fingerprint


def test_a_server_that_does_neither_gets_nothing_with_or_without_a_zone() -> None:
    for answered in (True, False):
        heard: dict = {}
        session = _session(lambda: heard, answered=answered)  # noqa: B023
        found, ctx = _run(_server(heard, resolves=False, fetches=False), session)
        assert found == [] and list(probes.settle(ctx)) == []


def test_a_zone_nobody_answers_for_is_not_used() -> None:
    """A name that does not resolve would not be fetched either: the
    listener's own address is handed over, as it always was."""
    session = _session(lambda: {}, answered=False)
    planted = session.plant("/x", "url", "url={url}")
    assert planted.url == f"http://callback.test:8787/c/{planted.token}"
    named = _session(lambda: {}).plant("/x", "url", "url={url}")
    assert named.url == f"http://{named.token}.{ZONE}:8787/c/{named.token}"


@pytest.mark.parametrize("owner", ["", "input tests"])
def test_each_test_s_own_lookups_are_its_own(owner: str) -> None:
    heard: dict = {}
    session = _session(lambda: heard)
    mine = session.plant("/a", "url", "url={url}", owner=owner)
    other = session.plant("/b", "url", "url={url}", owner="another test")
    heard[mine.token] = [_hit(mine.token, store.DNS)]
    heard[other.token] = [_hit(other.token, store.DNS)]
    assert session.heard(owner) == []  # not settled
    assert [p.token for p, _h in session.heard(owner, settled=True)] == [mine.token]
    assert session.heard(owner, settled=True) == []


# ── Beside the HTTP listener ─────────────────────────────────────────────────


def test_the_system_check_says_whether_dns_is_answered(db, monkeypatch) -> None:
    from app import system_check

    settings = get_settings()
    monkeypatch.setattr(settings, "oast_public_url", "http://203.0.113.7:8787")
    store.beat(db, 8787)
    plain = system_check._callback(db)
    assert plain.state == "ok" and plain.says == "Configured, and the listener reports."
    # A zone is set, and the listener that reports answers no DNS.
    monkeypatch.setattr(settings, "oast_dns_zone", ZONE)
    monkeypatch.setattr(settings, "oast_dns_answer", ADDRESS)
    off = system_check._callback(db)
    assert off.state == "warning" and "does not answer DNS" in off.says and off.fix
    store.beat(db, 8787, None, 5353)
    on = system_check._callback(db)
    assert on.state == "ok" and f"It answers DNS for {ZONE}." in on.says


def test_the_listener_starts_the_responder_beside_it_and_says_so_in_its_heartbeat(db) -> None:
    """``python -m app.oast`` with a zone: both listen, a lookup of a token's
    name is in the table as a callback of kind dns, and the heartbeat says
    that DNS is answered. Without a zone the heartbeat says it is not."""
    from app.db import get_sessionmaker
    from app.oast import listener

    token = tokens.mint()

    async def run(with_dns: bool) -> None:
        stop = asyncio.Event()
        task = asyncio.create_task(
            listener.serve(
                "127.0.0.1",
                0,
                get_sessionmaker(),
                stop,
                dns=(ZONE, ADDRESS, "127.0.0.1", 0) if with_dns else None,
            )
        )
        try:
            port = 0
            for _ in range(200):
                await asyncio.sleep(0.02)
                with get_sessionmaker()() as session:
                    row = session.execute(text("SELECT dns_port FROM oob_listener")).first()
                if row is not None:
                    port = int(row[0])
                    break
            assert (port > 0) is with_dns
            if with_dns:
                query = dns.message.make_query(f"{token}.{ZONE}", "A")
                answer = await asyncio.to_thread(
                    dns.query.udp, query, "127.0.0.1", port=port, timeout=3
                )
                assert [r.address for r in answer.answer[0]] == [ADDRESS]
                await asyncio.sleep(0.3)
        finally:
            stop.set()
            await asyncio.wait_for(task, 10)

    asyncio.run(run(False))
    assert store.listening(db) is True and store.answering_dns(db) is False
    db.execute(text("DELETE FROM oob_listener"))
    db.commit()
    asyncio.run(run(True))
    assert store.answering_dns(db) is True
    (hit,) = store.hits_for(db, [token])[token]
    assert hit.kind == "dns" and hit.method == "DNS" and hit.path == f"A {token}.{ZONE}"
    assert hit.remote_addr == "127.0.0.1"
