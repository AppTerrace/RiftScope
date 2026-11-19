"""Retest and verification of a Nuclei finding (app/scanning/nuclei_retest.py).

A program stands in for Nuclei: it is started as the real one is, reads the
one template it is handed, asks the target for the template's path through
the scope proxy it was given, and prints what the real one prints (seen with
3.11.1) — a result with the request and the response where the template's
word is in the answer, and with ``"matcher-status": false`` where it is not.
The real binary is run by .github/smoke-nuclei/check_nuclei.py; with
``RS_TEST_REAL_NUCLEI=1`` and a Nuclei on the PATH these tests run it too.
"""

import http.server
import json
import os
import sys
import threading
import time
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from app.config import get_settings
from app.enums import (
    FindingStatus,
    ProjectStatus,
    ScanEngine,
    TargetStatus,
    VerificationMethod,
    VerificationStatus,
)
from app.models import Finding, Target, User
from app.rbac import Role
from app.scanning import engines, nuclei_retest, nuclei_screen, retest
from app.scanning.normalize import normalize

MARKER = "riftscope-retest-marker"
SECRET = "s3cr3t-header-value-0123456789"


def _template(name: str = "exposed-file", method: str = "GET", extra: str = "") -> str:
    return (
        f"id: {name}\n\ninfo:\n  name: Exposed file\n  author: riftscope\n  severity: medium\n"
        f"{extra}\nhttp:\n  - method: {method}\n    path:\n"
        '      - "{{BaseURL}}/exposed.txt"\n'
        "    matchers:\n      - type: word\n        part: body\n        words:\n"
        f'          - "{MARKER}"\n'
    )


# ── The target ───────────────────────────────────────────────────────────────


@pytest.fixture
def site():
    """A site whose /exposed.txt can be there, gone, or behind a rate limit."""
    state = SimpleNamespace(mode="exposed", requests=[])

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            state.requests.append((self.path, {k.lower(): v for k, v in self.headers.items()}))
            if state.mode == "busy":
                code, body = 429, b"slow down"
            elif state.mode == "exposed" and self.path == "/exposed.txt":
                code, body = 200, f"a file\n{MARKER}\npassword=hunter2hunter2\n".encode()
            else:
                code, body = 404, b"not here"
            self.send_response(code)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Set-Cookie", "sid=abcdef0123456789abcdef")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    state.port = server.server_address[1]
    try:
        yield state
    finally:
        server.shutdown()


# ── A program in Nuclei's place ──────────────────────────────────────────────

_STAND_IN = """\
#!PYTHON
import json, os, re, sys, urllib.error, urllib.request
argv = sys.argv[1:]
def after(flag):
    return argv[argv.index(flag) + 1] if flag in argv else None
raw = "-matcher-status" in argv and "-omit-raw" not in argv
targets = [after("-u")] if after("-u") else open(after("-l")).read().split()
headers = {}
if after("-H"):
    for line in open(after("-H")).read().splitlines():
        name, _, value = line.partition(": ")
        headers[name] = value
opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": after("-proxy")}))
given = after("-templates")
requests = 0
loaded = 0
for name in sorted(os.listdir(given)):
    text = open(os.path.join(given, name)).read()
    loaded += 1
    tid = re.search(r"^id: (\\S+)", text, re.M).group(1)
    path = re.search(r'\\{\\{BaseURL\\}\\}(\\S*)"', text).group(1)
    word = re.search(r'words:\\n\\s+- "([^"]+)"', text).group(1)
    for base in targets:
        url = base.rstrip("/") + path
        req = urllib.request.Request(url, headers=headers)
        requests += 1
        try:
            with opener.open(req, timeout=10) as r:
                status, reason, got, body = r.status, r.reason, r.headers, r.read().decode()
        except urllib.error.HTTPError as e:
            status, reason, got, body = e.code, e.reason, e.headers, e.read().decode()
        sent = "GET %s HTTP/1.1\\r\\nHost: %s\\r\\n%s\\r\\n\\r\\n" % (
            path, url.split("/")[2], "\\r\\n".join("%s: %s" % kv for kv in headers.items()))
        answer = "HTTP/1.0 %d %s\\r\\n%s\\r\\n\\r\\n%s" % (
            status, reason, "\\r\\n".join("%s: %s" % kv for kv in got.items()), body)
        item = {"template-id": tid, "info": {"name": "Exposed file", "severity": "medium"},
                "type": "http", "url": base}
        if word in body:
            item.update({"matched-at": url, "matcher-status": True})
        elif raw:
            item["matcher-status"] = False
        else:
            continue
        if raw:
            item.update({"request": sent, "response": answer})
        sys.stdout.write(json.dumps(item) + "\\n")
sys.stderr.write(json.dumps({"requests": str(requests), "templates": str(loaded),
                             "errors": "0", "matched": "0"}) + "\\n")
"""


@pytest.fixture
def nuclei_program(tmp_path, monkeypatch):
    if os.environ.get("RS_TEST_REAL_NUCLEI"):
        # The same tests with the Nuclei that is on the PATH, when asked for.
        return None
    bindir = tmp_path / "bin"
    bindir.mkdir()
    script = bindir / "nuclei"
    script.write_text(_STAND_IN.replace("PYTHON", sys.executable))
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    return script


@pytest.fixture
def library(tmp_path, monkeypatch):
    lib = tmp_path / "library"
    lib.mkdir()
    (lib / "exposed.yaml").write_text(_template())
    monkeypatch.setattr(get_settings(), "nuclei_templates_dir", str(lib))
    return lib


# ── A target with a Nuclei finding ───────────────────────────────────────────


@pytest.fixture
def finding(db, make_project, make_user, login, site, nuclei_program, library):
    """A Nuclei finding at /exposed.txt, as a scan filed it, and a lead signed in."""
    lead = make_user(Role.LEAD)
    project = make_project(status=ProjectStatus.ACTIVE)
    project.allow_private_ips = True
    creator = db.query(User).first()
    target = Target(
        project_id=project.id,
        type="web_app",
        label="Local site",
        base_url=f"http://127.0.0.1:{site.port}",
        hostname="127.0.0.1",
        verification_token="x",
        created_by=creator.id,
        verification_status=VerificationStatus.VERIFIED,
        verification_method=VerificationMethod.SIGNED_LETTER,
        verified_at=datetime.now(UTC),
        verified_by=creator.id,
        status=TargetStatus.READY,
        scan_settings={"extra_headers": {"X-Tenant-Key": SECRET}},
    )
    db.add(target)
    db.commit()
    raw = engines._finding_of(
        {
            "template-id": "exposed-file",
            "info": {"name": "Exposed file", "severity": "medium"},
            "matched-at": f"http://127.0.0.1:{site.port}/exposed.txt",
        }
    )
    raw.test_class = "nuclei"
    n = normalize(raw, str(target.id))
    f = Finding(
        project_id=project.id,
        target_id=target.id,
        fingerprint=n.fingerprint,
        title=n.title,
        description=n.description,
        severity=n.severity,
        engine_severity=n.severity,
        confidence=n.confidence,
        cwe=n.cwe,
        endpoint=n.endpoint,
        param=n.param,
        evidence=n.evidence,
        engine=ScanEngine.NUCLEI,
        test_class="nuclei",
    )
    db.add(f)
    db.commit()
    login(lead)
    return f


def _settled(client, fid: str, timeout: float = 20.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        f = client.get(f"/api/findings/{fid}").json()
        if f["status"] != "retest":
            return f
        time.sleep(0.1)
    raise AssertionError("the retest never ended")


def _result(db, fid) -> dict:
    from app.models import AuditLog

    row = (
        db.query(AuditLog)
        .filter(AuditLog.action == retest.RESULT_ACTION, AuditLog.entity_id == str(fid))
        .order_by(AuditLog.id.desc())
        .first()
    )
    assert row is not None
    return row.details


# ── Verify: look again, decide nothing ───────────────────────────────────────


def test_verify_shows_the_request_and_the_answer_and_leaves_the_status(
    client, finding, site
) -> None:
    r = client.post(f"/api/findings/{finding.id}/verify", json={})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "retest"
    done = _settled(client, finding.id)
    # Seen again — and still for a person to confirm.
    assert done["status"] == "open"
    assert done["retest_reproduced"] is True and done["last_retest_at"]
    proof = done["retest_evidence"]
    assert "exposed-file matched again at" in proof
    assert "GET /exposed.txt HTTP/1.1" in proof
    assert "HTTP/1.0 200" in proof and MARKER in proof
    # The template was run at the target's own address, through the proxy,
    # with the target's extra header — which the proof does not repeat, any
    # more than a cookie the target set or a password in the page.
    assert [p for p, _ in site.requests] == ["/exposed.txt"]
    assert site.requests[0][1]["x-tenant-key"] == SECRET
    assert SECRET not in proof and "abcdef0123456789abcdef" not in proof
    assert "hunter2hunter2" not in proof
    assert "X-Tenant-Key: [REDACTED" in proof


def test_verify_that_finds_nothing_says_what_was_answered(client, finding, site) -> None:
    site.mode = "gone"
    assert client.post(f"/api/findings/{finding.id}/verify", json={}).status_code == 200
    done = _settled(client, finding.id)
    assert done["status"] == "open"
    assert done["retest_reproduced"] is False
    assert "did not match at /exposed.txt" in done["retest_evidence"]
    assert "The last answer was HTTP 404" in done["retest_evidence"]
    assert "HTTP/1.0 404" in done["retest_evidence"]


# ── Retest: reopen or close ──────────────────────────────────────────────────


def test_retest_closes_a_nuclei_finding_that_is_gone(client, db, finding, site) -> None:
    site.mode = "gone"
    assert client.post(f"/api/findings/{finding.id}/retest", json={}).status_code == 200
    done = _settled(client, finding.id)
    assert done["status"] == "closed" and done["retest_reproduced"] is False
    said = _result(db, finding.id)
    assert said["verdict"] == "fixed" and said["requests"] == 1
    assert said["statuses"] == {"404": 1}
    assert said["asked"] == [f"http://127.0.0.1:{site.port}"]


def test_retest_reopens_a_nuclei_finding_that_is_still_there(client, finding) -> None:
    assert client.post(f"/api/findings/{finding.id}/retest", json={}).status_code == 200
    done = _settled(client, finding.id)
    assert done["status"] == "reopened" and done["retest_reproduced"] is True
    assert done["times_seen"] == 2


# ── "Gone" is a claim ────────────────────────────────────────────────────────


def test_a_rate_limited_target_gives_no_verdict(client, db, finding, site) -> None:
    site.mode = "busy"
    assert client.post(f"/api/findings/{finding.id}/retest", json={}).status_code == 200
    done = _settled(client, finding.id)
    assert done["status"] == "open" and done["retest_reproduced"] is None
    assert "inconclusive: the target answered HTTP 429" in done["triage_note"]
    # What it did see is kept all the same.
    assert "HTTP/1.0 429" in done["retest_evidence"]
    assert _result(db, finding.id)["verdict"] == "inconclusive"


def test_a_template_that_left_the_library_gives_no_verdict(client, finding, library, site) -> None:
    (library / "exposed.yaml").unlink()
    (library / "other.yaml").write_text(_template("something-else"))
    assert client.post(f"/api/findings/{finding.id}/retest", json={}).status_code == 200
    done = _settled(client, finding.id)
    assert done["status"] == "open" and done["retest_reproduced"] is None
    assert "exposed-file is no longer in the template library" in done["triage_note"]
    assert site.requests == []


def test_a_template_a_retest_may_not_run_gives_no_verdict(client, finding, library, site) -> None:
    (library / "exposed.yaml").write_text(_template(method="POST"))
    assert client.post(f"/api/findings/{finding.id}/retest", json={}).status_code == 200
    done = _settled(client, finding.id)
    assert done["status"] == "open" and done["retest_reproduced"] is None
    assert "is not run by a retest" in done["triage_note"]
    assert "other than GET, HEAD or OPTIONS" in done["triage_note"]
    assert site.requests == []


def test_a_match_somewhere_else_is_not_this_finding(client, db, finding, site) -> None:
    # The finding on file is at another path than the one the template asks for.
    f = db.get(Finding, finding.id)
    f.endpoint, f.fingerprint = "/old/exposed.txt", "0" * 64
    db.commit()
    assert client.post(f"/api/findings/{finding.id}/retest", json={}).status_code == 200
    done = _settled(client, finding.id)
    assert done["status"] == "closed" and done["retest_reproduced"] is False
    assert "It matched at /exposed.txt instead" in done["retest_evidence"]


def test_only_a_finding_with_a_check_can_be_verified(client, db, finding) -> None:
    f = db.get(Finding, finding.id)
    f.test_class, f.engine = "zap", ScanEngine.ZAP
    db.commit()
    assert client.post(f"/api/findings/{finding.id}/verify", json={}).status_code == 400
    f.test_class, f.engine, f.status = "nuclei", ScanEngine.NUCLEI, FindingStatus.CLOSED
    db.commit()
    assert client.post(f"/api/findings/{finding.id}/verify", json={}).status_code == 409


def test_a_license_without_nuclei_does_not_run_it_for_a_retest(
    client, finding, site, community
) -> None:
    for action in ("retest", "verify"):
        r = client.post(f"/api/findings/{finding.id}/{action}", json={})
        assert r.status_code == 403, r.text
        assert r.json()["detail"]["feature"] == "scan.nuclei"
    assert site.requests == []


# ── The pieces ───────────────────────────────────────────────────────────────


def test_is_retestable() -> None:
    assert retest.is_retestable(Finding(test_class="nuclei", param="exposed-file:word-1"))
    assert not retest.is_retestable(Finding(test_class="nuclei", param=""))
    assert not retest.is_retestable(Finding(test_class="zap", param="10020"))
    assert retest.is_retestable(Finding(test_class="security_headers", param="x-frame-options"))


def test_a_scan_keeps_no_raw_exchange_and_a_retest_does() -> None:
    engine = engines.NucleiEngine()
    scan = engine.command("https://t.example", "http://127.0.0.1:1", "/tpl")
    again = engine.command("https://t.example", "http://127.0.0.1:1", "/tpl", raw=True)
    assert "-omit-raw" in scan and "-matcher-status" not in scan
    assert "-omit-raw" not in again and "-matcher-status" in again
    assert "-omit-template" in again


def test_a_template_that_did_not_match_is_not_a_finding() -> None:
    miss = {
        "template-id": "exposed-file",
        "info": {"name": "Exposed file", "severity": "medium"},
        "url": "https://t.example",
        "request": "GET /exposed.txt HTTP/1.1\r\nHost: t.example\r\n\r\n",
        "response": "HTTP/1.1 404 Not Found\r\n\r\nnot here",
        "matcher-status": False,
    }
    hit = {**miss, "matched-at": "https://t.example/exposed.txt", "matcher-status": True}
    hit["response"] = "HTTP/2 200 OK\r\n\r\n" + "x" * 50_000
    out = engines._NucleiOutput(None, raw=True)
    for item in (miss, hit):
        out.line(json.dumps(item))
    assert [f.endpoint for f in out.findings] == ["/exposed.txt"]
    assert [(e.matched, e.status) for e in out.exchanges] == [(False, 404), (True, 200)]
    # A page is not kept whole.
    assert len(out.exchanges[1].response) < engines.MAX_KEPT_RESPONSE + 20
    # A scan's reader keeps none, and files no finding for a miss either.
    plain = engines._NucleiOutput(None)
    plain.line(json.dumps(miss))
    assert plain.findings == [] and plain.exchanges == []


def test_the_proof_masks_credentials_and_shows_the_matched_part() -> None:
    body = "a" * 9000 + f" here: {MARKER} " + "b" * 9000
    exchange = engines.Exchange(
        "exposed-file",
        True,
        "https://t.example/exposed.txt",
        "GET /exposed.txt HTTP/1.1\r\nHost: t.example\r\nAuthorization: Bearer tok-123456\r\n"
        "Cookie: session=sess-abcdef-0123456789\r\nX-Custom: custom-value-1\r\n\r\n",
        "HTTP/1.1 200 OK\r\nSet-Cookie: session=new-0123456789abcdef\r\n\r\n" + body,
    )
    text = nuclei_retest.proof_of(
        "It matched.",
        exchange,
        sent_headers={"X-Custom": "custom-value-1", "User-Agent": "RiftScope"},
        scrub=lambda t: t.replace("sess-abcdef-0123456789", "[REDACTED:credential]"),
        needles=[MARKER],
    )
    assert text.startswith("It matched.\n\n— Request —\nGET /exposed.txt HTTP/1.1")
    for secret in ("tok-123456", "sess-abcdef-0123456789", "custom-value-1", "new-0123456789"):
        assert secret not in text
    assert "Host: t.example" in text and "HTTP/1.1 200 OK" in text
    # The word the template looks for is far into the page: that part is shown.
    assert MARKER in text and len(text) <= nuclei_retest.PROOF_MAX + 20


def test_the_one_template_is_found_as_the_screen_would_hand_it(tmp_path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "post.yaml").write_text(_template("twice", method="POST"))
    (tmp_path / "b.yaml").write_text(_template("twice"))
    (tmp_path / "c.yaml").write_text(_template("intrusive-one", extra="  tags: intrusive\n"))
    data, why = nuclei_screen.find(str(tmp_path), "twice")
    assert data == (tmp_path / "b.yaml").read_bytes() and why == ""
    assert nuclei_screen.find(str(tmp_path), "intrusive-one") == (None, nuclei_screen.INTRUSIVE)
    assert nuclei_screen.find(str(tmp_path), "never-there") == (None, "")
    # An id that is only part of another's is not that template.
    assert nuclei_screen.find(str(tmp_path), "twic") == (None, "")


def test_the_addresses_are_the_scans_not_the_matched_one() -> None:
    scan_id = uuid.uuid4()
    plan = {
        "scoped_endpoints": [
            {"path": "/api/v1"},
            {"path": "/shop/cart"},
            {"path": "/api/v1/users/{id}"},
            {"path": "/api"},
        ]
    }
    db = SimpleNamespace(get=lambda model, key: SimpleNamespace(plan=plan))
    target = SimpleNamespace(base_url="https://t.example")
    f = Finding(endpoint="/api/v1/exposed.txt", last_scan_id=scan_id, first_scan_id=scan_id)
    # The target's own address, then the approved functions the finding's path
    # lies under, nearest first — and never the address it matched at.
    assert nuclei_retest.addresses(db, f, target, ()) == [
        "https://t.example",
        "https://t.example/api/v1",
        "https://t.example/api",
    ]
    assert nuclei_retest.addresses(db, f, target, ("/api/v1",)) == [
        "https://t.example",
        "https://t.example/api",
    ]
