"""Run ZAP's passive scan the way a scan does, and say whether it worked.

    docker compose exec -T worker python - < check_zap.py

Run inside the worker container, as the image's service user, against the
stack's own `web` service, through a scope proxy that allows that service and
nothing else. The API tests put a script in ZAP's place; this is the real one.
Exits non-zero unless:

  - ZAP is installed, ran its plan to the end and wrote a report with findings;
  - every request it sent came through the scope proxy, to the target only
    (no check for updates, no telemetry: the proxy would have refused them and
    said so);
  - it kept to the request rate it was given.

Then a second, scoped run against a small server this script starts in the
container, with one address whose request fails. Exits non-zero unless:

  - the report was written all the same, with what the other addresses showed
    (a failing job must not end the plan before its report);
  - the run does not read as a whole one: the failed request is known;
  - the header a scan's session is given in arrived at the target (the rule
    that sets it names the target's origin).

Then an active scan (app/scanning/zap.py, ``Active``) of the same small
server: a page that writes a parameter back unescaped, and a form. Exits
non-zero unless:

  - ZAP accepted the plan — its ``activeScan-config`` and ``activeScan`` jobs,
    and the policy that switches every rule off but the vetted ones
    (app/scanning/zap_rules.py) — and wrote its report;
  - it attacked what it was handed: the reflected parameter is reported, under
    the parameter's own name, and the form was sent more than once;
  - it attacked nothing it found by itself: a page that is only linked was
    never asked for (no spider), and no method a vetted rule does not send
    (DELETE, PUT, TRACE) arrived;
  - what it found carries the request it sent and the answer it got (a
    finding's proof, app/scanning/exchanges.py).
"""

import http.server
import logging
import socket
import sys
import threading
import time
from datetime import UTC, datetime, timedelta

from app.enums import ScanEngine
from app.scanning import engine_hold, engines, zap, zap_rules
from app.scanning.policy import EgressContext
from app.scanning.proxy_thread import ProxyThread

TARGET = "http://web/"
RATE = 2  # requests per second
LIMIT = 300  # seconds

logging.basicConfig(level=logging.INFO, stream=sys.stderr)

if not engines.zap_available():
    print("FAILED: ZAP is not installed in this image", file=sys.stderr)
    sys.exit(1)

now = datetime.now(UTC)
ctx = EgressContext(
    allowed_hosts=frozenset({"web"}),
    allowed_ports=frozenset({80}),
    window_start=now - timedelta(hours=1),
    window_end=now + timedelta(hours=1),
    allow_private_ips=True,  # the compose network
    # A lab listener on the installation's own network, which a scan of a
    # client's target is refused (RS_SCAN_DENIED_NETWORKS, "auto").
    practice=True,
)

seen: list[tuple[float, str, int]] = []  # every connection the proxy was asked for
started = time.monotonic()
with ProxyThread(ctx) as proxy:
    check = proxy._check

    def timed(host: str, port: int):
        seen.append((time.monotonic() - started, host, port))
        return check(host, port)

    proxy._check = timed  # type: ignore[method-assign]
    result = engines.ENGINES[ScanEngine.ZAP].run(
        TARGET,
        proxy.proxy_url,
        timeout=LIMIT,
        rate_limit=RATE,
        user_agent="RiftScope-CI/1.0",
    )
    denials = list(proxy.denials)

print(f"took {time.monotonic() - started:.0f} s; detail: {result.detail!r}")
print(f"requests through the scope proxy: {len(seen)}")
for at, host, port in seen:
    print(f"  {at:7.2f} s  {host}:{port}")
for f in result.findings:
    print(f"finding: [{f.severity.value}] {f.title} — {f.endpoint} ({f.cwe})")

problems: list[str] = []
if not result.available:
    problems.append(f"ZAP did not run: {result.detail}")
if result.timed_out:
    problems.append("ZAP was stopped at its time limit")
if "exited with code" in result.detail or "failed to start" in result.detail:
    problems.append(result.detail)
if not result.findings:
    problems.append("ZAP reported nothing about a site that sets no security headers")
if not seen:
    problems.append("nothing came through the scope proxy: ZAP sent its requests around it")
if denials:
    problems.append(f"ZAP asked for something out of scope: {denials[:5]}")
# The busiest second. One over the rate is the edge of the window, not a breach.
busiest = max((sum(1 for t, _, _ in seen if at <= t < at + 1.0) for at, _, _ in seen), default=0)
print(f"most requests in any one second: {busiest} (rate given: {RATE}/s)")
if len(seen) < 4:
    problems.append(f"only {len(seen)} request(s): too few to say the rate was kept")
elif busiest > RATE + 1:
    problems.append(f"{busiest} requests in one second, with a rate of {RATE}/s")

# ── A scoped run, one of whose requests fails ────────────────────────────────

HEADER = "X-RiftScope-Smoke"
HEADER_VALUE = "session-of-the-smoke-test"
PAGE = b"<html><head><title>Smoke</title></head><body><a href='/ok'>ok</a></body></html>"

# The container's own name and address rather than 127.0.0.1, so that nothing
# rests on how ZAP treats a proxy for a loopback target.
host = socket.gethostname()
try:
    address = socket.gethostbyname(host)
except OSError:
    address = "127.0.0.1"
if address.startswith("127."):
    host = address = "127.0.0.1"

received: list[tuple[str, dict[str, str]]] = []  # (path, headers)
methods: list[tuple[str, str]] = []  # (method, path) of everything, the active run included


class Site(http.server.BaseHTTPRequestHandler):
    def _attacked(self) -> bool:
        """The pages of the active run: one writes its parameter back as it
        came, one takes a form."""
        from urllib.parse import parse_qs, urlsplit

        parts = urlsplit(self.path)
        methods.append((self.command, parts.path))
        if parts.path not in ("/echo", "/form", "/only-linked"):
            return False
        length = int(self.headers.get("Content-Length") or 0)
        sent = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        said = parse_qs(parts.query).get("q", [""])[0] or parse_qs(sent).get("name", [""])[0]
        body = (
            "<html><head><title>Echo</title></head><body>"
            f"<p>You said: {said}</p><a href='/only-linked'>more</a></body></html>"
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        return True

    def do_POST(self) -> None:
        if not self._attacked():
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    do_PUT = do_DELETE = do_TRACE = do_POST

    def do_GET(self) -> None:
        if self._attacked():
            return
        received.append((self.path, {k.lower(): v for k, v in self.headers.items()}))
        if self.path.startswith("/drop"):
            # No answer at all: the request fails, as one to a function that
            # resets the connection does.
            self.close_connection = True
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")  # and no security header
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
        self.wfile.write(PAGE)

    def log_message(self, *args: object) -> None:
        pass


site = http.server.ThreadingHTTPServer((address, 0), Site)
site_port = site.server_address[1]
threading.Thread(target=site.serve_forever, daemon=True).start()
site_url = f"http://{host}:{site_port}"
site_ctx = EgressContext(
    allowed_hosts=frozenset({host}),
    allowed_ports=frozenset({site_port}),
    window_start=now - timedelta(hours=1),
    window_end=now + timedelta(hours=1),
    allow_private_ips=True,  # the container's own address
    # A lab listener on the installation's own network, which a scan of a
    # client's target is refused (RS_SCAN_DENIED_NETWORKS, "auto").
    practice=True,
)
with ProxyThread(site_ctx) as proxy:
    scoped = engines.ENGINES[ScanEngine.ZAP].run(
        site_url,
        proxy.proxy_url,
        timeout=LIMIT,
        rate_limit=RATE,
        user_agent="RiftScope-CI/1.0",
        # The failing address first: what comes after it must still be read.
        urls=[f"{site_url}/drop", f"{site_url}/ok"],
        auth_headers={HEADER: HEADER_VALUE},
    )
    scoped_denials = list(proxy.denials)
# What the scoped run asked for. The active run below asks for more of the
# same site, and is given no session: its requests are not this run's.
scoped_received = list(received)

# ── An active scan of what it is handed ──────────────────────────────────────

ACTIVE_LIMIT = 420  # seconds: four minutes of attack, and the report
attack_ctx = EgressContext(
    allowed_hosts=frozenset({host}),
    allowed_ports=frozenset({site_port}),
    window_start=now - timedelta(hours=1),
    window_end=now + timedelta(hours=1),
    allow_private_ips=True,
    # A lab listener on the installation's own network, which a scan of a
    # client's target is refused (RS_SCAN_DENIED_NETWORKS, "auto").
    practice=True,
    allow_destructive=True,  # both keys: an attack sends POSTs
)
handed = zap.Active(
    (
        zap.Seed("GET", f"{site_url}/echo?q=hello"),
        zap.Seed("POST", f"{site_url}/form", "name=hello"),
    )
)
methods.clear()
with ProxyThread(attack_ctx) as proxy:
    attacked = engines.ENGINES[ScanEngine.ZAP].run(
        site_url,
        proxy.proxy_url,
        timeout=ACTIVE_LIMIT,
        rate_limit=30,
        user_agent="RiftScope-CI/1.0",
        allow_unsafe_methods=True,
        active=handed,
    )
    attack_denials = list(proxy.denials)
site.shutdown()

print(f"active run: detail {attacked.detail!r}; incomplete {attacked.incomplete!r}")
print(f"  requests the server saw: {len(methods)}")
for f in attacked.findings:
    print(f"active finding: [{f.severity.value}] {f.title} — {f.endpoint} [{f.param}] ({f.cwe})")
if "exited with code" in attacked.detail or attacked.incomplete:
    problems.append(
        f"ZAP did not run the active plan to its end: {attacked.detail!r} {attacked.incomplete!r}"
    )
if attacked.timed_out:
    problems.append("the active run was stopped at its time limit")
vetted = len(zap_rules.enabled())
if f"with {vetted} vetted rule(s)" not in attacked.detail:
    problems.append(f"the active run does not say what it ran: {attacked.detail!r}")
if not any(
    f.endpoint == "/echo" and f.param == "q" and f.cwe == "CWE-79" for f in attacked.findings
):
    problems.append(
        "the parameter that is written back unescaped was not reported as cross-site "
        "scripting under its own name: the vetted rules did not run, or not on what was handed"
    )
if not any(f.proof for f in attacked.findings if f.cwe == "CWE-79"):
    problems.append(
        "the reflected parameter's finding carries no request and answer: ZAP's report "
        f"template ({zap.REPORT_TEMPLATE}) does not hold them as zap._proof reads them"
    )
if sum(1 for m, p in methods if (m, p) == ("POST", "/form")) < 2:
    problems.append("the form was not attacked: it was sent once, or not at all")
if any(p == "/only-linked" for _m, p in methods):
    problems.append("a page that was only linked was asked for: something spidered")
unsent = sorted({m for m, _p in methods} & {"DELETE", "PUT", "TRACE"})
if unsent:
    problems.append(f"a method no vetted rule sends arrived: {unsent}")
if attack_denials:
    problems.append(f"the active run asked for something out of scope: {attack_denials[:5]}")

print(f"scoped run: detail {scoped.detail!r}; incomplete {scoped.incomplete!r}")
for path, headers in scoped_received:
    print(f"  the server saw GET {path}  {HEADER}={headers.get(HEADER.lower())!r}")
for f in scoped.findings:
    print(f"scoped finding: [{f.severity.value}] {f.title} — {f.endpoint} ({f.cwe})")

if scoped.timed_out:
    problems.append("the scoped run was stopped at its time limit")
if not scoped.findings:
    problems.append(
        "one failing request cost the scoped run its report: nothing was read of the "
        f"addresses that answered ({scoped.detail})"
    )
if not any(path.startswith("/ok") for path, _ in scoped_received):
    problems.append("the address after the failing one was not requested")
if not scoped.incomplete and "exited with code 1" not in scoped.detail:
    problems.append(
        f"a request failed and the run reads as a whole one: {scoped.detail!r} — ZAP "
        "neither exited with 1 nor said so in a way zap.requests_failed reads"
    )
if scoped.incomplete and not scoped.incomplete.startswith("1 of 3 "):
    problems.append(
        f"one request failed and the run counts another number: {scoped.incomplete!r} — "
        "ZAP says a failure more than once, or in words zap.requests_failed does not read"
    )
for path, headers in scoped_received:
    if headers.get(HEADER.lower()) != HEADER_VALUE:
        problems.append(
            f"GET {path} came without the session header ({headers.get(HEADER.lower())!r}): "
            "the replacer rule's url pattern does not match the target's own origin"
        )
if scoped_denials:
    problems.append(f"the scoped run asked for something out of scope: {scoped_denials[:5]}")

# The hold (app/scanning/engine_hold.py): where this host allows it, each of
# the three runs above was started in a network whose only way out was the
# scope proxy, and still did everything checked above.
hold = engine_hold.facts()
confined = [r.confined for r in (result, scoped, attacked)]
print(f"hold: {hold}; the runs were confined: {confined}")
if hold["works"] and not all(confined):
    problems.append("the host allows the hold and a run was started outside it")
elif not hold["works"]:
    print(f"note: this host does not allow the hold ({hold['why']}); ZAP ran as before")

for problem in dict.fromkeys(problems):
    print(f"FAILED: {problem}", file=sys.stderr)
sys.exit(1 if problems else 0)
