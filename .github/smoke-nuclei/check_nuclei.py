"""Run Nuclei the way a scan does, and say whether it worked.

    docker compose exec -T worker python - < check_nuclei.py

Run inside the worker container, as the image's service user, against a small
web server this script starts in the same container, through a scope proxy
that allows that server and nothing else. The API tests put a program in
Nuclei's place; this is the real one, started by RiftScope's own
``NucleiEngine.run``. Exits non-zero unless:

  - Nuclei is installed, accepted every option it was given and ran to the end;
  - its stats lines arrived, and say it loaded every template it was handed;
  - a GET template matched and was filed, at every address in the targets file;
  - the templates the screen holds back were not run: one that also speaks
    tcp, one that sends a POST, one whose raw request shows a GET to a reader
    that takes a carriage return for a line break and is a POST to Nuclei,
    one that asks for pipelined requests (Nuclei sends those past its proxy),
    one written to a path the target excludes, one marked intrusive (the run
    carries no destructive authorization), one that reads a payload file,
    one below the scan's severity, one without an author and a second one
    with the id of the first — the server saw no request of theirs;
  - the header given in a file arrived with every request, and the User-Agent
    was the plan's;
  - every request came through the scope proxy, which refused none;
  - run as a retest of one finding runs it (``raw``), it printed the request
    and the response with a match, and a result with what the target answered
    for a template that did not match.
"""

import http.server
import logging
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from datetime import UTC, datetime, timedelta

from app.enums import ScanEngine, Severity
from app.scanning import engine_hold, engines
from app.scanning.policy import EgressContext
from app.scanning.proxy_thread import ProxyThread

USER_AGENT = "RiftScope-CI/1.0 (smoke test, authorized)"
HEADER = "X-RiftScope-Smoke"
HEADER_VALUE = "given in a file, with a comma"
MARKER = "riftscope-smoke-marker"
LIMIT = 180  # seconds

logging.basicConfig(level=logging.INFO, stream=sys.stderr)

engine = engines.ENGINES[ScanEngine.NUCLEI]
if not engine.is_available():
    print("FAILED: Nuclei is not installed in this image", file=sys.stderr)
    sys.exit(1)

# The container's own name and address rather than 127.0.0.1, so that nothing
# rests on how Nuclei treats a proxy for a loopback target.
host = socket.gethostname()
try:
    address = socket.gethostbyname(host)
except OSError:
    address = "127.0.0.1"
if address.startswith("127."):
    host = address = "127.0.0.1"

received: list[tuple[str, str, dict[str, str]]] = []  # (method, path, headers)


class Target(http.server.BaseHTTPRequestHandler):
    def _any(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        received.append((self.command, self.path, {k.lower(): v for k, v in self.headers.items()}))
        found = self.command == "GET" and self.path.endswith("/smoke-get")
        body = (MARKER if found else "not here").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_HEAD = do_OPTIONS = do_POST = do_PUT = do_PATCH = do_DELETE = _any

    def log_message(self, *args: object) -> None:
        pass


server = http.server.ThreadingHTTPServer((address, 0), Target)
port = server.server_address[1]
threading.Thread(target=server.serve_forever, daemon=True).start()
target = f"http://{host}:{port}"


def template(name: str, severity: str, body: str) -> str:
    return (
        f"id: {name}\n\ninfo:\n  name: Smoke test {name}\n  author: riftscope\n"
        f"  severity: {severity}\n  description: Part of RiftScope's CI smoke test.\n\n{body}"
    )


GET = (
    'http:\n  - method: GET\n    path:\n      - "{{BaseURL}}/smoke-get"\n'
    "    matchers:\n      - type: word\n        part: body\n        words:\n"
    f'          - "{MARKER}"\n'
)
LIBRARY = {
    # Runs, and matches.
    "get.yaml": template("smoke-get", "low", GET),
    # The same request with another matcher: Nuclei sends it once for both
    # (it clusters them), and must still count two templates.
    "get-twin.yaml": template(
        "smoke-get-twin",
        "medium",
        'http:\n  - method: GET\n    path:\n      - "{{BaseURL}}/smoke-get"\n'
        "    matchers:\n      - type: status\n        status:\n          - 200\n",
    ),
    # Held back: Nuclei would class it as HTTP and run its tcp block as well,
    # from its own socket, past the scope proxy.
    "mixed.yaml": template(
        "smoke-mixed",
        "low",
        'http:\n  - method: GET\n    path:\n      - "{{BaseURL}}/smoke-mixed"\n'
        "    matchers:\n      - type: status\n        status:\n          - 404\n"
        f'tcp:\n  - host:\n      - "{host}:{port}"\n    inputs:\n      - data: "smoke-tcp\\r\\n"\n',
    ),
    # Held back: this scan is not authorized for anything but GET/HEAD/OPTIONS.
    "post.yaml": template(
        "smoke-post",
        "high",
        'http:\n  - method: POST\n    path:\n      - "{{BaseURL}}/smoke-post"\n'
        '    body: "username=admin&password=admin"\n'
        "    matchers:\n      - type: status\n        status:\n          - 404\n",
    ),
    # Held back: Nuclei reads a raw request line by line at line feeds, so
    # its first line here is an annotation ("@x\rGET …") and the request is
    # the POST. Run, the server receives that POST (seen with 3.11.1).
    "cr.yaml": template(
        "smoke-cr",
        "high",
        'http:\n  - raw:\n      - "@x\\rGET /smoke-cr HTTP/1.1\\nPOST /smoke-cr HTTP/1.1\\n'
        'Host: {{Hostname}}\\n\\n"\n'
        "    matchers:\n      - type: status\n        status:\n          - 404\n",
    ),
    # Held back: Nuclei opens the connections of a pipelined request itself.
    # Run, the server receives the request and the proxy is never asked
    # (seen with 3.11.1).
    "pipeline.yaml": template(
        "smoke-pipeline",
        "low",
        'http:\n  - method: GET\n    path:\n      - "{{BaseURL}}/smoke-pipeline"\n'
        "    pipeline: true\n"
        "    matchers:\n      - type: status\n        status:\n          - 404\n",
    ),
    # Held back: the target's settings exclude the path. Over HTTPS the proxy
    # could not see it.
    "excluded.yaml": template(
        "smoke-excluded",
        "low",
        'http:\n  - method: GET\n    path:\n      - "{{BaseURL}}/Smoke-Excluded/page"\n'
        "    matchers:\n      - type: status\n        status:\n          - 404\n",
    ),
    # Held back: the file it reads is not handed to Nuclei with it.
    "payload.yaml": template(
        "smoke-payload",
        "low",
        'http:\n  - method: GET\n    path:\n      - "{{BaseURL}}/smoke-payload/{{word}}"\n'
        "    payloads:\n      word: words.txt\n"
        "    matchers:\n      - type: status\n        status:\n          - 404\n",
    ),
    # Held back: its author marked it intrusive, and this scan does not carry
    # the destructive authorization. (Nuclei is told the same with -etags.)
    "intrusive.yaml": template(
        "smoke-intrusive",
        "high",
        'http:\n  - method: GET\n    path:\n      - "{{BaseURL}}/smoke-intrusive"\n'
        "    matchers:\n      - type: status\n        status:\n          - 404\n",
    ).replace("  severity: high\n", "  severity: high\n  tags: smoke,intrusive\n"),
    # Left out: below the severity this scan reports.
    "info.yaml": template(
        "smoke-info",
        "info",
        'http:\n  - method: GET\n    path:\n      - "{{BaseURL}}/smoke-info"\n'
        "    matchers:\n      - type: status\n        status:\n          - 404\n",
    ),
    # Left out: a second template with the id of the first. Nuclei loads one
    # for an id; handed both, it would count one template fewer than it got.
    "zz-get-again.yaml": template(
        "smoke-get",
        "low",
        'http:\n  - method: GET\n    path:\n      - "{{BaseURL}}/smoke-again"\n'
        "    matchers:\n      - type: status\n        status:\n          - 404\n",
    ),
    # Held back: Nuclei does not load a template without an author.
    "no-author.yaml": template(
        "smoke-no-author",
        "low",
        'http:\n  - method: GET\n    path:\n      - "{{BaseURL}}/smoke-no-author"\n'
        "    matchers:\n      - type: status\n        status:\n          - 404\n",
    ).replace("  author: riftscope\n", ""),
    "words.txt": "one\ntwo\n",
}

now = datetime.now(UTC)
ctx = EgressContext(
    allowed_hosts=frozenset({host}),
    allowed_ports=frozenset({port}),
    window_start=now - timedelta(hours=1),
    window_end=now + timedelta(hours=1),
    allow_private_ips=True,  # the container's own address
    # A lab listener on the installation's own network, which a scan of a
    # client's target is refused (RS_SCAN_DENIED_NETWORKS, "auto").
    practice=True,
)

proxied: list[tuple[str, int]] = []  # every connection the proxy was asked for
started = time.monotonic()
with tempfile.TemporaryDirectory(prefix="smoke-nuclei-") as library:
    for name, text in LIBRARY.items():
        with open(os.path.join(library, name), "w", encoding="utf-8") as fh:
            fh.write(text)
    with ProxyThread(ctx) as proxy:
        check = proxy._check

        def noted(asked_host: str, asked_port: int):
            proxied.append((asked_host, asked_port))
            return check(asked_host, asked_port)

        proxy._check = noted  # type: ignore[method-assign]
        result = engine.run(
            target,
            proxy.proxy_url,
            templates_dir=library,
            timeout=LIMIT,
            rate_limit=10,
            # A second address, so that the targets file is read as a list.
            urls=[f"{target}/also"],
            excluded_paths=("/smoke-excluded",),
            auth_headers={HEADER: HEADER_VALUE},
            user_agent=USER_AGENT,
            request_timeout=5,
            severity_floor=Severity.LOW,
        )
        denials = list(proxy.denials)

    # A retest of one finding (app/scanning/nuclei_retest.py): a library of one
    # template, run with ``raw``. Nuclei must then print the request and the
    # response with a match, and a result for a template that did not match
    # too, with what the target answered — that is how a retest tells "gone"
    # from "the target was not answering".
    seen_before = len(received)
    retests: dict[str, engines.EngineResult] = {}
    for name, text in (
        ("get", LIBRARY["get.yaml"]),
        ("miss", template("smoke-miss", "low", GET.replace("/smoke-get", "/smoke-miss"))),
    ):
        with tempfile.TemporaryDirectory(prefix="smoke-nuclei-one-") as one:
            with open(os.path.join(one, "template.yaml"), "w", encoding="utf-8") as fh:
                fh.write(text)
            with ProxyThread(ctx) as proxy:
                retests[name] = engine.run(
                    target,
                    proxy.proxy_url,
                    templates_dir=one,
                    timeout=LIMIT,
                    rate_limit=10,
                    auth_headers={HEADER: HEADER_VALUE},
                    user_agent=USER_AGENT,
                    request_timeout=5,
                    raw=True,
                )
                denials += list(proxy.denials)
    # Kept apart: what follows about ``received`` is about the scan's run.
    retest_requests = received[seen_before:]
    del received[seen_before:]
server.shutdown()

print(f"took {time.monotonic() - started:.0f} s; detail: {result.detail!r}")
print(f"requests: {result.requests}; errors: {result.errors}; handed: {result.templates}")
print(f"held back: {result.held_back!r} {result.held_back_templates}")
print(f"incomplete: {result.incomplete!r}")
for method, path, headers in received:
    print(f"  the server saw {method} {path}  UA={headers.get('user-agent')!r}")
for f in result.findings:
    print(f"finding: [{f.severity.value}] {f.title} — {f.endpoint} ({f.param}) {f.evidence!r}")

problems: list[str] = []
if not result.available:
    problems.append(f"Nuclei did not run: {result.detail}")
if result.timed_out:
    problems.append("Nuclei was stopped at its time limit")
if any(m in result.detail for m in ("exited with code", "failed to start", "not run")):
    problems.append(f"Nuclei refused an option or broke off: {result.detail}")
if not result.requests:
    problems.append(
        "no stats line arrived (or it counted no request): a run this short would have no "
        "request and template counts in its coverage"
    )
if result.templates != 2:
    problems.append(f"{result.templates} templates were handed to Nuclei, not the 2 that may run")
if result.incomplete:
    # Among others: "Nuclei loaded 1 of the 2 templates it was handed".
    problems.append(f"the run reads as incomplete: {result.incomplete}")
held_back = (
    "smoke-cr",
    "smoke-excluded",
    "smoke-intrusive",
    "smoke-mixed",
    "smoke-no-author",
    "smoke-payload",
    "smoke-pipeline",
    "smoke-post",
)
if result.held_back_templates != held_back:
    problems.append(f"held back: {result.held_back_templates}")
filed = {(f.param.split(":", 1)[0], f.endpoint) for f in result.findings}
for wanted in (("smoke-get", "/smoke-get"), ("smoke-get", "/also/smoke-get")):
    if wanted not in filed:
        problems.append(f"no finding of {wanted[0]} at {wanted[1]}: {sorted(filed)}")
if ("smoke-get-twin", "/smoke-get") not in filed:
    problems.append(f"the second template of a clustered pair filed nothing: {sorted(filed)}")
for method, path, headers in received:
    if method not in ("GET", "HEAD", "OPTIONS"):
        problems.append(f"the server received a {method} {path}")
    if any(
        part in path
        for part in (
            "smoke-mixed",
            "smoke-post",
            "smoke-cr",
            "smoke-pipeline",
            "smoke-excluded",
            "smoke-intrusive",
            "smoke-payload",
            "smoke-info",
            "smoke-again",
            "smoke-no-author",
        )
    ):
        problems.append(f"a template that was not to run asked for {path}")
    if headers.get(HEADER.lower()) != HEADER_VALUE:
        problems.append(
            f"{method} {path} came without the header given in a file "
            f"({HEADER}: {headers.get(HEADER.lower())!r})"
        )
    if headers.get("user-agent") != USER_AGENT:
        problems.append(f"{method} {path} came as {headers.get('user-agent')!r}")
if not received:
    problems.append("the server received nothing")
if len(proxied) < len(received):
    problems.append(
        f"the server received {len(received)} request(s) and the scope proxy was asked for "
        f"{len(proxied)}: Nuclei sent some around it"
    )
if denials:
    problems.append(f"Nuclei asked for something out of scope: {denials[:5]}")

# The retest runs.
for name, again in retests.items():
    print(f"retest {name}: detail {again.detail!r}; incomplete {again.incomplete!r}")
    for e in again.exchanges:
        print(
            f"  exchange: matched={e.matched} status={e.status} at={e.matched_at!r} "
            f"request={e.request[:40]!r} response={e.response[:30]!r}"
        )
    if again.timed_out or again.incomplete or "exited with code" in again.detail:
        problems.append(f"the retest run '{name}' did not go through: {again.detail}")
hit, miss = retests["get"], retests["miss"]
if [f.endpoint for f in hit.findings] != ["/smoke-get"]:
    problems.append(f"the retest of a template that matches filed {hit.findings}")
if [(e.matched, e.status, e.matched_at) for e in hit.exchanges] != [
    (True, 200, f"{target}/smoke-get")
]:
    problems.append(f"a match did not come with its one exchange: {hit.exchanges}")
elif not hit.exchanges[0].request.startswith("GET /smoke-get HTTP/1.1") or (
    MARKER not in hit.exchanges[0].response
):
    problems.append("a match came without the request and the response")
if miss.findings:
    problems.append(f"a template that did not match was filed as a finding: {miss.findings}")
if [(e.matched, e.status, e.matched_at) for e in miss.exchanges] != [(False, 404, "")]:
    problems.append(
        "a template that did not match was not reported with what the target answered "
        f"(-matcher-status): {miss.exchanges}"
    )
if sorted(path for _method, path, _headers in retest_requests) != ["/smoke-get", "/smoke-miss"]:
    problems.append(f"the retest runs asked for {[p for _m, p, _h in retest_requests]}")

# The hold (app/scanning/engine_hold.py). Where this host allows it, Nuclei was
# started in a network of its own; a template that speaks TCP by itself, which
# no HTTP proxy sees, then reaches a listener inside that network and nothing
# outside it. Nuclei is started here without the screen, and only in a cell.
TCP = (
    'tcp:\n  - host:\n      - "{{Hostname}}"\n    inputs:\n      - data: "smoke-tcp\\r\\n"\n'
    "    read-size: 16\n    matchers:\n      - type: word\n        words:\n"
    '          - "smoke"\n'
)
# Inside the cell: optionally a listener of the cell's own, then Nuclei, then
# whether that listener was reached.
INSIDE = """
import socket, subprocess, sys, threading
where, library, proxy = sys.argv[1], sys.argv[2], sys.argv[3]
reached = []
if where == "inside":
    own = socket.socket()
    own.bind(("127.0.0.1", 0))
    own.listen(8)
    where = "127.0.0.1:%d" % own.getsockname()[1]
    def answer():
        while True:
            conn, _ = own.accept()
            reached.append(1)
            conn.sendall(b"smoke-inside")
            conn.close()
    threading.Thread(target=answer, daemon=True).start()
done = subprocess.run(
    ["nuclei", "-u", where, "-t", library, "-jsonl", "-silent", "-disable-update-check",
     "-no-interactsh", "-proxy", proxy, "-timeout", "3", "-retries", "0"],
    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120,
)
print("reached" if reached else "not reached", "matched" if "smoke-tcp-alone" in done.stdout else "")
"""
hold = engine_hold.facts()
print(f"hold: {hold}; the scan's run was confined: {result.confined}")
if not hold["works"]:
    print(f"note: this host does not allow the hold ({hold['why']}); Nuclei ran as before")
else:
    if not result.confined or not all(r.confined for r in retests.values()):
        problems.append("the host allows the hold and a run was started outside it")
    outside_seen: list[str] = []
    outside = socket.socket()
    outside.bind((address, 0))
    outside.listen(8)

    def _outside() -> None:
        while True:
            try:
                conn, peer = outside.accept()
            except OSError:
                return
            outside_seen.append(str(peer))
            conn.close()

    threading.Thread(target=_outside, daemon=True).start()
    tcp_ctx = EgressContext(
        allowed_hosts=frozenset({host}),
        allowed_ports=frozenset({outside.getsockname()[1]}),
        window_start=now - timedelta(hours=1),
        window_end=now + timedelta(hours=1),
        allow_private_ips=True,
        practice=True,
    )
    with tempfile.TemporaryDirectory(prefix="smoke-hold-") as work:
        home, tmp, library = (os.path.join(work, d) for d in ("home", "tmp", "templates"))
        for directory in (home, tmp, library):
            os.mkdir(directory, 0o700)
        with open(os.path.join(library, "tcp.yaml"), "w", encoding="utf-8") as fh:
            fh.write(template("smoke-tcp-alone", "info", TCP))
        said = {}
        with ProxyThread(tcp_ctx) as proxy:
            for where in ("inside", f"{host}:{outside.getsockname()[1]}"):
                done = subprocess.run(
                    engine_hold.cell_command(
                        [sys.executable, "-I", "-c", INSIDE, where, library, proxy.proxy_url],
                        ("127.0.0.1", proxy.port),
                    ),
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=LIMIT,
                    env=engines.child_environment(home, tmp),
                    cwd=work,
                    check=False,
                )
                said[where] = done.stdout.strip()
                print(f"hold, tcp template at {where}: {said[where]!r} {done.stderr[-200:]!r}")
            asked = proxy.allowed + proxy.denied
    if said.get("inside") != "reached matched":
        problems.append(
            "the tcp template did not reach a listener inside the cell: the check "
            f"that follows shows nothing ({said.get('inside')!r})"
        )
    if outside_seen:
        problems.append(f"a tcp template in the cell reached a listener outside it: {outside_seen}")
    if asked:
        problems.append(f"the tcp template went through the scope proxy ({asked} asked for)")
    outside.close()

for problem in dict.fromkeys(problems):
    print(f"FAILED: {problem}", file=sys.stderr)
sys.exit(1 if problems else 0)
