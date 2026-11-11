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
"""

import logging
import sys
import time
from datetime import UTC, datetime, timedelta

from app.enums import ScanEngine
from app.scanning import engines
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

for problem in problems:
    print(f"FAILED: {problem}", file=sys.stderr)
sys.exit(1 if problems else 0)
