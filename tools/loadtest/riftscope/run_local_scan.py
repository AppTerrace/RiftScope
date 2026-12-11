#!/usr/bin/env python3
"""Plan + approve N real scans against a stub HTTP server on 127.0.0.1.

    cd /home/user/RiftScope/api && . /home/user/loadtest/rs.env && \
      .venv/bin/python /home/user/loadtest/riftscope/run_local_scan.py --scans 4 --start-worker

What it does (all through the HTTP API, as the seeded admin):
  1. starts a small deliberately-weak web app on 127.0.0.1:<port> (this process);
  2. creates an organization + project whose RoE "authorizes" private addresses
     (PATCH allow_private_ips=true — the documented per-project switch that lifts
     the loopback/private egress block), uploads an RoE, activates the project;
  3. adds N targets http://127.0.0.1:<port>/t<i>, proves ownership with the
     well-known challenge file (served by the stub), marks them ready;
  4. plans one scan per target and approves it.
The API runs with RS_SCAN_WORKER=external, so approved scans wait in the queue
until a worker claims them: pass --start-worker to run `python -m app.worker`
from here for the duration (otherwise start one yourself). At most
max_concurrent_scans (default 2, Scan configuration) run at once, one per target. The stub must stay up
while the scans run, so this script waits for them unless --no-wait is given.

Nothing but 127.0.0.1 is contacted: the scanner also tries ports 80 and 443 of
the same host (its http/https transport check), which are loopback too.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import uuid
from datetime import UTC, datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402


def must(r, *ok):
    if r.status_code not in (ok or (200, 201)):
        raise SystemExit(f"{r.request.method} {r.request.url.path} -> {r.status_code} {r.text[:400]}")
    return r.json() if r.content else None


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--scans", type=int, default=2, help="how many targets/scans (default 2)")
    ap.add_argument("--profile", default="full", choices=["quick", "full"])
    ap.add_argument("--intensity", default="active", choices=["passive", "active", "thorough"])
    ap.add_argument("--rate", type=float, default=None, help="requests/second per scan (0.1-50)")
    ap.add_argument("--crawl", action="store_true")
    ap.add_argument("--port", type=int, default=0, help="stub port (default: any free port)")
    ap.add_argument("--start-worker", action="store_true", help="run `python -m app.worker` here")
    ap.add_argument("--no-wait", action="store_true", help="do not wait for the scans to finish")
    ap.add_argument("--timeout", type=float, default=900.0, help="seconds to wait for the scans")
    ap.add_argument("--json", default="", help="write the resulting scan rows to this file")
    ap.add_argument("--cleanup", action="store_true",
                    help="delete the project (targets, scans, findings) once the scans ended")
    args = ap.parse_args()

    c = common.login_admin()
    common.ensure_enterprise(c)
    tag = uuid.uuid4().hex[:8]
    with common.Stub(args.port) as stub:
        now = datetime.now(UTC)
        org = must(c.post("/api/organizations", json={"name": f"Local scan org {tag}"}))
        project = must(
            c.post(
                "/api/projects",
                json={
                    "organization_id": org["id"],
                    "name": f"Local scan project {tag}",
                    "window_start": (now - timedelta(hours=1)).isoformat(),
                    "window_end": (now + timedelta(days=30)).isoformat(),
                },
            )
        )
        pid = project["id"]
        must(
            c.patch(
                f"/api/projects/{pid}",
                json={
                    "allow_private_ips": True,  # lifts the loopback/private egress block
                    "roe_signed_by": "Load Test, CISO",
                    "roe_signed_on": now.date().isoformat(),
                },
            )
        )
        must(
            c.put(
                f"/api/projects/{pid}/roe",
                files={"file": ("roe.pdf", b"%PDF-1.4\n% loadtest RoE\n%%EOF\n", "application/pdf")},
            )
        )
        must(c.post(f"/api/projects/{pid}/activate"))

        scans = []
        for i in range(args.scans):
            t = must(
                c.post(
                    f"/api/projects/{pid}/targets",
                    json={"type": "web_app", "label": f"stub {i}", "base_url": f"{stub.url}/t{i}"},
                )
            )
            # Added to an active project: in scope once its authorization says so.
            must(
                c.post(
                    f"/api/projects/{pid}/authorization",
                    files={"file": ("roe.pdf", b"%PDF-1.4\n% loadtest RoE\n%%EOF\n", "application/pdf")},
                    data={"terms": json.dumps({"note": f"Load test target {i} is in scope."})},
                )
            )
            v = must(c.get(f"/api/targets/{t['id']}/verification"))
            stub.state.tokens.add(v["token"])
            must(c.post(f"/api/targets/{t['id']}/verify/well-known"))
            must(c.post(f"/api/targets/{t['id']}/ready"))
            body = {"profile": args.profile, "intensity": args.intensity, "crawl": args.crawl}
            if args.rate:
                body["rate_per_second"] = args.rate
            scan = must(c.post(f"/api/targets/{t['id']}/scans", json=body))
            scan = must(c.post(f"/api/scans/{scan['id']}/approve", json={"note": "local load test"}))
            scans.append(scan)
            print(f"target {t['base_url']}  scan {scan['id']}  -> {scan['status']}", flush=True)

        worker = None
        if args.start_worker:
            common.bootstrap_app_env()
            env = {**os.environ, "RS_SCAN_WORKER_ID": f"loadtest-{tag}"}
            worker = subprocess.Popen(  # noqa: S603
                [sys.executable, "-m", "app.worker"], cwd=common.API_DIR, env=env
            )
            print(f"worker pid {worker.pid} started", flush=True)

        try:
            if not args.no_wait:
                deadline = time.time() + args.timeout
                terminal = {"completed", "rejected", "cancelled", "killed", "failed", "blocked"}
                while time.time() < deadline:
                    rows = [must(c.get(f"/api/scans/{s['id']}")) for s in scans]
                    states = [r["status"] for r in rows]
                    print(
                        time.strftime("%H:%M:%S"),
                        " ".join(f"{s}:{r['requests_made']}" for s, r in zip(states, rows)),
                        flush=True,
                    )
                    if all(s in terminal for s in states):
                        break
                    time.sleep(3)
                rows = [must(c.get(f"/api/scans/{s['id']}")) for s in scans]
                for r in rows:
                    print(
                        f"scan {r['id']} {r['status']} requests={r['requests_made']} "
                        f"blocked={r['requests_blocked']} findings={r['findings_total']} "
                        f"partial={r['partial_reason']!r} error={r['error']!r}"
                    )
                if args.json:
                    with open(args.json, "w", encoding="utf-8") as fh:
                        json.dump(rows, fh, indent=1)
                print(f"stub served {len(stub.state.hits)} requests")
        finally:
            if worker is not None:
                worker.terminate()
                try:
                    worker.wait(timeout=40)
                except subprocess.TimeoutExpired:
                    worker.kill()
        if args.cleanup and not args.no_wait:
            r = c.delete(f"/api/projects/{pid}")
            print(f"cleanup: DELETE /api/projects/{pid} -> {r.status_code} {r.text[:200]}")
        print(json.dumps({"organization_id": org["id"], "project_id": pid,
                          "scan_ids": [s["id"] for s in scans]}))


if __name__ == "__main__":
    main()
