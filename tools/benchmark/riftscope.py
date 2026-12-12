"""A running RiftScope, asked over its API as its users ask it.

The benchmark does nothing a customer cannot: it signs in, uploads a Rules of
Engagement, verifies a target by letter with a second person approving it,
plans, approves and waits. Nothing of the gate is passed around.
"""

from __future__ import annotations

import json
import threading
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

# A scan that is over, however it ended.
ENDED = {"completed", "rejected", "cancelled", "killed", "failed", "blocked"}
REVIEWER_EMAIL = "benchmark-reviewer@riftscope.local"

ROE = b"""%PDF-1.4
% RiftScope benchmark: Rules of Engagement
% Scope: deliberately vulnerable applications started by tools/benchmark on this
% host, in containers the benchmark itself creates and removes. Destructive
% testing is authorized: nothing in them is kept.
%%EOF
"""


class Refused(RuntimeError):
    """The API answered a request the benchmark needs with a refusal."""


class Api:
    """One signed-in user of a RiftScope instance."""

    def __init__(self, base: str, email: str, password: str) -> None:
        self.base = base.rstrip("/")
        self.email = email
        # trust_env off: a proxy of the environment is not on the way to it.
        self.http = httpx.Client(
            base_url=self.base,
            headers={"X-RiftScope-CSRF": "1"},
            timeout=120.0,
            trust_env=False,
        )
        r = self.http.post("/api/auth/login", json={"email": email, "password": password})
        if r.status_code != 200:
            raise Refused(f"sign-in as {email}: {r.status_code} {r.text[:200]}")
        if r.json().get("must_change_password"):
            raise Refused(
                f"{email} must choose a password first: sign in once in a browser, "
                "change it, and give the new one here"
            )

    def call(self, method: str, path: str, *ok: int, **kw: Any) -> Any:
        r = self.http.request(method, path, **kw)
        if r.status_code not in (ok or (200, 201, 204)):
            raise Refused(f"{method} {path}: {r.status_code} {r.text[:400]}")
        return r.json() if r.content else None

    def get(self, path: str, **kw: Any) -> Any:
        return self.call("GET", path, **kw)

    def post(self, path: str, *ok: int, **kw: Any) -> Any:
        return self.call("POST", path, *ok, **kw)

    def put(self, path: str, **kw: Any) -> Any:
        return self.call("PUT", path, **kw)

    def patch(self, path: str, **kw: Any) -> Any:
        return self.call("PATCH", path, **kw)


def choose_password(base: str, email: str, given: str, chosen: str) -> None:
    """Sign in with the password that was made for an account and choose its
    own, as RiftScope asks of every account before anything else
    (api/app/routers/auth.py, ``change_password``). An account that already
    signs in with ``chosen`` is left as it is."""
    with httpx.Client(
        base_url=base.rstrip("/"),
        headers={"X-RiftScope-CSRF": "1"},
        timeout=60.0,
        trust_env=False,
    ) as http:
        r = http.post("/api/auth/login", json={"email": email, "password": chosen})
        if r.status_code == 200 and not r.json().get("must_change_password"):
            return
        r = http.post("/api/auth/login", json={"email": email, "password": given})
        if r.status_code != 200:
            raise Refused(f"first sign-in as {email}: {r.status_code} {r.text[:200]}")
        r = http.post(
            "/api/auth/password", json={"current_password": given, "new_password": chosen}
        )
        if r.status_code != 204:
            raise Refused(f"choosing a password for {email}: {r.status_code} {r.text[:200]}")


def reviewer(admin: Api, password: str) -> Api:
    """A second person, who approves what the first uploaded: the letter that
    verifies a target is not approved by whoever sent it. The administrator
    makes the account with a password of the administrator's; the reviewer
    signs in with it once and chooses their own."""
    given = f"{password}-given"
    r = admin.http.post(
        "/api/users",
        json={
            "email": REVIEWER_EMAIL,
            "name": "Benchmark reviewer",
            "role": "Lead",
            "password": given,
        },
    )
    if r.status_code not in (201, 409):
        raise Refused(f"creating the reviewer: {r.status_code} {r.text[:200]}")
    choose_password(admin.base, REVIEWER_EMAIL, given, password)
    return Api(admin.base, REVIEWER_EMAIL, password)


def project(
    admin: Api, name: str, *, destructive: bool = True, model_requests: bool = False
) -> dict[str, Any]:
    """An active project whose Rules of Engagement cover the benchmark's own
    containers: private addresses, and — unless ``destructive`` is off, for a
    read-only run — destructive testing, the project's key of the two. With
    ``model_requests``, they also let a model write requests.

    Everything the document permits is switched on while the project is a
    draft: activation records it as version 1 of the project's authorization,
    and an active project is held inside that record."""
    now = datetime.now(UTC)
    org = admin.post("/api/organizations", json={"name": name})
    made = admin.post(
        "/api/projects",
        json={
            "organization_id": org["id"],
            "name": name,
            "window_start": (now - timedelta(hours=1)).isoformat(),
            "window_end": (now + timedelta(days=2)).isoformat(),
        },
    )
    pid = made["id"]
    admin.patch(
        f"/api/projects/{pid}",
        json={
            "allow_private_ips": True,
            "allow_model_requests": model_requests,
            "roe_signed_by": "RiftScope benchmark",
            "roe_signed_on": now.date().isoformat(),
        },
    )
    admin.put(
        f"/api/projects/{pid}/roe",
        files={"file": ("benchmark-roe.pdf", ROE, "application/pdf")},
    )
    if destructive:
        admin.post(f"/api/projects/{pid}/destructive-authorization")
    admin.post(
        f"/api/projects/{pid}/activate",
        json={"emergency_contact": "Whoever runs the benchmark, at this terminal"},
    )
    return made


_RECORD = threading.Lock()  # one amendment of a project at a time


def amend(admin: Api, project_id: str, note: str, **terms: Any) -> dict[str, Any]:
    """The next version of the project's authorization, with the benchmark's
    own document as the written permission. Without ``target_ids`` it puts
    every target the project has in scope."""
    with _RECORD:
        return admin.post(
            f"/api/projects/{project_id}/authorization",
            files={"file": ("benchmark-roe.pdf", ROE, "application/pdf")},
            data={"terms": json.dumps({"note": note, **terms})},
        )


_REVIEW = threading.Lock()  # the second person does one thing at a time


def target(
    admin: Api, second: Api, project_id: str, kind: str, label: str, url: str
) -> dict[str, Any]:
    """A target, verified by a letter the second person approves, and ready."""
    made = admin.post(
        f"/api/projects/{project_id}/targets",
        json={"type": kind, "label": label, "base_url": url},
    )
    tid = made["id"]
    # Added to an active project: it is in scope once the authorization says so.
    amend(admin, project_id, f"The benchmark's target {label} is in scope.")
    admin.put(
        f"/api/targets/{tid}/verify/letter",
        files={"file": ("benchmark-letter.pdf", ROE, "application/pdf")},
    )
    with _REVIEW:
        second.post(f"/api/targets/{tid}/verify/letter/approve")
    return admin.post(f"/api/targets/{tid}/ready")


def wait(
    api: Api, scan_id: str, limit: float, say: Any = None, *, max_requests: int = 0
) -> dict[str, Any]:
    """The scan once it is over. A scan still running at the limit — or,
    where ``max_requests`` is given, past that many requests — is stopped,
    and what it found by then is what it found. (A running scan's own count
    is written when it ends: the requests it has sent so far are counted in
    its request log.)"""
    deadline = time.monotonic() + limit
    last = ""
    stopped = False
    logged = after = 0
    while True:
        scan = api.get(f"/api/scans/{scan_id}")
        if scan["status"] in ENDED:
            return scan
        if max_requests > 0:
            rows = api.get(f"/api/scans/{scan_id}/requests", params={"after": after, "limit": 2000})
            if rows:
                after = int(rows[-1]["seq"])
                logged += sum(1 for r in rows if r.get("allowed", True))
        sent = max(int(scan.get("requests_made") or 0), logged)
        line = f"{scan['status']} {sent} requests"
        if say is not None and line != last:
            say(line)
            last = line
        spent = max_requests > 0 and sent >= max_requests
        if time.monotonic() > deadline or (spent and not stopped):
            api.http.post(f"/api/scans/{scan_id}/stop")
            deadline = time.monotonic() + 120
            if say is not None:
                say("past its request limit: stopped" if spent else "past its time limit: stopped")
            stopped = True
        time.sleep(4)


def pentest(
    admin: Api,
    target_id: str,
    *,
    rounds: int,
    limit: float,
    say: Any,
    deadline: float | None = None,
    max_requests: int = 0,
) -> dict[str, Any]:
    """A pentest of the target, round after round, each planned from the
    fixed list of families and approved, until nothing is left that the
    engine can do or the rounds run out — or, where they are given, the
    pentest's own limits: a moment (``time.monotonic``) and a number of
    requests over all its rounds. The pentest as it then stands."""
    doc = admin.post(f"/api/targets/{target_id}/pentests")
    spent = 0

    def reached() -> bool:
        late = deadline is not None and time.monotonic() >= deadline
        return late or bool(max_requests and spent >= max_requests)

    for number in range(1, rounds + 1):
        waiting = [r for r in doc["rounds"] if r["status"] == "awaiting_approval"]
        if not waiting or reached():
            break
        left = deadline - time.monotonic() if deadline is not None else limit
        scan_id = waiting[-1]["scan_id"]
        names = ", ".join(f["title"] for f in waiting[-1]["families"])
        say(f"round {number}: {names}")
        admin.post(f"/api/scans/{scan_id}/approve", json={"note": "benchmark"})
        ended = wait(
            admin,
            scan_id,
            min(limit, left),
            lambda line, n=number: say(f"round {n}: {line}"),
            max_requests=max_requests - spent if max_requests else 0,
        )
        spent += int(ended.get("requests_made") or 0)
        say(
            f"round {number}: {ended['status']}, {ended.get('requests_made', 0)} requests, "
            f"{ended.get('findings_total', 0)} findings"
            + (f" — {ended['partial_reason']}" if ended.get("partial_reason") else "")
        )
        approve_seen(admin, scan_id, lambda line, n=number: say(f"round {n}: {line}"))
        if reached():
            say("the pentest's limits are reached: no further round")
            break
        r = admin.http.post(f"/api/pentests/{doc['id']}/rounds", json={})
        if r.status_code == 422:  # nothing is left that the engine can do
            break
        if r.status_code not in (200, 201):
            say(f"no further round: {r.status_code} {r.text[:200]}")
            break
        doc = r.json()
    listed = admin.get(f"/api/targets/{target_id}/pentests")
    return listed[0] if listed else doc


def approve_seen(admin: Api, scan_id: str, say: Any) -> int:
    """What a tester does after a round of an application drawn in the
    browser: send the calls the scan's browser saw its scripts make to the
    Function Catalog, and approve them — here all of them, as the functions
    of an application's own description are. How many were approved."""
    r = admin.http.post(f"/api/scans/{scan_id}/seen-api/import")
    if r.status_code != 201:  # it saw none, or the catalog holds them all
        return 0
    spec = r.json()
    ids = [f["id"] for f in spec.get("functions") or ()]
    admin.post(f"/api/specs/{spec['id']}/approve", json={"approved_function_ids": ids})
    say(f"{len(ids)} call(s) the scan's browser saw approved as functions")
    return len(ids)


def findings(api: Api, target_id: str) -> list[dict[str, Any]]:
    """Every finding of the target, each as the API shows it in full."""
    rows = api.get(f"/api/targets/{target_id}/findings")
    return [api.get(f"/api/findings/{row['id']}") for row in rows]


if __name__ == "__main__":  # stack.sh: the administrator's first sign-in
    import sys

    if len(sys.argv) != 6 or sys.argv[1] != "choose-password":
        sys.exit("usage: riftscope.py choose-password BASE EMAIL GIVEN CHOSEN")
    choose_password(*sys.argv[2:6])
