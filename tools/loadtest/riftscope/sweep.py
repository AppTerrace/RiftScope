#!/usr/bin/env python3
"""Functional sweep: call every operation of the RiftScope OpenAPI document once.

    cd /home/user/RiftScope/api && . /home/user/loadtest/rs.env && \
      .venv/bin/python /home/user/loadtest/riftscope/sweep.py

Needs fixture.json (seed.py). Talks to http://127.0.0.1:8000 only, plus a stub
HTTP server this process starts on 127.0.0.1 (scan target / challenge file /
webhook sink). Read operations use the seeded fixture; everything that changes
or deletes something acts on throwaway objects made here ("SWEEP <tag>"), which
are removed again at the end, so the sweep can be run over and over.

Verdicts:  ok                the operation did its job (2xx, or the 3xx it is meant to give)
           expected-refusal  the app refused by design, for a reason recorded in the note
                             (an SSRF guard, something not configured, a call that would
                             have to leave this machine and was aimed so the app says no)
           FAIL              anything else; every 5xx is a FAIL unless the app documents it

Writes sweep_results.json next to this file and prints a table. Exit code 1 if
any operation FAILed or was not covered.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import sys
import tempfile
import time
import uuid
import zipfile
from datetime import UTC, date, datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

RESULTS_PATH = os.path.join(common.HERE, "sweep_results.json")
OK = (200, 201, 204)
PDF = b"%PDF-1.4\n% sweep document\n%%EOF\n"


class Sweep:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    def call(self, client, method: str, template: str, *, pp: dict | None = None,
             ok: tuple = OK, refusal: dict | None = None, note: str = "", role: str = "admin",
             **kw):
        """One request against an OpenAPI path template. ``refusal`` maps a status
        code to the reason that status is the app refusing by design."""
        path = template.format(**(pp or {}))
        t0 = time.perf_counter()
        status, body, resp = None, "", None
        try:
            resp = client.request(method, path, **kw)
            status = resp.status_code
            body = resp.text[:400] if resp.headers.get("content-type", "").startswith(
                ("application/json", "text/")) else f"<{len(resp.content)} bytes>"
        except Exception as e:  # a timeout or a dropped connection is a failure, recorded
            body = f"{type(e).__name__}: {e}"
        ms = round((time.perf_counter() - t0) * 1000, 1)
        if status in ok:
            verdict, why = "ok", note
        elif refusal and status in refusal:
            verdict = "expected-refusal"
            why = f"{refusal[status]} — app said: {_detail(body)}"
        else:
            verdict, why = "FAIL", f"{note + ': ' if note else ''}{body[:300]}"
        self.calls.append({"method": method.upper(), "path": template, "url": path,
                           "status": status, "ms": ms, "verdict": verdict, "note": why,
                           "role": role,
                           "bytes": len(resp.content) if resp is not None else 0,
                           "response": body[:300]})
        return resp

    def summary(self) -> dict[tuple[str, str], dict]:
        """One row per operation: FAIL if any call failed, else ok if any call
        succeeded, else expected-refusal."""
        rank = {"FAIL": 0, "ok": 1, "expected-refusal": 2}
        grouped: dict[tuple[str, str], list[dict]] = {}
        for c in self.calls:
            grouped.setdefault((c["method"], c["path"]), []).append(c)
        ops: dict[tuple[str, str], dict] = {}
        for key, calls in grouped.items():
            best = min(calls, key=lambda c: rank[c["verdict"]])
            ops[key] = {
                **best,
                "calls": len(calls),
                "also": [f"{c['status']} {c['verdict']}: {c['note'][:200]}" for c in calls
                         if c["verdict"] != best["verdict"]],
            }
        return ops


def _detail(body: str) -> str:
    try:
        d = json.loads(body).get("detail")
        return (d if isinstance(d, str) else json.dumps(d))[:220]
    except Exception:
        return body[:220]


def j(resp, default=None):
    try:
        return resp.json()
    except Exception:
        return default


# ── small valid files ────────────────────────────────────────────────────────


def build_apk(package: str, version: str = "1.0.0", code: int = 1) -> bytes:
    common.bootstrap_app_env()
    from tests import apk_builder as b  # the app's own test builder

    return b.apk(
        b.manifest(package=package, version_name=version, version_code=code,
                   application={"debuggable": True},
                   components=[b.launcher_activity(), b.el("service", name=".Sync", exported=True)]),
        files={"assets/config.json":
               b'{"api": "http://127.0.0.1/api/v1/users", "docs": "http://127.0.0.1/api/v1/orders"}'},
    )


def templates_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("http/cves/sweep-demo.yaml", "id: sweep-demo\ninfo:\n  name: sweep demo\n")
    return buf.getvalue()


def build_bundle() -> bytes:
    """A dev-signed v1 content bundle holding only a CWE/OWASP mapping (the one
    content kind nothing in the scanner reads), versioned by the clock so each
    run's bundle is newer than the last."""
    common.bootstrap_app_env()
    from app.offline import bundle, signing

    with open(common.DEV_KEY, "rb") as fh:
        signer = signing.LocalSigner.from_pem(fh.read())
    version = datetime.now(UTC).strftime("%Y.%m.%d.%H%M%S")
    with tempfile.TemporaryDirectory() as tmp:
        src = os.path.join(tmp, "cwe.json")
        with open(src, "w", encoding="utf-8") as fh:
            json.dump({"mappings": [{"cwe": "CWE-79", "owasp": "A03:2021"}]}, fh)
        out = os.path.join(tmp, "sweep.riftbundle")
        bundle.pack({"cwe_owasp": src}, version, signer, out,
                    created_at=date.today().isoformat())
        with open(out, "rb") as fh:
            return fh.read()


OPENAPI_SPEC = json.dumps({
    "openapi": "3.0.0", "info": {"title": "Sweep", "version": "1.0"},
    "paths": {
        "/orders/{orderId}": {"get": {"operationId": "getOrder", "summary": "Get an order",
                                      "parameters": [{"name": "orderId", "in": "path",
                                                      "required": True}]}},
        "/login": {"post": {"summary": "Authenticate with a password"}},
    },
})
MARKDOWN_SPEC = "# Sweep API\n\n## Accounts\nGET /api/users/{id} - fetch a user profile\nPOST /api/users - create a user (admin only)\n"


# ── direct database setup (only for things the API cannot be made to produce
#    without leaving this machine) ───────────────────────────────────────────


def db_setup(project_id: str, target_id: str, manual_finding_id: str, admin_id: str,
             stub_url: str) -> dict:
    """On the sweep's own throwaway project: (1) a scanner-shaped finding, so
    retest has an automated check to re-run against the stub; (2) a Jira
    connection pointing at the stub and an issue link, because the API refuses
    to save a loopback tracker URL. All of it goes when the project is deleted."""
    common.bootstrap_app_env()
    import hashlib

    from app import crypto
    from app.db import get_sessionmaker
    from app.models import Finding, FindingIssueLink, TrackerConnection

    out = {}
    with get_sessionmaker()() as db:
        f = Finding(
            id=uuid.uuid4(), project_id=uuid.UUID(project_id), target_id=uuid.UUID(target_id),
            fingerprint=hashlib.sha256(f"sweep|{uuid.uuid4()}".encode()).hexdigest(),
            title="Missing security header: x-frame-options",
            description="Sweep setup: shaped like a baseline finding.", severity="low",
            confidence="high", owasp_category="A05:2021", cwe="CWE-1021", endpoint="/t1",
            param="x-frame-options", evidence="header absent", engine="baseline", status="open",
            test_class="security_headers", is_manual=False,
            cvss4_proposed_vector="CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N",
            cvss4_score=2.3,
        )
        db.add(f)
        if not db.query(TrackerConnection).filter_by(project_id=uuid.UUID(project_id)).first():
            db.add(TrackerConnection(
                id=uuid.uuid4(), project_id=uuid.UUID(project_id), provider="jira",
                config={"base_url": stub_url, "project_key": "SWEEP", "email": "",
                        "issue_type": "Bug"},
                secret_enc=crypto.encrypt_json({"token": "sweep-not-a-real-token"}),
                created_by=uuid.UUID(admin_id)))
        db.add(FindingIssueLink(
            id=uuid.uuid4(), finding_id=uuid.UUID(manual_finding_id),
            project_id=uuid.UUID(project_id), provider="jira", external_key="SWEEP-1",
            url=f"{stub_url}/browse/SWEEP-1", state="open", created_by=uuid.UUID(admin_id)))
        db.commit()
        out["scanner_finding_id"] = str(f.id)
    return out


# ── the sweep ────────────────────────────────────────────────────────────────


def run(args) -> int:
    fx = common.load_fixture()
    tag = uuid.uuid4().hex[:8]
    name = f"SWEEP {tag}"
    S = Sweep()
    call = S.call

    spec = common.new_client().get("/api/openapi.json").json()
    operations = sorted((m.upper(), p) for p, ops in spec["paths"].items() for m in ops
                        if m in ("get", "post", "put", "patch", "delete"))

    # fixture ids for read operations
    fx_project = fx["projects"][0]
    fx_target = fx["by_project"][fx_project]["target_ids"][0]
    fx_scans = fx["by_target"][fx_target]["completed_scan_ids"]
    fx_finding = fx["by_target"][fx_target]["finding_ids"][0]
    fx_report = next(r for r in fx["reports"] if r["format"] == "csv")
    fx_doc = next(d["id"] for d in fx["documents"] if d["kind"] == "roe")
    fx_sched = fx["schedules"][0]
    fx_spec = fx["specs"][0]
    fx_lead = next(u for u in fx["users"] if u["role"] == "Lead")
    fx_tracker_project = (fx.get("tracker_projects") or [fx_project])[0]
    fx_issue_finding = (fx.get("findings_with_issue") or [None])[0]
    now = datetime.now(UTC)

    anon = common.new_client()
    admin = common.new_client(timeout=args.timeout)
    lead = common.login(fx_lead["email"], fx["base_password"])
    admin_email, admin_password = common.admin_credentials()

    with common.Stub() as stub:
        # ── health / auth ───────────────────────────────────────────────────
        call(anon, "GET", "/api/health")
        call(anon, "GET", "/api/auth/config")
        call(admin, "POST", "/api/auth/login", json={"email": admin_email,
                                                     "password": admin_password},
             note="argon2 verify")
        me = j(call(admin, "GET", "/api/auth/me"), {})
        admin_id = me.get("id")
        common.ensure_enterprise(admin)
        nf = {404: "SSO (OIDC) is not configured on this install; configuring it would need an "
                   "identity provider to redirect to"}
        call(anon, "GET", "/api/auth/oidc/login", ok=(302, 307), refusal=nf)
        call(anon, "GET", "/api/auth/oidc/callback", ok=(302, 307), refusal=nf)

        # ── users ───────────────────────────────────────────────────────────
        call(admin, "GET", "/api/users")
        call(admin, "GET", "/api/roles")
        call(admin, "GET", "/api/assignees")
        u_email = f"sweep-{tag}@{common.SEED_DOMAIN}"
        u = j(call(admin, "POST", "/api/users", json={
            "email": u_email, "name": name, "role": "Tester", "password": common.BASE_PASSWORD}), {})
        call(admin, "PATCH", "/api/users/{user_id}", pp={"user_id": u.get("id")},
             json={"name": name + " (renamed)", "role": "Lead"})
        tmp_user = common.new_client()
        call(tmp_user, "POST", "/api/auth/login", role="throwaway user",
             json={"email": u_email, "password": common.BASE_PASSWORD})
        call(tmp_user, "POST", "/api/auth/password", role="throwaway user", note="argon2 x2",
             json={"current_password": common.BASE_PASSWORD,
                   "new_password": common.BASE_PASSWORD + "-2"})
        call(tmp_user, "POST", "/api/auth/logout", role="throwaway user")

        # ── API tokens ──────────────────────────────────────────────────────
        call(admin, "GET", "/api/tokens")
        call(admin, "GET", "/api/tokens/all")
        tok = j(call(admin, "POST", "/api/tokens", json={
            "name": f"sweep {tag}", "expires_in_days": 1, "read_only": True}), {})
        if tok.get("token"):
            bearer = common.new_client()
            bearer.headers["Authorization"] = f"Bearer {tok['token']}"
            call(bearer, "GET", "/api/auth/me", role="api token", note="Bearer rs_… token")
        call(admin, "DELETE", "/api/tokens/{token_id}", pp={"token_id": tok.get("id")})

        # ── organizations / projects ────────────────────────────────────────
        call(admin, "GET", "/api/organizations")
        org = j(call(admin, "POST", "/api/organizations", json={"name": name, "notes": "sweep"}), {})
        call(admin, "PATCH", "/api/organizations/{org_id}", pp={"org_id": org.get("id")},
             json={"notes": "sweep (updated)"})
        call(admin, "GET", "/api/projects")
        call(admin, "GET", "/api/projects/{project_id}", pp={"project_id": fx_project})

        def new_project(label: str) -> str:
            p = j(call(admin, "POST", "/api/projects", json={
                "organization_id": org.get("id"), "name": f"{name} {label}",
                "description": "throwaway", "pic": "Sweep", "criticality": "low",
                "window_start": (now - timedelta(hours=1)).isoformat(),
                "window_end": (now + timedelta(days=2)).isoformat()}), {})
            return p.get("id")

        P1 = new_project("P1")
        P2 = new_project("P2")
        call(admin, "PATCH", "/api/projects/{project_id}", pp={"project_id": P1}, json={
            "allow_private_ips": True, "roe_signed_by": "Sweep, CISO",
            "roe_signed_on": date.today().isoformat()},
             note="allow_private_ips lets the throwaway project use the 127.0.0.1 stub")
        call(admin, "PUT", "/api/projects/{project_id}/roe", pp={"project_id": P1},
             files={"file": ("roe.pdf", PDF, "application/pdf")})
        # Granted and revoked on the draft: an active project's switches are
        # held inside its authorization record.
        call(admin, "POST", "/api/projects/{project_id}/destructive-authorization",
             pp={"project_id": P1})
        call(admin, "DELETE", "/api/projects/{project_id}/destructive-authorization",
             pp={"project_id": P1})
        call(admin, "POST", "/api/projects/{project_id}/activate", pp={"project_id": P1},
             json={"emergency_contact": "Sweep"},
             note="records version 1 of the project's authorization")
        call(admin, "GET", "/api/documents/{document_id}", pp={"document_id": fx_doc})

        # ── targets (throwaway project, stub on loopback) ───────────────────
        call(admin, "GET", "/api/targets", note=f"{len(fx['targets'])} seeded targets, unpaginated")
        call(admin, "GET", "/api/projects/{project_id}/targets", pp={"project_id": fx_project})
        call(admin, "GET", "/api/targets/{target_id}", pp={"target_id": fx_target})
        T1 = j(call(admin, "POST", "/api/projects/{project_id}/targets", pp={"project_id": P1},
                    json={"type": "web_app", "label": "stub 1", "base_url": f"{stub.url}/t1"}),
               {}).get("id")
        bulk = j(call(admin, "POST", "/api/projects/{project_id}/targets/bulk",
                      pp={"project_id": P1},
                      json={"type": "web_app", "default_scheme": "http", "dry_run": False,
                            "lines": [f"127.0.0.1:{stub.port}/t2 stub-2",
                                      f"{stub.url}/t3 stub-3", "# a comment"]}), {})
        created = [r.get("target_id") for r in bulk.get("rows", []) if r.get("target_id")]
        T2, T3 = (created + [None, None])[:2]
        call(admin, "PATCH", "/api/targets/{target_id}", pp={"target_id": T1},
             json={"label": "stub one", "tech_stack": "python"})
        ver = j(call(admin, "GET", "/api/targets/{target_id}/verification",
                     pp={"target_id": T1}), {})
        if ver.get("token"):
            stub.state.tokens.add(ver["token"])
        call(admin, "POST", "/api/targets/{target_id}/verify/dns", pp={"target_id": fx_target},
             ok=(), refusal={409: "A real check sends a DNS TXT query to the system resolver "
                                  "(not on this machine), so it is aimed at an already-verified "
                                  "target, which the app refuses before any lookup"})
        call(admin, "POST", "/api/targets/{target_id}/verify/well-known", pp={"target_id": T1},
             note="challenge file fetched from the 127.0.0.1 stub")
        call(admin, "GET", "/api/targets/{target_id}/attempts", pp={"target_id": T1})
        call(admin, "PUT", "/api/targets/{target_id}/verify/letter", pp={"target_id": T2},
             files={"file": ("letter.pdf", PDF, "application/pdf")})
        call(lead, "POST", "/api/targets/{target_id}/verify/letter/approve", pp={"target_id": T2},
             role="Lead", note="four eyes: the uploader may not approve")
        shared = j(call(admin, "PUT", "/api/projects/{project_id}/verify/letter",
                        pp={"project_id": P1}, data={"target_ids": [T3]},
                        files={"file": ("letter-shared.pdf", PDF, "application/pdf")}), [])
        letter_doc = shared[0].get("letter_document_id") if shared else None
        call(lead, "POST", "/api/projects/{project_id}/verify/letter/{document_id}/approve",
             pp={"project_id": P1, "document_id": letter_doc}, role="Lead")
        call(admin, "POST", "/api/projects/{project_id}/authorization", pp={"project_id": P1},
             files={"file": ("amendment.pdf", PDF, "application/pdf")},
             data={"terms": json.dumps({"note": "The sweep's three targets are in scope."})},
             note="targets added to an active project are in scope by amendment")
        call(admin, "GET", "/api/projects/{project_id}/authorizations", pp={"project_id": P1})
        call(admin, "GET", "/api/authorizations")
        for t in (T1, T2, T3):
            call(admin, "POST", "/api/targets/{target_id}/ready", pp={"target_id": t})
        call(admin, "GET", "/api/targets/{target_id}/gate", pp={"target_id": T1})
        call(admin, "POST", "/api/targets/{target_id}/preflight", pp={"target_id": T1},
             note="gate check only; sends nothing")
        call(admin, "PUT", "/api/targets/{target_id}/auth", pp={"target_id": T1}, json={
            "kind": "header", "header_name": "Authorization", "secret": "Bearer stub-token",
            "logged_in_url": f"{stub.url}/t1/account"})
        call(admin, "GET", "/api/targets/{target_id}/auth", pp={"target_id": T1})
        call(admin, "POST", "/api/targets/{target_id}/auth/test", pp={"target_id": T1},
             note="one real request to the 127.0.0.1 stub")
        call(admin, "DELETE", "/api/targets/{target_id}/auth", pp={"target_id": T1})
        call(admin, "PUT", "/api/targets/{target_id}/scan-settings", pp={"target_id": T1}, json={
            "excluded_paths": ["/logout"], "max_rate_per_second": 20, "extra_headers": {},
            "accept_invalid_certificate": False})

        # ── scans ───────────────────────────────────────────────────────────
        call(admin, "GET", "/api/scans", params={"limit": 50, "offset": 0})
        call(admin, "GET", "/api/projects/{project_id}/scans", pp={"project_id": fx_project},
             params={"limit": 50})
        call(admin, "GET", "/api/targets/{target_id}/scans", pp={"target_id": fx_target},
             params={"limit": 50})
        call(admin, "GET", "/api/scans/{scan_id}", pp={"scan_id": fx_scans[-1]})
        call(admin, "GET", "/api/scans/{scan_id}/findings", pp={"scan_id": fx_scans[-1]})
        call(admin, "GET", "/api/scans/{scan_id}/requests", pp={"scan_id": fx_scans[-1]},
             params={"after": 0, "limit": 500})
        call(admin, "GET", "/api/scans/{a_id}/compare/{b_id}",
             pp={"a_id": fx_scans[0], "b_id": fx_scans[-1]})
        plan = {"profile": "quick", "intensity": "passive", "rate_per_second": 50}
        s1 = j(call(admin, "POST", "/api/targets/{target_id}/scans", pp={"target_id": T1},
                    json=plan), {}).get("id")
        call(admin, "POST", "/api/scans/{scan_id}/reject", pp={"scan_id": s1},
             json={"note": "sweep: rejected"})
        s2 = j(call(admin, "POST", "/api/targets/{target_id}/scans", pp={"target_id": T1},
                    json=plan), {}).get("id")
        call(admin, "POST", "/api/scans/{scan_id}/approve", pp={"scan_id": s2},
             json={"note": "sweep: approved"},
             note="queued (RS_SCAN_WORKER=external); stopped right after")
        call(admin, "POST", "/api/scans/{scan_id}/stop", pp={"scan_id": s2})

        # schedules
        call(admin, "GET", "/api/targets/{target_id}/schedules", pp={"target_id": fx_target})
        call(admin, "GET", "/api/schedules/{schedule_id}", pp={"schedule_id": fx_sched})
        sched_body = {"name": f"{name} nightly", "profile": "quick", "intensity": "passive",
                      "cadence": "daily", "time_of_day": "03:15", "enabled": False}
        sch = j(call(admin, "POST", "/api/targets/{target_id}/schedules", pp={"target_id": T1},
                     json=sched_body), {}).get("id")
        call(admin, "PUT", "/api/schedules/{schedule_id}", pp={"schedule_id": sch},
             json={**sched_body, "cadence": "weekly", "weekdays": [0, 2]})
        call(admin, "POST", "/api/schedules/{schedule_id}/enable", pp={"schedule_id": sch})
        call(admin, "POST", "/api/schedules/{schedule_id}/approve", pp={"schedule_id": sch})
        ran = j(call(admin, "POST", "/api/schedules/{schedule_id}/run", pp={"schedule_id": sch},
                     note="queues a scan of the stub target; stopped right after"), {})
        ran_scan = (ran.get("last_scan") or {}).get("id") or ran.get("id")
        if ran_scan:
            call(admin, "POST", "/api/scans/{scan_id}/stop", pp={"scan_id": ran_scan})
        call(admin, "POST", "/api/schedules/{schedule_id}/disable", pp={"schedule_id": sch})
        call(admin, "DELETE", "/api/schedules/{schedule_id}", pp={"schedule_id": sch})

        # presets
        call(admin, "GET", "/api/system/scan-presets")
        pre = j(call(admin, "POST", "/api/system/scan-presets", json={
            "name": name, "description": "sweep", "profile": "quick", "intensity": "passive"}),
                {}).get("id")
        call(admin, "PUT", "/api/system/scan-presets/{preset_id}", pp={"preset_id": pre}, json={
            "name": name, "description": "sweep (updated)", "profile": "full",
            "intensity": "active", "checks": ["security_headers"]})
        call(admin, "DELETE", "/api/system/scan-presets/{preset_id}", pp={"preset_id": pre})

        # ── findings ────────────────────────────────────────────────────────
        call(admin, "GET", "/api/findings", params={"sort": "severity", "limit": 25, "offset": 25},
             note="one page of 25; the total is in X-Total-Count")
        call(admin, "GET", "/api/findings/summary", params={"unresolved": "true"},
             note="counts by severity and status")
        call(admin, "GET", "/api/findings", params={"severity": "critical", "status": "open"},
             note="filtered")
        call(admin, "GET", "/api/projects/{project_id}/findings", pp={"project_id": fx_project})
        call(admin, "GET", "/api/targets/{target_id}/findings", pp={"target_id": fx_target})
        call(admin, "GET", "/api/findings/{finding_id}", pp={"finding_id": fx_finding})
        call(admin, "GET", "/api/findings/{finding_id}/resolution", pp={"finding_id": fx_finding})
        call(admin, "GET", "/api/findings/{finding_id}/remediation", pp={"finding_id": fx_finding},
             params={"lang": "en"})
        call(admin, "GET", "/api/resolutions", params={"cwe": "CWE-79"})

        def manual(title: str, **extra) -> str:
            return j(call(admin, "POST", "/api/targets/{target_id}/findings",
                          pp={"target_id": T1},
                          json={"title": f"{title} ({tag})", "description": "sweep",
                                "severity": "medium", "confidence": "medium",
                                "endpoint": "/t1", "param": "q", "evidence": "sweep", **extra}),
                     {}).get("id")

        mf1 = manual("Sweep manual finding A", cwe="CWE-79")
        mf2 = manual("Sweep manual finding B", cwe="CWE-200")
        mf3 = manual("Sweep manual finding C", cwe="CWE-918273")  # a CWE nothing else uses
        call(admin, "PATCH", "/api/findings/{finding_id}", pp={"finding_id": mf1}, json={
            "status": "confirmed", "priority": "p2", "assignee_id": fx_lead["id"],
            "triage_note": "sweep: confirmed"})
        call(admin, "POST", "/api/findings/{finding_id}/confirm-severity",
             pp={"finding_id": mf1}, json={
                 "cvss4_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"})
        call(admin, "POST", "/api/findings/{finding_id}/risk-accept", pp={"finding_id": mf1},
             json={"until": (date.today() + timedelta(days=30)).isoformat(), "reason": "sweep"})
        rule = j(call(admin, "POST", "/api/findings/{finding_id}/false-positive-rule",
                      pp={"finding_id": mf2},
                      json={"reason": "sweep: not applicable here",
                            "expires_on": (date.today() + timedelta(days=30)).isoformat()}), {})
        rule_id = rule.get("rule", {}).get("id") or rule.get("rule_id") or rule.get("id")
        rules = j(call(admin, "GET", "/api/suppression-rules"), [])
        if not rule_id or not any(r.get("id") == rule_id for r in rules):
            mine = [r for r in rules if r.get("source_finding_id") == mf2]
            rule_id = mine[0]["id"] if mine else rule_id
        call(admin, "PATCH", "/api/suppression-rules/{rule_id}", pp={"rule_id": rule_id},
             json={"enabled": False, "reason": "sweep: switched off"})
        call(admin, "DELETE", "/api/suppression-rules/{rule_id}", pp={"rule_id": rule_id})

        # database setup for retest + tracker (see db_setup)
        extra = db_setup(P1, T1, mf1, admin_id, stub.url) if (P1 and T1 and mf1) else {}
        sf = extra.get("scanner_finding_id")
        call(admin, "POST", "/api/findings/{finding_id}/retest", pp={"finding_id": sf},
             note="re-runs one check against the 127.0.0.1 stub (in an API thread)")
        for _ in range(40):  # let the background retest finish before the target goes
            st = j(admin.get(f"/api/findings/{sf}"), {}).get("status")
            if st != "retest":
                break
            time.sleep(0.5)

        # ── issue tracker ───────────────────────────────────────────────────
        guard = ("The SSRF guard for integrations (app/outbound.py) refuses http and "
                 "loopback/private destinations unless RS_NOTIFY_ALLOW_HTTP=true and "
                 "RS_NOTIFY_ALLOW_PRIVATE=true; the only tracker this machine could offer is "
                 "the 127.0.0.1 stub")
        call(admin, "PUT", "/api/projects/{project_id}/tracker", pp={"project_id": P2}, json={
            "provider": "jira", "base_url": stub.url, "project_key": "SWEEP",
            "email": "", "issue_type": "Bug", "token": "sweep-not-a-real-token"},
             refusal={422: guard})
        call(admin, "GET", "/api/projects/{project_id}/tracker", pp={"project_id": P1},
             note="connection row written by the sweep's database setup")
        call(admin, "GET", "/api/projects/{project_id}/tracker", pp={"project_id": fx_tracker_project})
        call(admin, "POST", "/api/projects/{project_id}/tracker/sync", pp={"project_id": P1},
             refusal={502: guard, 409: guard, 422: guard},
             note="sync of the throwaway project's one link; the request to the stub Jira is "
                  "refused by the SSRF guard and recorded on the link as a sync error")
        call(admin, "GET", "/api/findings/{finding_id}/issue", pp={"finding_id": mf1})
        call(admin, "POST", "/api/findings/{finding_id}/issue/sync", pp={"finding_id": mf1},
             refusal={502: guard, 409: guard, 422: guard},
             note="the link is re-read; the outbound call is refused by the SSRF guard and "
                  "recorded as sync_error")
        call(admin, "POST", "/api/findings/{finding_id}/issue", pp={"finding_id": mf3},
             json={"include_evidence": False}, refusal={502: guard, 409: guard, 422: guard})
        call(admin, "DELETE", "/api/findings/{finding_id}/issue", pp={"finding_id": mf1})
        call(admin, "DELETE", "/api/projects/{project_id}/tracker", pp={"project_id": P1})

        # ── specs / function catalog ────────────────────────────────────────
        call(admin, "GET", "/api/targets/{target_id}/specs", pp={"target_id": fx_target})
        call(admin, "GET", "/api/specs/{spec_id}", pp={"spec_id": fx_spec["id"]})
        call(admin, "GET", "/api/targets/{target_id}/catalog",
             pp={"target_id": fx_spec["target_id"]})
        sp = j(call(admin, "POST", "/api/targets/{target_id}/specs", pp={"target_id": T1},
                    files={"file": ("openapi.json", OPENAPI_SPEC.encode(), "application/json")}),
               {})
        sp2 = j(call(admin, "POST", "/api/targets/{target_id}/specs/text", pp={"target_id": T1},
                     json={"filename": "sweep.md", "content": MARKDOWN_SPEC}), {})
        fn = (sp.get("functions") or sp2.get("functions") or [{}])[0].get("id")
        call(admin, "PATCH", "/api/functions/{function_id}", pp={"function_id": fn},
             json={"data_sensitivity": "confidential", "business_rules": "sweep"})
        call(admin, "POST", "/api/specs/{spec_id}/approve", pp={"spec_id": sp.get("id")},
             json={"note": "sweep"})

        # ── chunked uploads + APK ───────────────────────────────────────────
        apk1 = build_apk(f"invalid.loadtest.sweep{tag}", "1.0.0", 1)
        apk2 = build_apk(f"invalid.loadtest.sweep{tag}", "1.1.0", 2)
        app = j(call(admin, "POST", "/api/projects/{project_id}/apk", pp={"project_id": P1},
                     files={"file": ("app-release.apk", apk1,
                                     "application/vnd.android.package-archive")},
                     note="static APK analysis (CPU)"), {})
        M1, A1 = app.get("target_id"), app.get("id")
        up = j(call(admin, "POST", "/api/uploads", json={
            "kind": "apk", "filename": "app-release-2.apk", "size": len(apk2)}), {})
        half = len(apk2) // 2
        call(admin, "PUT", "/api/uploads/{upload_id}", pp={"upload_id": up.get("id")},
             params={"offset": 0}, content=apk2[:half],
             headers={"content-type": "application/octet-stream"})
        call(admin, "PUT", "/api/uploads/{upload_id}", pp={"upload_id": up.get("id")},
             params={"offset": half}, content=apk2[half:],
             headers={"content-type": "application/octet-stream"})
        call(admin, "POST", "/api/targets/{target_id}/apk", pp={"target_id": M1},
             data={"upload": up.get("id")}, note="next build, sent in pieces via /api/uploads")
        up2 = j(call(admin, "POST", "/api/uploads", json={
            "kind": "apk", "filename": "abandoned.apk", "size": 1000}), {})
        call(admin, "DELETE", "/api/uploads/{upload_id}", pp={"upload_id": up2.get("id")})
        call(admin, "GET", "/api/apk")
        call(admin, "GET", "/api/targets/{target_id}/apk", pp={"target_id": M1})
        call(admin, "GET", "/api/apk/{analysis_id}", pp={"analysis_id": A1})
        call(admin, "GET", "/api/apk/{analysis_id}/findings", pp={"analysis_id": A1})
        call(admin, "POST", "/api/apk/{analysis_id}/endpoints/import", pp={"analysis_id": A1},
             json={"target_id": T1, "host": "127.0.0.1", "include_relative": True,
                   "include_host": True})
        call(admin, "GET", "/api/system/apk-engines")
        apk_rules = j(call(admin, "GET", "/api/system/apk-rules"), [])
        rid = apk_rules[0]["id"] if apk_rules else "debuggable"
        call(admin, "PUT", "/api/system/apk-rules/{rule_id}", pp={"rule_id": rid},
             json={"cwe": "CWE-489", "enabled": False})
        call(admin, "DELETE", "/api/system/apk-rules/{rule_id}", pp={"rule_id": rid},
             note="back to the built-in rule")

        # ── reports ─────────────────────────────────────────────────────────
        call(admin, "GET", "/api/projects/{project_id}/reports", pp={"project_id": fx_project})
        call(admin, "GET", "/api/reports/{report_id}", pp={"report_id": fx_report["id"]})
        call(admin, "GET", "/api/reports/{report_id}/download",
             pp={"report_id": fx_report["id"]})
        for kind, fmt in [("technical", "json"), ("technical", "pdf"), ("technical", "docx"),
                          ("technical", "sarif"), ("tracker", "xlsx"), ("tracker", "csv"),
                          ("tracker", "jira"), ("executive", "pdf"), ("delta", "json"),
                          ("closure", "docx")]:
            call(admin, "POST", "/api/projects/{project_id}/reports", pp={"project_id": P1},
                 json={"kind": kind, "format": fmt, "lang": "en"},
                 note=f"{kind}/{fmt} on the throwaway project (a handful of findings)")

        # ── AI proposals (built-in heuristic proposer: no model, no network) ─
        ai = j(call(admin, "GET", "/api/ai"), {})
        ai_note = f"ai mode={ai.get('mode')} (offline={ai.get('offline')})"
        call(admin, "GET", "/api/ai/agents")
        call(admin, "GET", "/api/ai/proposals", params={"limit": 100})
        pr1 = j(call(admin, "POST", "/api/ai/proposals", note=ai_note,
                     json={"agent": "triage", "subject_id": mf2}), {}).get("id")
        call(admin, "GET", "/api/ai/proposals/{proposal_id}", pp={"proposal_id": pr1})
        call(admin, "POST", "/api/ai/proposals/{proposal_id}/reject", pp={"proposal_id": pr1},
             json={"note": "sweep"})
        pr2 = j(call(admin, "POST", "/api/ai/proposals", note=ai_note,
                     json={"agent": "remediation", "subject_id": mf3}), {}).get("id")
        call(admin, "POST", "/api/ai/proposals/{proposal_id}/approve", pp={"proposal_id": pr2})
        call(admin, "POST", "/api/ai/proposals/{proposal_id}/promote", pp={"proposal_id": pr2},
             json={"replace": True},
             note="writes one resolution guide for CWE-918273 (a CWE nothing else uses)")

        # ── notifications ───────────────────────────────────────────────────
        call(admin, "GET", "/api/notifications/meta")
        call(admin, "GET", "/api/notifications/channels")
        call(admin, "GET", "/api/notifications/deliveries", params={"limit": 50})
        hook = j(call(admin, "POST", "/api/notifications/channels", refusal={422: guard}, json={
            "name": f"{name} webhook", "kind": "webhook", "url": f"{stub.url}/hook",
            "events": ["scan.finished"], "enabled": True}), {})
        if hook.get("id"):  # only when the guard was relaxed in rs.env
            call(admin, "POST", "/api/notifications/channels/{channel_id}/test",
                 pp={"channel_id": hook["id"]}, note="webhook delivered to the 127.0.0.1 stub")
            call(admin, "DELETE", "/api/notifications/channels/{channel_id}",
                 pp={"channel_id": hook["id"]})
        ch = j(call(admin, "POST", "/api/notifications/channels", json={
            "name": f"{name} email", "kind": "email",
            "recipients": [f"sweep@{common.SEED_DOMAIN}"], "events": ["scan.finished"],
            "enabled": False}), {}).get("id")
        call(admin, "PATCH", "/api/notifications/channels/{channel_id}", pp={"channel_id": ch},
             json={"name": f"{name} email (renamed)", "events": ["finding.reopened"]})
        call(admin, "POST", "/api/notifications/channels/{channel_id}/test",
             pp={"channel_id": ch},
             refusal={409: "No SMTP relay is configured (RS_SMTP_HOST), so nothing can be sent",
                      422: "No SMTP relay is configured (RS_SMTP_HOST), so nothing can be sent",
                      502: "No SMTP relay is configured (RS_SMTP_HOST), so nothing can be sent"},
             note="email channel with no SMTP relay configured: the delivery is recorded as "
                  "failed, nothing is sent")
        call(admin, "DELETE", "/api/notifications/channels/{channel_id}", pp={"channel_id": ch})

        # ── system: read ────────────────────────────────────────────────────
        call(admin, "GET", "/api/system/scan-state")
        call(admin, "GET", "/api/system/scan-monitor")
        call(admin, "GET", "/api/system/scan-engines")
        call(admin, "GET", "/api/system/entitlements")
        call(admin, "GET", "/api/system/offline")
        call(admin, "GET", "/api/system/bundles")
        call(admin, "GET", "/api/system/definitions")
        call(admin, "GET", "/api/system/license/activation")

        # ── system: scan configuration ──────────────────────────────────────
        before = j(call(admin, "GET", "/api/system/scan-settings"), {})
        custom = {k: v for k, v in (before.get("settings") or {}).items()
                  if (before.get("defaults") or {}).get(k) != v}
        call(admin, "PUT", "/api/system/scan-settings",
             json={**custom, "rate_passive": 3.0, "crawl_max_pages": 25})
        call(admin, "DELETE", "/api/system/scan-settings", note="back to the defaults")
        if custom:  # put back whatever was configured before the sweep
            call(admin, "PUT", "/api/system/scan-settings", json=custom,
                 note="restores the settings found before the sweep")
        wl = j(call(admin, "GET", "/api/system/scan-wordlists"), {})
        e = j(call(admin, "POST", "/api/system/scan-wordlists", json={
            "category": "dir", "value": f"/sweep-{tag}/", "enabled": True}), {}).get("id")
        call(admin, "PATCH", "/api/system/scan-wordlists/{entry_id}", pp={"entry_id": e},
             json={"enabled": False})
        call(admin, "DELETE", "/api/system/scan-wordlists/{entry_id}", pp={"entry_id": e})
        call(admin, "POST", "/api/system/scan-wordlists/bulk", json={
            "category": "redirect_param", "values": [f"sweep_{tag}_a", f"sweep_{tag}_b"]})
        wl2 = j(admin.get("/api/system/scan-wordlists"), {})
        for cat in wl2.get("categories", []):
            for ent in cat.get("entries", []):
                if f"sweep_{tag}_" in ent.get("value", ""):
                    call(admin, "DELETE", "/api/system/scan-wordlists/{entry_id}",
                         pp={"entry_id": ent["id"]})
        builtin = next((c["defaults"][-1] for c in wl.get("categories", [])
                        if c["category"] == "dir" and c.get("defaults")), "/static/")
        call(admin, "PUT", "/api/system/scan-wordlists/default", json={
            "category": "dir", "value": builtin, "enabled": False})
        call(admin, "PUT", "/api/system/scan-wordlists/default", json={
            "category": "dir", "value": builtin, "enabled": True}, note="built-in switched back on")
        call(admin, "GET", "/api/system/scan-header-rules")
        hdr = f"x-sweep-{tag}"
        call(admin, "PUT", "/api/system/scan-header-rules/{header}", pp={"header": hdr}, json={
            "title": "Missing X-Sweep header", "severity": "info", "cwe": "CWE-693",
            "owasp": "A05:2021", "description": "sweep", "enabled": True})
        call(admin, "DELETE", "/api/system/scan-header-rules/{header}", pp={"header": hdr})
        exported = j(call(admin, "GET", "/api/system/scan-config/export"), {})
        call(admin, "POST", "/api/system/scan-config/import", json=exported,
             note="re-imports the export just taken (no change)")
        hist = j(call(admin, "GET", "/api/system/scan-config/history", params={"limit": 20}), [])
        items = hist.get("items", hist) if isinstance(hist, dict) else hist
        current = next((v for v in items if v.get("current")), items[0] if items else {})
        call(admin, "GET", "/api/system/scan-config/history/{version_id}/preview",
             pp={"version_id": current.get("id")})
        # Revert to the version this run made when it added its header rule, then
        # remove that rule again: a real revert, and no net change.
        with_rule = next((v for v in items if hdr in " ".join(v.get("summary") or [])
                          and "add" in v.get("action", "")), None)
        if with_rule is not None:
            call(admin, "POST", "/api/system/scan-config/history/{version_id}/revert",
                 pp={"version_id": with_rule["id"]},
                 note="back to the version that had the sweep's header rule; the rule is "
                      "removed again in the next call")
            call(admin, "DELETE", "/api/system/scan-header-rules/{header}", pp={"header": hdr})
        else:
            call(admin, "POST", "/api/system/scan-config/history/{version_id}/revert",
                 pp={"version_id": current.get("id")},
                 refusal={409: "Reverting to the version already in force is refused"})

        # ── system: license, content, templates ─────────────────────────────
        call(admin, "POST", "/api/system/license",
             files={"file": ("sweep.riftlicense", common.issue_license(), "application/json")},
             note="a fresh dev-signed Enterprise license (same entitlements)")
        call(admin, "POST", "/api/system/license/activate-online", ok=(), refusal={
            409: "No Update Server is configured (RS_UPDATE_SERVER_URL unset) and the license "
                 "needs no activation; activating would call the vendor's server"})
        call(admin, "POST", "/api/system/bundles",
             files={"file": ("sweep.riftbundle", build_bundle(), "application/octet-stream")},
             note="dev-signed v1 bundle holding only a CWE/OWASP mapping file")
        tz = templates_zip()
        call(admin, "POST", "/api/system/nuclei-templates",
             files={"file": ("nuclei-templates.zip", tz, "application/zip")})
        call(admin, "DELETE", "/api/system/nuclei-templates")

        # ── audit ───────────────────────────────────────────────────────────
        call(admin, "GET", "/api/audit", params={"limit": 50, "offset": 0})
        call(admin, "GET", "/api/audit", params={"q": "scan", "limit": 50}, note="free-text search")
        call(admin, "GET", "/api/audit/facets")
        call(admin, "GET", "/api/audit/verify", note="walks the whole hash chain")

        # ── kill switch (global!) ───────────────────────────────────────────
        if args.skip_kill_switch:
            print("kill switch skipped (--skip-kill-switch): 2 operations will show as uncovered")
        else:
            call(admin, "POST", "/api/system/kill-switch", json={"reason": f"{name}: sweep"},
                 note="global halt; resumed in the next call")
            call(admin, "POST", "/api/system/resume")

        # ── teardown: destructive calls on the throwaway objects ────────────
        call(admin, "POST", "/api/targets/{target_id}/verification/revoke", pp={"target_id": T3})
        call(admin, "DELETE", "/api/targets/{target_id}", pp={"target_id": T3})
        call(admin, "POST", "/api/projects/{project_id}/close", pp={"project_id": P2})
        call(admin, "DELETE", "/api/projects/{project_id}", pp={"project_id": P2})
        call(admin, "DELETE", "/api/projects/{project_id}", pp={"project_id": P1},
             note="removes the throwaway project with its targets, scans, findings, reports")
        call(admin, "PATCH", "/api/users/{user_id}", pp={"user_id": u.get("id")},
             json={"is_active": False}, note="throwaway user deactivated (users cannot be deleted)")
        call(admin, "POST", "/api/auth/logout")
        stub_hits = len(stub.state.hits)

    # ── report ──────────────────────────────────────────────────────────────
    ops = S.summary()
    uncovered = [op for op in operations if op not in ops]
    unknown = [op for op in ops if op not in operations]
    rows = [ops[op] for op in operations if op in ops]
    counts = {"ok": 0, "expected-refusal": 0, "FAIL": 0}
    for r in rows:
        counts[r["verdict"]] += 1
    print(f"\n{'METHOD':6} {'PATH':62} {'ST':>3} {'MS':>8}  {'VERDICT':16} NOTE")
    for r in rows:
        note = r["note"]
        if r["also"]:
            note = (note + " | " if note else "") + "also: " + "; ".join(r["also"])
        print(f"{r['method']:6} {r['path'][:62]:62} {str(r['status']):>3} {r['ms']:8.1f}  "
              f"{r['verdict']:16} {note[:260]}")
    print(f"\noperations in OpenAPI: {len(operations)}   covered: {len(rows)}   "
          f"ok: {counts['ok']}   expected-refusal: {counts['expected-refusal']}   "
          f"FAIL: {counts['FAIL']}   requests made: {len(S.calls)}   "
          f"stub requests served: {stub_hits}")
    if uncovered:
        print("NOT COVERED:")
        for m, p in uncovered:
            print(f"  {m} {p}")
    else:
        print("every OpenAPI operation was called at least once")
    if unknown:
        print("called but not in OpenAPI:", unknown)
    slow = sorted(S.calls, key=lambda c: -c["ms"])[:15]
    print("\nslowest calls:")
    for c in slow:
        print(f"  {c['ms']:9.1f} ms  {c['status']}  {c['method']} {c['path']}  {c['note'][:70]}")
    with open(RESULTS_PATH, "w", encoding="utf-8") as fh:
        json.dump({"generated_at": datetime.now(UTC).isoformat(), "base_url": common.BASE_URL,
                   "tag": tag, "counts": counts, "operations_total": len(operations),
                   "covered": len(rows), "uncovered": [f"{m} {p}" for m, p in uncovered],
                   "operations": rows, "calls": S.calls}, fh, indent=1)
    print(f"\nwrote {RESULTS_PATH}")
    return 1 if (counts["FAIL"] or uncovered) else 0


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--timeout", type=float, default=180.0, help="per-request timeout (seconds)")
    ap.add_argument("--skip-kill-switch", action="store_true",
                    help="do not engage + resume the global kill switch (it ends running scans)")
    sys.exit(run(ap.parse_args()))


if __name__ == "__main__":
    main()
