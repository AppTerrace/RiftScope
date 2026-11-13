#!/usr/bin/env python3
"""Seed the local RiftScope instance with load-test data.

    cd /home/user/RiftScope/api && . /home/user/loadtest/rs.env && \
      .venv/bin/python /home/user/loadtest/riftscope/seed.py [--reset] [--users 200] ...

  * Bulk rows go in through the SQLAlchemy models (app/models.py); workflows that
    are easier to drive (license, reports, specs, AI proposals, an APK, scan
    configuration, tracker connection) go through the HTTP API on 127.0.0.1:8000.
  * Audit rows are only ever written with app.audit.record (hash chain intact).
  * Target hostnames are app-<n>.loadtest.invalid (RFC 2606): nothing resolves.
  * Re-running without --reset does not duplicate anything: when the seed marker
    (organization "LT Org 01") exists, only fixture.json is rebuilt from the
    database (API tokens are re-minted, since only their hashes are stored).
  * --reset truncates the application tables exactly as tests/conftest.py does
    (audit triggers disabled for the TRUNCATE only), re-creates the admin from
    RS_ADMIN_EMAIL / RS_ADMIN_PASSWORD and seeds from scratch.

Writes fixture.json next to this file and prints row counts per table.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import sys
import time
import uuid
from datetime import UTC, date, datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

common.bootstrap_app_env()

from sqlalchemy import func, insert, select, text  # noqa: E402

from app import api_tokens, audit, crypto  # noqa: E402
from app.db import get_sessionmaker  # noqa: E402
from app.enums import (  # noqa: E402
    Confidence,
    Criticality,
    DocumentKind,
    FindingStatus,
    Priority,
    ProjectStatus,
    ResolutionStack,
    ScanEngine,
    ScanIntensity,
    ScanProfile,
    ScanStatus,
    Severity,
    TargetStatus,
    TargetType,
    VerificationMethod,
    VerificationStatus,
)
from app.models import (  # noqa: E402
    AiProposal,
    ApiToken,
    ApkAnalysis,
    Base,
    CatalogFunction,
    Document,
    Finding,
    FindingIssueLink,
    NotificationChannel,
    NotificationDelivery,
    Organization,
    Project,
    Report,
    Scan,
    ScanPreset,
    ScanRequest,
    ScanSchedule,
    SpecDocument,
    SuppressionRule,
    Target,
    TrackerConnection,
    User,
    VerificationAttempt,
)
from app.rbac import Role  # noqa: E402
from app.security import hash_password  # noqa: E402

MARKER_ORG = "LT Org 01"
TOKEN_NAME_PREFIX = "lt-seed-"
TEMPLATE = os.path.join(common.HERE, "real_scan_template.json")

# The share of each role among seeded users.
ROLE_MIX = [
    (Role.ADMIN, 0.05),
    (Role.LEAD, 0.15),
    (Role.TESTER, 0.35),
    (Role.DEVELOPER, 0.30),
    (Role.CLIENT_VIEWER, 0.15),
]

STATUS_MIX = [
    (FindingStatus.OPEN, 44),
    (FindingStatus.CONFIRMED, 15),
    (FindingStatus.ASSIGNED, 8),
    (FindingStatus.IN_PROGRESS, 6),
    (FindingStatus.FIX_CLAIMED, 4),
    (FindingStatus.CLOSED, 8),
    (FindingStatus.FALSE_POSITIVE, 6),
    (FindingStatus.RISK_ACCEPTED, 5),
    (FindingStatus.REOPENED, 4),
]

# Extra finding shapes on top of the 29 a real baseline scan of the stub produced
# (real_scan_template.json), so every severity and more checks are represented.
SYNTHETIC = [
    ("sensitive_files", "Sensitive file exposed: /.env", "high", "high", "CWE-538", "A05:2021",
     "/.env", ".env", "APP_KEY=base64:•••• DB_PASSWORD=•••• (200, text/plain, 58 bytes)", 7.5, 8.7,
     "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"),
    ("sensitive_files", "Sensitive file exposed: /.git/config", "high", "high", "CWE-538", "A05:2021",
     "/.git/config", ".git/config", "[core] repositoryformatversion = 0 (200, 92 bytes)", 7.5, 8.7,
     "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"),
    ("directory_listing", "Directory listing enabled", "medium", "high", "CWE-548", "A05:2021",
     "/images/", "", "<title>Index of /images</title>", 5.3, 6.9,
     "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"),
    ("tls_certificate", "TLS certificate expired", "high", "high", "CWE-295", "A02:2021",
     "/", "certificate", "notAfter=2026-08-01T00:00:00Z (expired 103 days ago)", 7.4, 8.2,
     "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"),
    ("api_exposure", "GraphQL introspection enabled", "medium", "high", "CWE-200", "A05:2021",
     "/graphql", "query", '{"data":{"__schema":{"queryType":{"name":"Query"}}}}', 5.3, 6.9,
     "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"),
    ("api_exposure", "API documentation publicly accessible", "low", "high", "CWE-200", "A05:2021",
     "/swagger.json", "", '{"swagger":"2.0","info":{"title":"Internal API"}}', 3.7, 6.3,
     "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"),
    ("client_scripts", "Outdated JavaScript library: jquery 1.12.4", "medium", "medium", "CWE-1104",
     "A06:2021", "/", "jquery", "/static/js/jquery-1.12.4.min.js (CVE-2020-11022)", 6.1, 5.3,
     "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"),
    ("client_scripts", "Credential-like string in a script", "critical", "medium", "CWE-798",
     "A07:2021", "/static/js/app.js", "apiKey", 'apiKey:"sk_live_••••••••" (redacted)', 9.1, 9.3,
     "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"),
    ("host_header", "Links built from a forwarded-host header", "medium", "medium", "CWE-644",
     "A05:2021", "/", "x-forwarded-host", 'href="https://riftscope-probe.invalid/reset"', 5.4, 5.3,
     "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:A/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"),
    ("page_content", "Mixed content: script loaded over http", "low", "high", "CWE-319", "A02:2021",
     "/", "script", '<script src="http://cdn.loadtest.invalid/lib.js">', 3.7, 6.3,
     "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"),
    ("page_content", "Subresource loaded without integrity attribute", "info", "high", "CWE-353",
     "A08:2021", "/", "integrity", '<script src="https://cdn.loadtest.invalid/lib.js">', 0.0, 0.0,
     "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"),
]

ENDPOINT_VARIANTS = ["/", "/login", "/search", "/account", "/api/v1/users", "/api/v1/orders",
                     "/admin", "/checkout", "/profile", "/reports"]

MARKDOWN_SPEC = """# {name} API

## Accounts
GET /api/users/{{id}} - fetch a user profile
POST /api/users - create a user (admin only)
GET /api/users - list users (admin only)

## Orders
| Method | Path | Description | Role |
| GET | /api/orders | list orders for the customer | authenticated |
| GET | /api/orders/{{id}} | one order | authenticated |
| POST | /api/payments/charge | charge a credit card | admin |

## Search
GET /search - full-text search
GET /api/v1/reports/{{id}} - download a report
"""


def log(msg: str) -> None:
    print(f"[seed {time.strftime('%H:%M:%S')}] {msg}", flush=True)


def pick(rng: random.Random, weighted):
    items, weights = zip(*weighted)
    return rng.choices(items, weights=weights, k=1)[0]


def chunks(seq, n):
    for i in range(0, len(seq), n):
        yield seq[i : i + n]


# ── reset ────────────────────────────────────────────────────────────────────

_ALL_TABLES = (
    "verification_attempts, targets, projects, documents, audit_log, organizations, users, "
    "scan_executors"
)


def reset_database() -> None:
    """TRUNCATE the application tables the way tests/conftest.py does, then put
    back what a fresh install has: the admin and the configuration baseline."""
    from app import scan_config_history
    from app.seed import seed_admin

    with get_sessionmaker()() as db:
        db.execute(text("ALTER TABLE audit_log DISABLE TRIGGER USER"))
        db.execute(text(f"TRUNCATE {_ALL_TABLES} RESTART IDENTITY CASCADE"))
        db.execute(text("ALTER TABLE audit_log ENABLE TRIGGER USER"))
        db.commit()
    with get_sessionmaker()() as db:
        seed_admin(db)
        scan_config_history.ensure_baseline(db)
        db.commit()
    if os.path.exists(common.FIXTURE_PATH):
        os.unlink(common.FIXTURE_PATH)
    log("database reset (tables truncated, admin re-created)")


# ── bulk seeding ─────────────────────────────────────────────────────────────


def load_template() -> dict:
    with open(TEMPLATE, encoding="utf-8") as fh:
        return json.load(fh)


def finding_shapes(template: dict) -> list[dict]:
    """Finding templates: what a real scan found, plus the synthetic extras."""
    shapes = []
    for f in template["findings"]:
        shapes.append(
            {
                k: f[k]
                for k in (
                    "title", "description", "severity", "confidence", "cvss_vector", "cvss_score",
                    "owasp_category", "cwe", "cve", "endpoint", "param", "evidence", "remediation",
                    "reference_links", "test_class", "cvss4_proposed_vector", "cvss4_score",
                    "priority",
                )
            }
        )
    for (tc, title, sev, conf, cwe, owasp, endpoint, param, evidence, cvss, cvss4, vec4) in SYNTHETIC:
        shapes.append(
            {
                "title": title,
                "description": f"{title}. Seeded for load testing; shaped like a baseline finding.",
                "severity": sev, "confidence": conf, "cvss_vector": "", "cvss_score": cvss,
                "owasp_category": owasp, "cwe": cwe, "cve": "", "endpoint": endpoint,
                "param": param, "evidence": evidence, "remediation": "", "reference_links": [],
                "test_class": tc, "cvss4_proposed_vector": vec4, "cvss4_score": cvss4,
                "priority": None,
            }
        )
    return shapes


def target_pool(shapes: list[dict], rng: random.Random, size: int) -> list[dict]:
    """``size`` distinct finding shapes for one target (distinct fingerprints):
    each base shape once, then the page-level ones again on other endpoints."""
    order = shapes[:]
    rng.shuffle(order)
    out: list[dict] = []
    seen: set[tuple] = set()
    variant = 0
    while len(out) < size:
        for s in order:
            endpoint = s["endpoint"]
            page_level = endpoint in ("/t0", "/")
            if variant == 0:
                endpoint = "/" if endpoint == "/t0" else endpoint
            elif page_level:
                endpoint = ENDPOINT_VARIANTS[variant % len(ENDPOINT_VARIANTS)]
            else:
                continue
            key = (s["test_class"], endpoint, s["param"], s["title"])
            if key in seen:
                continue
            seen.add(key)
            out.append({**s, "endpoint": endpoint})
            if len(out) >= size:
                break
        variant += 1
        if variant > 200:
            break
    return out


def seed_bulk(args, rng: random.Random) -> None:
    template = load_template()
    shapes = finding_shapes(template)
    tscan = template["scan"]
    treqs = template["requests"]
    now = datetime.now(UTC)
    Session = get_sessionmaker()

    with Session() as db:
        admin = db.scalar(select(User).where(User.role == Role.ADMIN).order_by(User.created_at))
        assert admin is not None, "no admin user: run with --reset or seed the admin first"

        # ── organizations ──
        orgs = [
            Organization(id=uuid.uuid4(), name=f"LT Org {i + 1:02d}",
                         notes=f"Load-test organization {i + 1}")
            for i in range(args.orgs)
        ]
        db.add_all(orgs)
        db.flush()

        # ── users (one argon2 hash, reused) ──
        log(f"hashing the shared password once; creating {args.users} users")
        pw_hash = hash_password(common.BASE_PASSWORD)
        users: list[User] = []
        counts = {r: max(1, round(args.users * share)) for r, share in ROLE_MIX}
        # Rounding drift lands on testers.
        counts[Role.TESTER] += args.users - sum(counts.values())
        for role, n in counts.items():
            for i in range(max(0, n)):
                org = orgs[i % len(orgs)] if role == Role.CLIENT_VIEWER else None
                users.append(
                    User(
                        id=uuid.uuid4(),
                        email=f"{role.value.lower()}{i + 1:03d}@{common.SEED_DOMAIN}",
                        name=f"LT {role.value} {i + 1:03d}",
                        role=role,
                        password_hash=pw_hash,
                        organization_id=org.id if org else None,
                        last_login_at=now - timedelta(hours=rng.randint(1, 500)),
                        created_at=now - timedelta(days=rng.randint(100, 300)),
                    )
                )
        db.add_all(users)
        db.flush()
        by_role = {r: [u for u in users if u.role == r] for r in Role}
        leads = by_role[Role.LEAD] or [admin]
        testers = by_role[Role.TESTER] or [admin]
        devs = by_role[Role.DEVELOPER] or [admin]

        # ── projects, each with its own signed RoE ──
        projects: list[Project] = []
        for i in range(args.projects):
            org = orgs[i % len(orgs)]
            lead = leads[i % len(leads)]
            created = now - timedelta(days=rng.randint(30, 120))
            body = f"%PDF-1.4\n% Rules of Engagement — LT Project {i + 1:03d}\n%%EOF\n".encode()
            doc = Document(
                id=uuid.uuid4(), kind=DocumentKind.ROE, filename=f"roe-lt-{i + 1:03d}.pdf",
                content_type="application/pdf", size=len(body),
                sha256=hashlib.sha256(body).hexdigest(), data=body, uploaded_by=lead.id,
                uploaded_at=created,
            )
            db.add(doc)
            db.flush()
            projects.append(
                Project(
                    id=uuid.uuid4(), organization_id=org.id, name=f"LT Project {i + 1:03d}",
                    description=f"Load-test assessment {i + 1} for {org.name}.",
                    pic=f"LT Contact {i + 1}, security@{common.SEED_DOMAIN}",
                    status=ProjectStatus.ACTIVE,
                    criticality=rng.choice(list(Criticality)),
                    window_start=created, window_end=now + timedelta(days=365),
                    roe_document_id=doc.id, roe_signed_by=f"LT Signatory {i + 1}, CISO",
                    roe_signed_on=created.date(), created_by=lead.id, activated_at=created,
                    created_at=created,
                )
            )
        db.add_all(projects)
        db.flush()
        log(f"{len(orgs)} organizations, {len(users)} users, {len(projects)} projects")

        # ── targets: verified + ready, on reserved names ──
        targets: list[Target] = []
        attempts: list[dict] = []
        n = 0
        methods = [VerificationMethod.SIGNED_LETTER, VerificationMethod.DNS_TXT,
                   VerificationMethod.WELL_KNOWN]
        stacks = list(ResolutionStack)
        for p in projects:
            lead = next(u for u in [*leads, admin] if u.id == p.created_by)
            reviewer = leads[(leads.index(lead) + 1) % len(leads)] if lead in leads else admin
            letter = None
            for j in range(args.targets_per_project):
                n += 1
                host = f"app-{n}.{common.SEED_DOMAIN}"
                ttype = [TargetType.WEB_APP, TargetType.WEB_APP, TargetType.API, TargetType.HOST][j % 4]
                method = methods[j % 3]
                created = p.created_at + timedelta(hours=1 + j)
                if method == VerificationMethod.SIGNED_LETTER and letter is None:
                    body = f"%PDF-1.4\n% Authorization letter — {p.name}\n%%EOF\n".encode()
                    letter = Document(
                        id=uuid.uuid4(), kind=DocumentKind.AUTHORIZATION_LETTER,
                        filename="authorization-letter.pdf", content_type="application/pdf",
                        size=len(body), sha256=hashlib.sha256(body).hexdigest(), data=body,
                        uploaded_by=lead.id, uploaded_at=created,
                    )
                    db.add(letter)
                    db.flush()
                t = Target(
                    id=uuid.uuid4(), project_id=p.id, type=ttype,
                    label=f"{['Portal', 'Shop', 'API', 'Gateway'][j % 4]} {n}",
                    base_url=f"https://{host}", hostname=host, status=TargetStatus.READY,
                    verification_status=VerificationStatus.VERIFIED, verification_method=method,
                    verification_token="riftscope-site-verification=" + uuid.uuid4().hex[:32],
                    letter_document_id=letter.id if method == VerificationMethod.SIGNED_LETTER else None,
                    verified_at=created + timedelta(hours=2),
                    verified_by=reviewer.id, created_by=lead.id, tech_stack=stacks[n % len(stacks)],
                    created_at=created,
                )
                targets.append(t)
                if method == VerificationMethod.SIGNED_LETTER:
                    attempts.append(dict(id=uuid.uuid4(), target_id=t.id, method=method,
                                         outcome="submitted", detail="Letter uploaded: authorization-letter.pdf",
                                         actor_id=lead.id, created_at=created + timedelta(hours=1)))
                else:
                    attempts.append(dict(id=uuid.uuid4(), target_id=t.id, method=method,
                                         outcome="failed", detail="No matching record yet",
                                         actor_id=lead.id, created_at=created + timedelta(minutes=30)))
                attempts.append(dict(id=uuid.uuid4(), target_id=t.id, method=method,
                                     outcome="verified", detail="Ownership verified (seeded)",
                                     actor_id=reviewer.id, created_at=created + timedelta(hours=2)))
        db.add_all(targets)
        db.flush()
        db.execute(insert(VerificationAttempt), attempts)
        db.commit()
        log(f"{len(targets)} targets (verified + ready), {len(attempts)} verification attempts")

        # ── scans, findings, request logs ──
        S, F = args.scans_per_target, args.findings_per_scan
        extra = max(4, F // 3) if S > 1 else 0
        pool_size = F + extra
        step = (extra // (S - 1)) if S > 1 else 0
        classes = tscan["test_classes"]
        scan_rows: list[dict] = []
        finding_rows: list[dict] = []
        request_rows: list[dict] = []
        req_n = max(0, min(args.requests_per_scan, len(treqs)))
        tmpl_duration = 15.0

        def engines_for(found: list[dict]) -> dict:
            eng = {}
            for tc in classes:
                base = dict(tscan["engines"].get(tc) or {"detail": "", "complete": True,
                                                         "requests": 1, "available": True,
                                                         "below_floor": 0})
                base["findings"] = sum(1 for f in found if f["test_class"] == tc)
                eng[tc] = base
            return eng

        def brief(f: dict) -> dict:
            return {"id": str(f["id"]), "cwe": f["cwe"], "title": f["title"],
                    "status": f["status"].value, "endpoint": f["endpoint"],
                    "severity": f["severity"].value}

        for ti, t in enumerate(targets):
            trng = random.Random(f"{args.seed}:{ti}")
            pool = target_pool(shapes, trng, pool_size)
            requester = testers[ti % len(testers)]
            approver = leads[ti % len(leads)]
            # Scans end between ~60 days and a few hours ago, in order.
            last_end = now - timedelta(hours=trng.randint(2, 160))
            ends = [last_end - timedelta(days=(S - 1 - k) * trng.randint(6, 12)) for k in range(S)]
            ends.sort()
            scan_ids = [uuid.uuid4() for _ in range(S)]
            windows = [(k * step, k * step + F) for k in range(S)]
            frows: list[dict] = []
            for idx, s in enumerate(pool[: max(w[1] for w in windows)]):
                seen_in = [k for k, (a, b) in enumerate(windows) if a <= idx < b]
                if not seen_in:
                    continue
                status = pick(trng, STATUS_MIX)
                severity = Severity(s["severity"])
                confidence = Confidence(s["confidence"])
                assignee = None
                if status in (FindingStatus.ASSIGNED, FindingStatus.IN_PROGRESS,
                              FindingStatus.FIX_CLAIMED):
                    assignee = devs[trng.randrange(len(devs))].id
                triaged = status != FindingStatus.OPEN
                confirmed = triaged and trng.random() < 0.7
                fp = hashlib.sha256(
                    f"{s['test_class']}|{s['endpoint']}|{s['param']}|{s['title']}".encode()
                ).hexdigest()
                first_k, last_k = seen_in[0], seen_in[-1]
                evidence = (s["evidence"] or "").replace("http://127.0.0.1:45981/t0", t.base_url)
                evidence = evidence.replace("127.0.0.1:45981", t.hostname)
                frows.append(
                    dict(
                        id=uuid.uuid4(), project_id=t.project_id, target_id=t.id, fingerprint=fp,
                        title=s["title"], description=s["description"], severity=severity,
                        confidence=confidence, cvss_vector=s["cvss_vector"],
                        cvss_score=s["cvss_score"], owasp_category=s["owasp_category"],
                        cwe=s["cwe"], cve=s["cve"], endpoint=s["endpoint"], param=s["param"],
                        evidence=evidence, remediation=s["remediation"],
                        reference_links=s["reference_links"], engine=ScanEngine.BASELINE,
                        status=status, first_scan_id=scan_ids[first_k], last_scan_id=scan_ids[last_k],
                        times_seen=len(seen_in), last_seen_at=ends[last_k],
                        triaged_by=approver.id if triaged else None,
                        triage_note=("Seeded: reviewed by the lead." if triaged else ""),
                        cvss4_vector=s["cvss4_proposed_vector"] if confirmed else "",
                        cvss4_score=s["cvss4_score"],
                        cvss4_proposed_vector=s["cvss4_proposed_vector"],
                        severity_confirmed=confirmed,
                        severity_confirmed_by=approver.id if confirmed else None,
                        priority=Priority(s["priority"]) if s["priority"] else
                        {Severity.CRITICAL: Priority.P1, Severity.HIGH: Priority.P2,
                         Severity.MEDIUM: Priority.P3}.get(severity, Priority.P4),
                        assignee_id=assignee,
                        fix_note=("Patched in release 2026.11." if status in
                                  (FindingStatus.FIX_CLAIMED, FindingStatus.CLOSED) else ""),
                        test_class=s["test_class"], is_manual=False,
                        last_retest_at=ends[last_k] if status in (FindingStatus.CLOSED,
                                                                 FindingStatus.REOPENED) else None,
                        retest_reproduced={FindingStatus.CLOSED: False,
                                           FindingStatus.REOPENED: True}.get(status),
                        risk_accepted_until=(date.today() + timedelta(days=trng.randint(20, 200)))
                        if status == FindingStatus.RISK_ACCEPTED else None,
                        risk_accepted_by=approver.id if status == FindingStatus.RISK_ACCEPTED else None,
                        created_at=ends[first_k], updated_at=ends[last_k],
                        _seen=seen_in,
                    )
                )
            prev_found: list[dict] = []
            for k in range(S):
                found = [f for f in frows if k in f["_seen"]]
                new = [f for f in found if f["_seen"][0] == k]
                gone = [f for f in prev_found if k not in f["_seen"]]
                finished = ends[k]
                started = finished - timedelta(seconds=tmpl_duration + trng.random() * 30)
                created = started - timedelta(seconds=trng.randint(20, 3000))
                plan = json.loads(json.dumps(tscan["plan"]))
                plan["scope_hosts"] = [t.hostname]
                t0 = datetime.fromisoformat(tscan["started_at"])
                timeline = []
                for st in tscan["timeline"]:
                    st = dict(st)
                    off = datetime.fromisoformat(st["started_at"]) - t0
                    st["started_at"] = (started + off).isoformat()
                    timeline.append(st)
                scan_rows.append(
                    dict(
                        id=scan_ids[k], project_id=t.project_id, target_id=t.id,
                        requested_by=requester.id, status=ScanStatus.COMPLETED,
                        intensity=ScanIntensity.ACTIVE, profile=ScanProfile.FULL,
                        severity_floor=Severity.INFO, test_classes=classes, destructive=False,
                        plan=plan, approved_by=approver.id,
                        approved_at=created + timedelta(seconds=15),
                        decision_note="Approved (seeded)", engines=engines_for(found),
                        finding_ids=[str(f["id"]) for f in found],
                        requests_made=tscan["requests_made"], requests_blocked=0,
                        findings_new=len(new), findings_total=len(found), findings_reopened=0,
                        blocked_reasons=[], error="", partial_reason="",
                        started_at=started, finished_at=finished, stop_requested=False,
                        claimed_by="worker",
                        summary={
                            "new": [brief(f) for f in new], "reopened": [],
                            "no_longer_observed": [brief(f) for f in gone],
                            "counts": {"new": len(new), "reopened": 0,
                                       "unchanged": len(found) - len(new), "not_checked": 0,
                                       "no_longer_observed": len(gone)},
                            "previous_scan_id": str(scan_ids[k - 1]) if k else None,
                            "previous_finished_at": ends[k - 1].isoformat() if k else None,
                        },
                        timeline=timeline, created_at=created, updated_at=finished,
                    )
                )
                r0 = datetime.fromisoformat(treqs[0]["created_at"]) if treqs else None
                for r in treqs[:req_n]:
                    off = datetime.fromisoformat(r["created_at"]) - r0
                    request_rows.append(
                        dict(scan_id=scan_ids[k], seq=r["seq"], check=r["check"],
                             method=r["method"],
                             url=r["url"].replace("http://127.0.0.1:45981/t0", t.base_url)
                             .replace("http://127.0.0.1:45981", t.base_url),
                             allowed=r["allowed"], status=r["status"], reasons=r["reasons"],
                             elapsed_ms=r["elapsed_ms"], created_at=started + off)
                    )
                prev_found = found
            for f in frows:
                f.pop("_seen")
            finding_rows.extend(frows)

        # A few plans that never ran, so every scan status a list shows is present.
        for pi, p in enumerate(projects):
            pts = [t for t in targets if t.project_id == p.id]
            extra_states = [
                (ScanStatus.AWAITING_APPROVAL, "", ""),
                (ScanStatus.REJECTED, "", "Out of the agreed window (seeded)"),
                (ScanStatus.FAILED, "the target stopped answering (seeded)", ""),
                (ScanStatus.CANCELLED, "Stopped while queued; it never ran", ""),
            ]
            for si, (st, err, note) in enumerate(extra_states):
                if si >= len(pts):
                    break
                t = pts[si]
                created = now - timedelta(hours=rng.randint(1, 72))
                plan = json.loads(json.dumps(tscan["plan"]))
                plan["scope_hosts"] = [t.hostname]
                scan_rows.append(
                    dict(
                        id=uuid.uuid4(), project_id=p.id, target_id=t.id,
                        requested_by=testers[(pi + si) % len(testers)].id, status=st,
                        intensity=ScanIntensity.ACTIVE, profile=ScanProfile.FULL,
                        severity_floor=Severity.INFO, test_classes=classes, destructive=False,
                        plan=plan, approved_by=None, approved_at=None,
                        decided_by=leads[pi % len(leads)].id if st == ScanStatus.REJECTED else None,
                        decision_note=note, engines={}, finding_ids=[], requests_made=0,
                        requests_blocked=0, findings_new=0, findings_total=0, findings_reopened=0,
                        blocked_reasons=[], error=err, partial_reason="", started_at=None,
                        finished_at=None if st == ScanStatus.AWAITING_APPROVAL else created,
                        stop_requested=False, claimed_by=None, summary=None, timeline=[],
                        created_at=created, updated_at=created,
                    )
                )

        log(f"inserting {len(scan_rows)} scans, {len(finding_rows)} findings, "
            f"{len(request_rows)} scan request rows")
        for batch in chunks(scan_rows, 500):
            db.execute(insert(Scan), batch)
        db.commit()
        for batch in chunks(finding_rows, 2000):
            db.execute(insert(Finding), batch)
        db.commit()
        for batch in chunks(request_rows, 5000):
            db.execute(insert(ScanRequest), batch)
        db.commit()

        # ── schedules: none can fire (unapproved, or approved but disabled) ──
        sched_rows = []
        for ti, t in enumerate(targets):
            if ti % 5:
                continue
            creator = testers[ti % len(testers)]
            approved = ti % 10 == 0
            cadence = ["weekly", "daily", "interval"][(ti // 5) % 3]
            sched_rows.append(
                dict(
                    id=uuid.uuid4(), project_id=t.project_id, target_id=t.id,
                    name=f"{cadence.title()} baseline {ti + 1}", profile=ScanProfile.FULL,
                    intensity=ScanIntensity.PASSIVE, checks=None, rate_per_second=None,
                    use_nuclei=False, options={}, cadence=cadence,
                    interval_hours=24 if cadence == "interval" else None,
                    time_of_day=None if cadence == "interval" else "02:30",
                    weekdays=[0, 3] if cadence == "weekly" else None,
                    # Approved ones are switched off; enabled ones lack the approval a run needs.
                    enabled=not approved,
                    next_run_at=None if approved else now + timedelta(days=30),
                    last_run_at=None, last_result="", last_detail="",
                    created_by=creator.id, changed_by=creator.id,
                    approved_by=leads[ti % len(leads)].id if approved else None,
                    approved_at=now - timedelta(days=3) if approved else None,
                )
            )
        if sched_rows:
            db.execute(insert(ScanSchedule), sched_rows)

        # ── false-positive (suppression) rules ──
        sup_rows = []
        for oi, org in enumerate(orgs):
            for title, tc, cwe, param in [
                ("No security.txt published", "well_known_files", "CWE-0", "security.txt"),
                ("Missing security header: permissions-policy", "security_headers", "CWE-693",
                 "permissions-policy"),
            ]:
                sup_rows.append(
                    dict(id=uuid.uuid4(), organization_id=org.id, test_class=tc, cwe=cwe,
                         param=param, title=title,
                         reason="Accepted by the client for this estate (seeded).",
                         enabled=oi % 3 != 2,
                         expires_on=date.today() + timedelta(days=180) if oi % 2 else None,
                         source_finding_id=None, created_by=leads[oi % len(leads)].id)
                )
        db.execute(insert(SuppressionRule), sup_rows)

        # ── notification channels + past deliveries. The webhook points at a
        # loopback literal the SSRF guard refuses, and no SMTP relay is set: the
        # background sender can never send anything anywhere. ──
        hook = NotificationChannel(
            id=uuid.uuid4(), name="LT ops webhook", kind="webhook",
            url="https://127.0.0.1:18443/riftscope-hook", recipients=[], has_secret=False,
            events=["scan.finished", "finding.reopened"], enabled=True, created_by=admin.id,
        )
        mail = NotificationChannel(
            id=uuid.uuid4(), name="LT leads email", kind="email", url="",
            recipients=[f"leads@{common.SEED_DOMAIN}"], has_secret=False,
            events=["risk_acceptance.expiring", "risk_acceptance.expired"], enabled=True,
            created_by=admin.id,
        )
        db.add_all([hook, mail])
        db.flush()
        deliveries = []
        for i in range(60):
            ch = hook if i % 3 else mail
            when = now - timedelta(hours=i * 5 + 1)
            ok = i % 4 != 0
            deliveries.append(
                dict(id=uuid.uuid4(), channel_id=ch.id,
                     event=ch.events[i % len(ch.events)],
                     payload={"event": ch.events[i % len(ch.events)], "seeded": True, "n": i},
                     status="delivered" if ok else "failed", attempts=1 if ok else 5,
                     response_status=200 if ok and ch is hook else None,
                     last_error="" if ok else "seeded failure: destination refused",
                     created_at=when, next_attempt_at=when, last_attempt_at=when,
                     delivered_at=when if ok else None)
            )
        db.execute(insert(NotificationDelivery), deliveries)
        db.commit()
        log(f"{len(sched_rows)} schedules, {len(sup_rows)} suppression rules, "
            f"2 notification channels, {len(deliveries)} deliveries")


# ── HTTP-driven parts ────────────────────────────────────────────────────────


def seed_http(args, rng: random.Random) -> None:
    c = common.login_admin(timeout=300)
    Session = get_sessionmaker()
    with Session() as db:
        projects = list(db.scalars(select(Project).where(Project.name.like("LT Project %"))
                                   .order_by(Project.name)))
        first_target = {
            p.id: db.scalar(select(Target).where(Target.project_id == p.id, Target.type != TargetType.MOBILE_APP)
                            .order_by(Target.created_at).limit(1))
            for p in projects
        }
        some_findings = {
            p.id: list(db.scalars(select(Finding.id).where(Finding.project_id == p.id)
                                  .order_by(Finding.cvss4_score.desc()).limit(4)))
            for p in projects[: args.ai_projects]
        }

    def warn(what: str, r) -> None:
        log(f"WARNING: {what}: {r.status_code} {r.text[:200]}")

    # Scan configuration: presets, wordlist entries, a header-rule override.
    have = {p["name"] for p in c.get("/api/system/scan-presets").json()}
    for name, body in [
        ("LT quick passive", {"profile": "quick", "intensity": "passive"}),
        ("LT full active", {"profile": "full", "intensity": "active", "rate_per_second": 4}),
        ("LT headers only", {"profile": "full", "intensity": "passive",
                             "checks": ["security_headers", "insecure_cookies"]}),
    ]:
        if name not in have:
            r = c.post("/api/system/scan-presets", json={"name": name, "description": "seeded", **body})
            if r.status_code not in (200, 201):
                warn("preset", r)
    wl = c.get("/api/system/scan-wordlists").json()
    cats = [cat["category"] for cat in wl.get("categories", [])]
    if cats:
        for cat in cats[:2]:
            r = c.post("/api/system/scan-wordlists/bulk",
                       json={"category": cat, "values": [f"lt-seed-{cat}-{i}" for i in range(3)]
                             if "param" in cat else [f"/lt-seed-{i}/" for i in range(3)]})
            if r.status_code != 200:
                warn(f"wordlist {cat}", r)
    r = c.put("/api/system/scan-header-rules/x-lt-seed-header",
              json={"title": "Missing X-LT-Seed-Header (seeded custom rule)", "severity": "info",
                    "cwe": "CWE-693", "owasp": "A05:2021", "description": "Seeded.", "enabled": True})
    if r.status_code != 200:
        warn("header rule", r)

    # Specs + approved catalogs (one target per project).
    n_spec = 0
    for p in projects[: args.spec_projects]:
        t = first_target[p.id]
        r = c.post(f"/api/targets/{t.id}/specs/text",
                   json={"filename": "api.md", "content": MARKDOWN_SPEC.format(name=p.name)})
        if r.status_code != 201:
            warn("spec ingest", r)
            continue
        r = c.post(f"/api/specs/{r.json()['id']}/approve", json={"note": "seeded"})
        if r.status_code != 200:
            warn("spec approve", r)
        n_spec += 1
    log(f"{n_spec} specs ingested and approved")

    # Reports: three cheap ones per project, a delta, and the heavy formats for a few.
    n_rep = 0
    for i, p in enumerate(projects):
        combos = [("technical", "json"), ("tracker", "csv"), ("executive", "json")]
        if i < args.heavy_report_projects:
            combos += [("technical", "sarif"), ("tracker", "xlsx"), ("technical", "docx"),
                       ("executive", "pdf"), ("delta", "json"), ("closure", "docx")]
        for kind, fmt in combos:
            r = c.post(f"/api/projects/{p.id}/reports",
                       json={"kind": kind, "format": fmt, "lang": "en" if i % 2 == 0 else "id"})
            if r.status_code != 201:
                warn(f"report {kind}/{fmt}", r)
            else:
                n_rep += 1
    log(f"{n_rep} reports generated")

    # AI proposals (built-in heuristic proposer: no model, no network).
    n_ai = 0
    for p in projects[: args.ai_projects]:
        fids = some_findings.get(p.id, [])
        jobs = [("triage", fid) for fid in fids[:2]] + [("remediation", fid) for fid in fids[2:3]]
        jobs.append(("reporter", p.id))
        for k, (agent, subject) in enumerate(jobs):
            r = c.post("/api/ai/proposals", json={"agent": agent, "subject_id": str(subject)})
            if r.status_code != 201:
                warn(f"ai {agent}", r)
                continue
            n_ai += 1
            pid = r.json()["id"]
            if k == 0:
                c.post(f"/api/ai/proposals/{pid}/approve")
            elif k == 1:
                c.post(f"/api/ai/proposals/{pid}/reject", json={"note": "seeded rejection"})
    log(f"{n_ai} AI proposals")

    # A mobile app (APK analysed by the built-in checks) in the first projects.
    n_apk = 0
    try:
        from tests import apk_builder as b

        for i, p in enumerate(projects[: args.apk_projects]):
            data = b.apk(
                b.manifest(package=f"invalid.loadtest.app{i + 1}", version_name="1.0.0",
                           version_code=1, application={"debuggable": True},
                           components=[b.launcher_activity(),
                                       b.el("service", name=".Sync", exported=True)]),
                files={"assets/config.json": b'{"endpoint": "https://api.loadtest.invalid/v1"}'},
            )
            r = c.post(f"/api/projects/{p.id}/apk",
                       files={"file": ("app-release.apk", data, "application/vnd.android.package-archive")})
            if r.status_code not in (200, 201):
                warn("apk", r)
            else:
                n_apk += 1
    except Exception as e:  # the builder lives in the app's tests
        log(f"WARNING: APK seeding skipped: {e!r}")
    log(f"{n_apk} mobile apps analysed")

    # Issue-tracker connection: a Jira at a loopback literal. The API refuses to
    # *save* such a URL (its SSRF guard vets the base URL on connect), so the row
    # is written directly; anything that later tries to use it is refused by the
    # same guard before a byte is sent.
    with Session() as db:
        admin = db.scalar(select(User).where(User.role == Role.ADMIN).order_by(User.created_at))
        links = []
        for p in projects[: args.tracker_projects]:
            if db.scalar(select(func.count()).select_from(TrackerConnection)
                         .where(TrackerConnection.project_id == p.id)):
                continue
            db.add(TrackerConnection(
                id=uuid.uuid4(), project_id=p.id, provider="jira",
                config={"base_url": "https://127.0.0.1:18443", "project_key": "LT",
                        "email": f"jira@{common.SEED_DOMAIN}", "issue_type": "Bug"},
                secret_enc=crypto.encrypt_json({"token": "lt-seed-not-a-real-token"}),
                created_by=admin.id))
            for k, fid in enumerate(db.scalars(select(Finding.id).where(
                    Finding.project_id == p.id, Finding.status == FindingStatus.ASSIGNED).limit(5))):
                links.append(dict(id=uuid.uuid4(), finding_id=fid, project_id=p.id, provider="jira",
                                  external_key=f"LT-{100 + k}",
                                  url=f"https://127.0.0.1:18443/browse/LT-{100 + k}", state="open",
                                  state_detail="To Do", created_by=admin.id))
        if links:
            db.execute(insert(FindingIssueLink), links)
            db.commit()
        log(f"{args.tracker_projects} tracker connections, {len(links)} finding issue links")
    c.close()


# ── audit entries (through app.audit.record only) ────────────────────────────


def seed_audit(args, rng: random.Random) -> None:
    Session = get_sessionmaker()
    with Session() as db:
        have = db.scalar(select(func.count()).select_from(audit.AuditLog)) or 0
        need = args.audit - have
        if need <= 0:
            log(f"audit log already has {have} entries")
            return
        users = list(db.scalars(select(User).where(User.is_active.is_(True))))
        staff = [u for u in users if u.role in (Role.ADMIN, Role.LEAD, Role.TESTER, Role.DEVELOPER)]
        runners = [u for u in users if u.role in (Role.ADMIN, Role.LEAD, Role.TESTER)]
        triagers = [u for u in users if u.role in (Role.ADMIN, Role.LEAD, Role.DEVELOPER)]
        scans = db.execute(select(Scan.id, Scan.project_id, Scan.target_id)
                           .where(Scan.status == ScanStatus.COMPLETED).limit(5000)).all()
        findings = db.execute(select(Finding.id, Finding.project_id, Finding.target_id,
                                     Finding.status).limit(20000)).all()
        targets = db.execute(select(Target.id, Target.project_id, Target.base_url).limit(5000)).all()
        reports = db.execute(select(Report.id, Report.project_id).limit(2000)).all()
        log(f"writing {need} audit entries through app.audit.record")
        kinds = [("login", 30), ("finding", 30), ("scan", 20), ("target", 8), ("report", 6),
                 ("preflight", 6)]
        t0 = time.time()
        for i in range(need):
            kind = pick(rng, kinds)
            ip = f"10.{rng.randint(0, 9)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
            if kind == "login" or (kind == "report" and not reports):
                u = rng.choice(users)
                audit.record(db, actor=u, action="auth.login", entity_type="user", entity_id=u.id,
                             ip=ip, details={"method": "password"})
            elif kind == "finding" and findings:
                f = rng.choice(findings)
                audit.record(db, actor=rng.choice(triagers), action="finding.update",
                             entity_type="finding", entity_id=f.id, project_id=f.project_id,
                             target_id=f.target_id, ip=ip,
                             details={"from": "open", "to": f.status.value,
                                      "changed": ["status", "triage_note"]})
            elif kind == "scan" and scans:
                s = rng.choice(scans)
                action = rng.choice(["scan.plan", "scan.approve", "scan.executed"])
                details = {
                    "scan.plan": {"profile": "full", "intensity": "active",
                                  "estimated_requests": 97, "destructive": False},
                    "scan.approve": {"note": "Approved (seeded)"},
                    "scan.executed": {"status": "completed", "findings_total": args.findings_per_scan,
                                      "requests_made": 60, "requests_blocked": 0, "error": ""},
                }[action]
                audit.record(db, actor=rng.choice(runners), action=action, entity_type="scan",
                             entity_id=s.id, project_id=s.project_id, target_id=s.target_id, ip=ip,
                             details=details)
            elif kind == "report" and reports:
                r = rng.choice(reports)
                audit.record(db, actor=rng.choice(runners), action="report.generate",
                             entity_type="report", entity_id=r.id, project_id=r.project_id, ip=ip,
                             details={"kind": "technical", "format": "json", "lang": "en",
                                      "targets": "all"})
            elif targets:
                t = rng.choice(targets)
                action = "target.preflight.allowed" if kind == "preflight" else "target.update"
                audit.record(db, actor=rng.choice(staff), action=action, entity_type="target",
                             entity_id=t.id, project_id=t.project_id, target_id=t.id, ip=ip,
                             details={} if kind == "preflight" else {"label": "renamed (seeded)"})
            if (i + 1) % 250 == 0:
                db.commit()  # releases the chain's advisory lock for the API in between
            if (i + 1) % 5000 == 0:
                log(f"  {i + 1}/{need} audit entries ({(i + 1) / (time.time() - t0):.0f}/s)")
        db.commit()


# ── fixture.json ─────────────────────────────────────────────────────────────


def mint_tokens(db, users: list[User], n: int) -> list[dict]:
    """Fresh API tokens for some seeded users (only hashes are stored, so the
    plaintext can only be known for tokens made now). Old seeded ones go."""
    db.execute(text("DELETE FROM api_tokens WHERE name LIKE :p"), {"p": TOKEN_NAME_PREFIX + "%"})
    out = []
    wanted = {Role.ADMIN: 2, Role.LEAD: 4, Role.TESTER: 8, Role.DEVELOPER: 4, Role.CLIENT_VIEWER: 2}
    scale = max(1, n) / 20
    for role, k in wanted.items():
        pool = [u for u in users if u.role == role and u.email.endswith("@" + common.SEED_DOMAIN)]
        for i, u in enumerate(pool[: max(1, round(k * scale))]):
            token, token_hash, prefix = api_tokens.generate()
            read_only = i % 2 == 1
            row = ApiToken(id=uuid.uuid4(), user_id=u.id,
                           name=f"{TOKEN_NAME_PREFIX}{'ro' if read_only else 'rw'}-{i + 1}",
                           token_hash=token_hash, prefix=prefix, read_only=read_only,
                           expires_at=datetime.now(UTC) + timedelta(days=90))
            db.add(row)
            out.append({"id": str(row.id), "token": token, "user_id": str(u.id), "email": u.email,
                        "role": role.value, "read_only": read_only})
    db.commit()
    return out


def write_fixture(args) -> dict:
    Session = get_sessionmaker()
    with Session() as db:
        users = list(db.scalars(select(User).order_by(User.email)))
        # The seed's own accounts only: active, and not a sweep's throwaway user.
        seeded_users = [
            u for u in users
            if u.email.endswith("@" + common.SEED_DOMAIN) and u.is_active
            and not u.email.startswith("sweep-")
        ]
        tokens = mint_tokens(db, seeded_users, args.tokens)
        admin_email, admin_password = common.admin_credentials()
        orgs = [str(i) for i in db.scalars(select(Organization.id).where(
            Organization.name.like("LT Org %")).order_by(Organization.name))]
        projects = list(db.execute(select(Project.id, Project.organization_id).where(
            Project.name.like("LT Project %")).order_by(Project.name)).all())
        pids = [p.id for p in projects]
        targets = db.execute(select(Target.id, Target.project_id, Target.type, Target.hostname)
                             .where(Target.project_id.in_(pids)).order_by(Target.created_at)).all()
        scans = db.execute(select(Scan.id, Scan.target_id, Scan.status)
                           .where(Scan.project_id.in_(pids)).order_by(Scan.created_at)).all()
        findings = db.execute(select(Finding.id, Finding.target_id, Finding.status, Finding.engine)
                              .where(Finding.project_id.in_(pids))).all()
        reports = db.execute(select(Report.id, Report.project_id, Report.kind, Report.format,
                                    Report.size).where(Report.project_id.in_(pids))
                             .order_by(Report.created_at)).all()
        docs = db.execute(select(Document.id, Document.kind)).all()
        schedules = [str(i) for i in db.scalars(select(ScanSchedule.id).where(
            ScanSchedule.project_id.in_(pids)))]
        specs = db.execute(select(SpecDocument.id, SpecDocument.target_id).where(
            SpecDocument.project_id.in_(pids))).all()
        functions = db.execute(select(CatalogFunction.id, CatalogFunction.target_id,
                                      CatalogFunction.status).where(
            CatalogFunction.project_id.in_(pids))).all()
        apks = db.execute(select(ApkAnalysis.id, ApkAnalysis.target_id).where(
            ApkAnalysis.project_id.in_(pids))).all()
        proposals = db.execute(select(AiProposal.id, AiProposal.status, AiProposal.agent).where(
            AiProposal.project_id.in_(pids))).all()
        channels = [str(i) for i in db.scalars(select(NotificationChannel.id))]
        rules = [str(i) for i in db.scalars(select(SuppressionRule.id))]
        presets = [str(i) for i in db.scalars(select(ScanPreset.id))]
        tracker_projects = [str(i) for i in db.scalars(text("SELECT project_id FROM tracker_connections"))]
        issue_findings = [str(i) for i in db.scalars(select(FindingIssueLink.finding_id))]
        audit_range = db.execute(text("SELECT min(id), max(id), count(*) FROM audit_log")).one()

        by_target: dict[str, dict] = {
            str(t.id): {"project_id": str(t.project_id), "type": t.type.value,
                        "hostname": t.hostname, "scan_ids": [], "completed_scan_ids": [],
                        "finding_ids": []}
            for t in targets
        }
        for s in scans:
            by_target[str(s.target_id)]["scan_ids"].append(str(s.id))
            if s.status == ScanStatus.COMPLETED:
                by_target[str(s.target_id)]["completed_scan_ids"].append(str(s.id))
        by_status: dict[str, list[str]] = {}
        for f in findings:
            by_target[str(f.target_id)]["finding_ids"].append(str(f.id))
            by_status.setdefault(f.status.value, []).append(str(f.id))
        by_project = {
            str(p.id): {"organization_id": str(p.organization_id), "target_ids": [],
                        "report_ids": []}
            for p in projects
        }
        for t in targets:
            by_project[str(t.project_id)]["target_ids"].append(str(t.id))
        for r in reports:
            by_project[str(r.project_id)]["report_ids"].append(str(r.id))

        fixture = {
            "generated_at": datetime.now(UTC).isoformat(),
            "base_url": common.BASE_URL,
            "csrf_header": {"X-RiftScope-CSRF": "1"},
            "session_cookie": "rs_session",
            "base_password": common.BASE_PASSWORD,
            "admin": {"email": admin_email, "password": admin_password,
                      "id": next((str(u.id) for u in users if u.email == admin_email.lower()), None)},
            "users": [{"email": u.email, "role": u.role.value, "id": str(u.id),
                       "organization_id": str(u.organization_id) if u.organization_id else None}
                      for u in seeded_users],
            "organizations": orgs,
            "projects": [str(p) for p in pids],
            "targets": [str(t.id) for t in targets if t.type != TargetType.MOBILE_APP],
            "mobile_targets": [str(t.id) for t in targets if t.type == TargetType.MOBILE_APP],
            "scans": [str(s.id) for s in scans if s.status == ScanStatus.COMPLETED],
            "scans_awaiting_approval": [str(s.id) for s in scans
                                        if s.status == ScanStatus.AWAITING_APPROVAL],
            "scans_other": [{"id": str(s.id), "status": s.status.value} for s in scans
                            if s.status not in (ScanStatus.COMPLETED, ScanStatus.AWAITING_APPROVAL)],
            "findings": [str(f.id) for f in findings],
            "findings_by_status": by_status,
            "apk_findings": [str(f.id) for f in findings if f.engine == ScanEngine.APK],
            "reports": [{"id": str(r.id), "project_id": str(r.project_id), "kind": r.kind.value,
                         "format": r.format.value, "size": r.size} for r in reports],
            "documents": [{"id": str(d.id), "kind": d.kind.value} for d in docs],
            "schedules": schedules,
            "specs": [{"id": str(s.id), "target_id": str(s.target_id)} for s in specs],
            "catalog_functions": [{"id": str(f.id), "target_id": str(f.target_id),
                                   "status": f.status.value} for f in functions],
            "apk_analyses": [{"id": str(a.id), "target_id": str(a.target_id)} for a in apks],
            "ai_proposals": [{"id": str(p.id), "status": p.status.value, "agent": p.agent.value}
                             for p in proposals],
            "notification_channels": channels,
            "suppression_rules": rules,
            "scan_presets": presets,
            "tracker_projects": tracker_projects,
            "findings_with_issue": issue_findings,
            "api_tokens": tokens,
            "audit": {"min_id": audit_range[0], "max_id": audit_range[1], "count": audit_range[2]},
            "by_project": by_project,
            "by_target": by_target,
        }
    with open(common.FIXTURE_PATH, "w", encoding="utf-8") as fh:
        json.dump(fixture, fh)
    log(f"wrote {common.FIXTURE_PATH} ({os.path.getsize(common.FIXTURE_PATH) // 1024} KiB)")
    return fixture


def row_counts() -> dict[str, int]:
    with get_sessionmaker()() as db:
        return {
            t.name: db.scalar(select(func.count()).select_from(t)) or 0
            for t in sorted(Base.metadata.sorted_tables, key=lambda t: t.name)
        }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--reset", action="store_true", help="truncate the app tables first")
    ap.add_argument("--users", type=int, default=200)
    ap.add_argument("--orgs", type=int, default=10)
    ap.add_argument("--projects", type=int, default=40)
    ap.add_argument("--targets-per-project", type=int, default=10)
    ap.add_argument("--scans-per-target", type=int, default=3)
    ap.add_argument("--findings-per-scan", type=int, default=30)
    ap.add_argument("--requests-per-scan", type=int, default=60, help="request-log rows per scan (max 60)")
    ap.add_argument("--audit", type=int, default=20000, help="total audit entries to reach")
    ap.add_argument("--tokens", type=int, default=20, help="API tokens to mint (approximate)")
    ap.add_argument("--spec-projects", type=int, default=40, help="projects that get a spec + catalog")
    ap.add_argument("--heavy-report-projects", type=int, default=3,
                    help="projects that also get PDF/DOCX/XLSX/SARIF/delta/closure reports")
    ap.add_argument("--ai-projects", type=int, default=5)
    ap.add_argument("--apk-projects", type=int, default=3)
    ap.add_argument("--tracker-projects", type=int, default=3)
    ap.add_argument("--no-http", action="store_true", help="skip everything driven through the API")
    ap.add_argument("--seed", type=int, default=20261112, help="random seed (reproducible data)")
    args = ap.parse_args()
    rng = random.Random(args.seed)
    t0 = time.time()

    if args.reset:
        reset_database()
    with get_sessionmaker()() as db:
        seeded = db.scalar(select(Organization.id).where(Organization.name == MARKER_ORG)) is not None

    if not args.no_http:
        c = common.login_admin()
        ent = common.ensure_enterprise(c)
        log(f"license: edition={ent['edition']} state={ent['state']}")
        c.close()

    if seeded:
        log(f'seed marker "{MARKER_ORG}" exists: not seeding again (use --reset to start over)')
    else:
        seed_bulk(args, rng)
        if not args.no_http:
            seed_http(args, rng)
        seed_audit(args, rng)

    write_fixture(args)
    counts = row_counts()
    log("row counts:")
    for name, n in counts.items():
        print(f"  {name:28s} {n}")
    ok = None
    if not args.no_http:
        c = common.login_admin(timeout=300)
        ok = c.get("/api/audit/verify").json()
        log(f"audit chain: {ok}")
    log(f"done in {time.time() - t0:.0f}s")


if __name__ == "__main__":
    main()
