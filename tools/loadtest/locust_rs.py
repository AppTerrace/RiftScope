"""RiftScope load scenarios.

AppUser      a signed-in person using the web app; each task is one page view and makes the
             calls that page makes on load (web/src, see riftscope/NOTES.md section 2)
LoginUser    sign-in in a loop (argon2)
ReportUser   generating reports (REPORT_FORMATS, default "technical:pdf,technical:docx")
TokenUser    a CI pipeline reading through an API token

The Overview asks for the counts of unresolved findings (GET /api/findings/summary) and the
Findings page for one page of 25 with the tab counts, as the web app does since the list is paged.
"""
import itertools, json, os, random, time, uuid
import jwt
from locust import between, constant, task
from locust.contrib.fasthttp import FastHttpUser
from lt_common import StepShape, think  # noqa: F401

FX = json.load(open("/home/user/loadtest/riftscope/fixture.json"))
SECRET = next(l.split("=", 1)[1].strip() for l in open("/home/user/loadtest/rs.env") if l.startswith("export RS_SECRET_KEY="))
CSRF = {"X-RiftScope-CSRF": "1"}
_rnd = random.Random(11)
USERS = FX["users"][:]
_rnd.shuffle(USERS)
_users = itertools.cycle(USERS)
_login_users = itertools.cycle([u for u in FX["users"] if u["role"] == "Tester"])
_tokens = itertools.cycle(FX["api_tokens"])
PROJECTS = FX["projects"]
BY_P, BY_T = FX["by_project"], FX["by_target"]
ORG_PROJECTS = {}
for pid, p in BY_P.items():
    ORG_PROJECTS.setdefault(p["organization_id"], []).append(pid)
WEB_TARGETS = [t for t in FX["targets"] if BY_T[t]["type"] != "mobile_app" and BY_T[t]["completed_scan_ids"]]
OPEN = FX["findings_by_status"]["open"]

PERMS = {
    "Admin": {"targets", "scans", "write", "triage", "manage", "admin"},
    "Lead": {"targets", "scans", "write", "triage", "manage"},
    "Tester": {"targets", "scans", "write"},
    "Developer": {"targets", "triage"},
    "ClientViewer": set(),
}


def cookie_for(user):
    now = int(time.time())
    return jwt.encode({"sub": user["id"], "ver": 0, "iat": now, "exp": now + 8 * 3600}, SECRET, algorithm="HS256")


class _Base(FastHttpUser):
    abstract = True
    network_timeout = 120.0
    connection_timeout = 120.0

    def g(self, path, name):
        return self.client.get(path, name=name, headers=self.h)

    def w(self, method, path, name, body=None):
        return self.client.request(method, path, json=body, name=name, headers={**self.h, **CSRF})


class AppUser(_Base):
    wait_time = between(*think((5, 15)))

    def on_start(self):
        self.u = next(_users)
        self.p = PERMS[self.u["role"]]
        # A signed session cookie of the kind POST /api/auth/login issues, so that the ramp
        # does not turn into a sign-in storm (that is LoginUser's job).
        self.h = {"Cookie": f"rs_session={cookie_for(self.u)}"}
        self.projects = ORG_PROJECTS.get(self.u.get("organization_id"), PROJECTS) if self.u["role"] == "ClientViewer" else PROJECTS
        self.views = 0

    def shell(self):
        """AppShell: /auth/me is refetched when older than 30 s, entitlements when older than 60 s."""
        self.views += 1
        if self.views % 3 == 1:
            self.g("/api/auth/me", "GET /api/auth/me")
        if self.views % 6 == 1 and self.p:
            self.g("/api/system/entitlements", "GET /api/system/entitlements")

    @task(10)
    def status_bar(self):  # every 15 s while the app is open
        self.g("/api/health", "GET /api/health")

    @task(12)
    def overview(self):
        self.shell()
        self.g("/api/projects", "GET /api/projects")
        if "targets" in self.p:
            self.g("/api/targets", "GET /api/targets")
        self.g("/api/findings/summary?unresolved=true", "GET /api/findings/summary")
        if "targets" in self.p:
            self.g("/api/scans", "GET /api/scans")
            self.g("/api/system/scan-state", "GET /api/system/scan-state")
        if "manage" in self.p:
            self.g("/api/users", "GET /api/users")

    @task(6)
    def projects(self):
        self.shell()
        self.g("/api/projects", "GET /api/projects")

    @task(12)
    def project(self):
        self.shell()
        pid = random.choice(self.projects)
        self.g(f"/api/projects/{pid}", "GET /api/projects/{id}")
        if "targets" in self.p:
            self.g(f"/api/projects/{pid}/targets", "GET /api/projects/{id}/targets")
        self.g(f"/api/projects/{pid}/reports", "GET /api/projects/{id}/reports")
        if not self.p:
            self.g(f"/api/projects/{pid}/findings", "GET /api/projects/{id}/findings")

    @task(14)
    def target(self):
        if "targets" not in self.p:
            return self.project()
        self.shell()
        tid = random.choice(WEB_TARGETS)
        self.g(f"/api/targets/{tid}", "GET /api/targets/{id}")
        self.g(f"/api/projects/{BY_T[tid]['project_id']}", "GET /api/projects/{id}")
        self.g(f"/api/targets/{tid}/scans", "GET /api/targets/{id}/scans")
        self.g(f"/api/targets/{tid}/schedules", "GET /api/targets/{id}/schedules")
        self.g(f"/api/targets/{tid}/findings", "GET /api/targets/{id}/findings")
        self.g(f"/api/targets/{tid}/verification", "GET /api/targets/{id}/verification")
        self.g(f"/api/targets/{tid}/attempts", "GET /api/targets/{id}/attempts")
        if "manage" in self.p:
            self.g(f"/api/audit?target_id={tid}&limit=10&offset=0", "GET /api/audit?target_id")
            self.g(f"/api/targets/{tid}/auth", "GET /api/targets/{id}/auth")
        if "scans" in self.p:
            self.g(f"/api/targets/{tid}/specs", "GET /api/targets/{id}/specs")

    @task(4)
    def targets(self):
        if "targets" not in self.p:
            return self.projects()
        self.shell()
        self.g("/api/targets", "GET /api/targets")

    @task(8)
    def findings_page(self):
        self.shell()
        flt = random.choice(["", "", "unresolved=true&", "severity=high&", "q=inject&"])
        page = random.choice([0, 0, 0, 1, 2]) * 25
        self.g(f"/api/findings?{flt}sort=priority&dir=asc&limit=25&offset={page}", "GET /api/findings (page)")
        self.g(f"/api/findings/summary?{flt.replace('severity=high&', '')}".rstrip("?&"), "GET /api/findings/summary")

    @task(16)
    def finding_dialog(self):
        if not self.p:
            return self.project()
        fid = random.choice(FX["findings"])
        self.g(f"/api/findings/{fid}", "GET /api/findings/{id}")
        self.g(f"/api/findings/{fid}/issue", "GET /api/findings/{id}/issue")
        self.g(f"/api/findings/{fid}/remediation?lang=en", "GET /api/findings/{id}/remediation")
        if "triage" in self.p:
            self.g("/api/assignees", "GET /api/assignees")
            if random.random() < 0.35:
                self.w("PATCH", f"/api/findings/{fid}", "PATCH /api/findings/{id}",
                       {"triage_note": f"load test note {uuid.uuid4().hex[:8]}", "priority": random.choice(["p1", "p2", "p3", "p4"])})

    @task(7)
    def scans_page(self):
        if "targets" not in self.p:
            return self.findings_page()
        self.shell()
        self.g("/api/scans?limit=200&offset=0", "GET /api/scans")
        self.g("/api/system/scan-state", "GET /api/system/scan-state")
        if "scans" in self.p:
            self.g("/api/system/scan-monitor", "GET /api/system/scan-monitor")

    @task(8)
    def scan_dialog(self):
        if "targets" not in self.p:
            return self.project()
        sid = random.choice(FX["scans"])
        self.g(f"/api/scans/{sid}", "GET /api/scans/{id}")
        self.g(f"/api/scans/{sid}/requests?after=0&limit=2000", "GET /api/scans/{id}/requests")
        self.g(f"/api/scans/{sid}/findings", "GET /api/scans/{id}/findings")

    @task(3)
    def audit_page(self):
        if "manage" not in self.p:
            return self.projects()
        self.shell()
        self.g("/api/audit?limit=50&offset=0", "GET /api/audit")
        self.g("/api/audit/facets", "GET /api/audit/facets")
        if random.random() < 0.3:  # stale after 5 minutes
            self.g("/api/audit/verify", "GET /api/audit/verify")

    @task(2)
    def admin_pages(self):
        if "scans" not in self.p:
            return self.projects()
        self.shell()
        for p in ("scan-settings", "scan-wordlists", "scan-header-rules", "scan-engines", "scan-presets") + (("definitions",) if "admin" in self.p else ()):
            self.g(f"/api/system/{p}", "GET /api/system/{scan-config}")

    @task(3)
    def report_download(self):
        self.shell()
        r = random.choice(FX["reports"])
        if r["project_id"] not in self.projects:
            return
        with self.client.get(f"/api/reports/{r['id']}/download", name="GET /api/reports/{id}/download", headers=self.h, stream=True, catch_response=True) as resp:
            _ = resp.content
            if resp.status_code != 200:
                resp.failure(f"download {resp.status_code}")

    @task(2)
    def report_generate(self):
        if "write" not in self.p:
            return self.project()
        kind, fmt = random.choice([("tracker", "csv"), ("technical", "json"), ("tracker", "xlsx"), ("executive", "json")])
        self.w("POST", f"/api/projects/{random.choice(PROJECTS)}/reports", "POST /api/projects/{id}/reports (csv/json/xlsx)",
               {"kind": kind, "format": fmt, "lang": "en", "base_report_id": None, "target_ids": None})

    @task(2)
    def plan_scan(self):
        if "scans" not in self.p:
            return self.target()
        tid = random.choice(WEB_TARGETS)
        self.g("/api/system/scan-settings", "GET /api/system/{scan-config}")
        self.g("/api/system/scan-presets", "GET /api/system/{scan-config}")
        # Planned and left awaiting approval: nothing is approved, so nothing is ever sent anywhere.
        self.w("POST", f"/api/targets/{tid}/scans", "POST /api/targets/{id}/scans", {"profile": "quick", "intensity": "passive"})

    @task(1)
    def manual_finding(self):
        if "write" not in self.p:
            return self.findings_page()
        self.w("POST", f"/api/targets/{random.choice(WEB_TARGETS)}/findings", "POST /api/targets/{id}/findings",
               {"title": f"Load-test finding {uuid.uuid4().hex[:8]}", "severity": "low", "description": "created by the load test"})


class LoginUser(_Base):
    wait_time = constant(0)

    def on_start(self):
        self.u = next(_login_users)
        self.h = {}

    @task
    def signin(self):
        self.client.cookiejar.clear()
        with self.client.post("/api/auth/login", json={"email": self.u["email"], "password": FX["base_password"]}, headers=CSRF,
                              name="POST /api/auth/login", catch_response=True) as r:
            if r.status_code != 200:
                r.failure(f"login {r.status_code}")
                return
        self.client.get("/api/auth/me", name="GET /api/auth/me")


class ReportUser(_Base):
    wait_time = constant(0)
    formats = [tuple(x.split(":")) for x in os.environ.get("REPORT_FORMATS", "technical:pdf,technical:docx").split(",")]

    def on_start(self):
        self.u = next(u for u in FX["users"] if u["role"] == "Lead")
        self.h = {"Cookie": f"rs_session={cookie_for(self.u)}"}

    @task
    def generate(self):
        kind, fmt = random.choice(self.formats)
        self.w("POST", f"/api/projects/{random.choice(PROJECTS)}/reports", f"POST reports {kind}/{fmt}",
               {"kind": kind, "format": fmt, "lang": "en", "base_report_id": None, "target_ids": None})


class TokenUser(_Base):
    wait_time = between(*think((1, 3)))

    def on_start(self):
        self.h = {"Authorization": f"Bearer {next(_tokens)['token']}"}

    @task
    def pipeline(self):
        pid = random.choice(PROJECTS)
        self.g(f"/api/projects/{pid}", "GET /api/projects/{id}")
        self.g(f"/api/projects/{pid}/findings?severity=critical", "GET /api/projects/{id}/findings")
        tid = random.choice(BY_P[pid]["target_ids"])
        self.g(f"/api/targets/{tid}/scans", "GET /api/targets/{id}/scans")


class PointReadUser(_Base):
    """Cheap authenticated reads with no think time: the ceiling for small requests."""
    wait_time = constant(0)

    def on_start(self):
        self.u = next(_users)
        self.h = {"Cookie": f"rs_session={cookie_for(self.u)}"}

    @task
    def read(self):
        self.g("/api/auth/me", "GET /api/auth/me")
        self.g(f"/api/projects/{random.choice(ORG_PROJECTS.get(self.u.get('organization_id'), PROJECTS) if self.u['role'] == 'ClientViewer' else PROJECTS)}", "GET /api/projects/{id}")
