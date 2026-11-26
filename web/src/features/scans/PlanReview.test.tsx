/* A plan under review reads summary first — what it sends, what it changes
   on the target, what holds it in — and is decided at the foot of the dialog. */
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Me, Scan } from "@/lib/types";
import { renderApp, stubApi } from "@/test/harness";
import { planFacts, shoutedClauses } from "./planFacts";
import { PlanSummary } from "./PlanSummary";
import { ScanDetailDialog } from "./ScanDetailDialog";

const NOTES = [
  "Full profile — report all severities",
  "Active intensity — 19 check types at 4 requests/second",
  "Non-destructive: the built-in checks send GET/HEAD/OPTIONS only and all traffic is scope-enforced; each external engine's note says what holds it to that",
  "Injection probes: up to 8 parameters a page are sent a template expression and a line break. GET only; nothing is changed",
  "Crawl included: up to 30 same-origin page(s), 2 link(s) deep, GET only — per-page checks run on each page found, within the estimate",
  "The estimate exceeds the request budget of 5000 — the run will stop there and report partial results",
  "Nuclei: template-driven CVE checks, for at most 60 min at 20 requests/second (about 72,000 requests); a template set that needs more ends as a partial result. Not counted against this plan's request budget of 5,000; the estimate includes all it may send",
  "ZAP: a passive scan — its spider follows links and GET forms (no POST forms, no logout links) and ZAP reads the responses; no attack requests. At most 4 request(s)/second for at most 15 min, through the scope proxy; not counted against this plan's request budget",
];

const CHECKS = [
  "security_headers",
  "banner_disclosure",
  "insecure_cookies",
  "cors_misconfig",
  "transport_security",
  "tls_certificate",
  "well_known_files",
  "page_content",
  "client_scripts",
  "verbose_errors",
  "input_reflection",
  "open_redirect",
  "http_methods",
  "api_exposure",
  "host_header",
  "injection_probes",
  "graphql",
  "nuclei",
  "zap",
];

const WAITING = {
  id: "s1",
  project_id: "p1",
  target_id: "t1",
  target_hostname: "shop.example",
  requested_by: "u2",
  status: "awaiting_approval",
  profile: "full",
  intensity: "active",
  severity_floor: "info",
  test_classes: CHECKS,
  destructive: false,
  plan: {
    test_classes: CHECKS,
    destructive_classes: [],
    notes: NOTES,
    crawl: true,
    crawl_max_pages: 30,
    crawl_max_depth: 2,
    max_requests: 5000,
    estimated_requests: 78238,
    rate_per_second: 4,
    nuclei_rate_limit: 20,
    nuclei_timeout_seconds: 3600,
    zap_timeout_seconds: 900,
    scoped_endpoints: [],
  },
  engines: {},
  requests_made: 0,
  requests_blocked: 0,
  findings_new: 0,
  findings_total: 0,
  findings_reopened: 0,
  blocked_reasons: [],
  error: "",
  partial_reason: "",
  approved_at: null,
  decision_note: "",
  started_at: null,
  finished_at: null,
  created_at: "2026-11-25T21:30:00Z",
} as unknown as Scan;

const DESTRUCTIVE = {
  ...WAITING,
  destructive: true,
  plan: {
    ...WAITING.plan,
    test_classes: ["security_headers"],
    destructive_classes: ["active_sql_injection", "brute_force"],
    notes: [
      "DESTRUCTIVE: state-changing methods permitted — requires explicit project + scan authorization; still scope- and window-enforced",
      "Destructive: the attacks prove a weakness is there (a condition, a pause, an echo, a default password, a marker file, an answer to the wrong asker); they read nothing out of a database, remove nothing, and leave alone anything named delete, add or cancel. What they still do to the target — active sql injection: each form and link it attacks is sent up to 31 times per field, and whatever sending it does (a comment posted, a message mailed) happens each time. Where the scan signs in with a form: the target's own sign-in is also sent sign-ins as a user that does not exist; brute force: a login is sent up to 14 wrong sign-ins, 5 of them for the user name admin: an account that locks after a few may be locked. Where the scan signs in with a form: that account is then signed in once, properly: AN ACCOUNT THAT LOCKS AFTER 3 WRONG PASSWORDS IS LOCKED, and the run says so",
      "Destructive: POST /api/register registers an account. It is sent a registration as its specification says: UP TO 3 ACCOUNTS ARE MADE AND STAY ON THE TARGET — the run cannot remove them, and names each. IF THE PROPERTY IS TAKEN, ONE OF THEM IS AN ADMINISTRATOR until a person removes it",
      "Nuclei: only templates whose requests are GET, HEAD or OPTIONS run; POST, PUT, PATCH and DELETE are held back",
    ],
  },
} as unknown as Scan;

const ME = { id: "u1", name: "Dana" } as Me;

function serve(scan: Scan) {
  const bodies: Record<string, unknown> = {};
  const calls = stubApi((method, path, body) => {
    if (path === "/scans/s1") return scan;
    if (path === "/projects/p1") return { id: "p1", window_end: "2099-12-13T18:00:00Z" };
    if (method === "POST" && (path === "/scans/s1/approve" || path === "/scans/s1/reject")) {
      bodies[path] = body;
      return { ...scan, status: path.endsWith("approve") ? "running" : "rejected" };
    }
    return undefined;
  });
  return { bodies, calls };
}

function open(scan: Scan, permissions = ["targets:read", "scans:run"], user: Me = ME) {
  renderApp(
    <ScanDetailDialog scan={scan} open onOpenChange={() => {}} target={{ name: "Shop web", href: "/targets/t1" }} />,
    { permissions, user },
  );
  return screen.findByRole("dialog", { name: "Review scan plan" });
}

afterEach(() => vi.unstubAllGlobals());

describe("a plan under review · the summary", () => {
  it("says what it sends, that it changes nothing, and what holds it in — in numbers a person reads", async () => {
    serve(WAITING);
    const dialog = within(await open(WAITING));
    expect(dialog.getByText("Shop web")).toHaveAttribute("href", "/targets/t1");
    expect(dialog.getByText("Nothing has been sent yet")).toBeInTheDocument();

    const sends = dialog.getByRole("region", { name: "What it sends" });
    expect(sends).toHaveTextContent("GET, HEAD and OPTIONS only");
    expect(sends).toHaveTextContent("19 checks on up to 30 pages, 2 links deep");
    expect(sends).toHaveTextContent("Nuclei templates and a ZAP passive scan");

    const changes = dialog.getByRole("region", { name: "Changes to the target" });
    expect(changes).toHaveTextContent("None");
    expect(changes).toHaveTextContent("Read-only. Nothing is created, changed or deleted.");

    const limits = dialog.getByRole("region", { name: "Limits" });
    expect(limits).toHaveTextContent("5,000 requests for the built-in checks");
    expect(limits).toHaveTextContent("The estimate is higher: the run stops at the budget, with partial results.");
    expect(limits).toHaveTextContent("72,000 at most for Nuclei, 60 min");
    expect(limits).toHaveTextContent("ZAP for at most 15 min");
    expect(limits).toHaveTextContent("4 per second");
    expect(await within(limits).findByText(/stops when the window closes/)).toBeInTheDocument();
    // Not the old "78238 · budget 5000".
    expect(dialog.queryByText(/78238|78,238/)).not.toBeInTheDocument();
    // Why Nuclei's requests are not in the budget is a click away.
    await userEvent.click(within(limits).getByRole("button", { name: "Why Nuclei is counted apart" }));
    expect(
      within(screen.getByRole("dialog", { name: "Why Nuclei is counted apart" })).getByText(
        /not counted in the built-in checks' budget/,
      ),
    ).toBeInTheDocument();
    await userEvent.keyboard("{Escape}");
  });

  it("lists the checks in one line, all of them a click away, and the notes after it", async () => {
    serve(WAITING);
    const dialog = within(await open(WAITING));
    const line = dialog.getByText("19 checks:").closest("p")!;
    expect(line).toHaveClass("truncate");
    expect(line).toHaveTextContent(/Security headers, Version disclosure, .*, Nuclei, ZAP baseline$/);
    await userEvent.click(dialog.getByRole("button", { name: "Show all" }));
    expect(line).not.toHaveClass("truncate");
    expect(dialog.getByRole("button", { name: "Show fewer" })).toHaveAttribute("aria-expanded", "true");
    // No chip per check any more.
    expect(dialog.queryByText("SECURITY HEADERS")).not.toBeInTheDocument();
    const notes = dialog.getByRole("region", { name: "What each part does" });
    expect(within(notes).getByRole("list", { name: "Plan notes" })).toBeInTheDocument();
  });

  it("lists what a destructive plan does to the target, in a danger block", async () => {
    serve(DESTRUCTIVE);
    const dialog = within(await open(DESTRUCTIVE));
    expect(dialog.getByRole("region", { name: "What it sends" })).toHaveTextContent("GET, POST and other methods");
    expect(dialog.getByRole("region", { name: "What it sends" })).toHaveTextContent("1 check and 2 attacks");
    const changes = dialog.getByRole("region", { name: "Changes to the target" });
    expect(changes).toHaveTextContent("State-changing");
    const list = within(changes).getByRole("list", { name: "What it changes" });
    const items = within(list).getAllByRole("listitem").map((li) => li.textContent);
    expect(items[0]).toBe(
      "SQL injection — each form and link it attacks is sent up to 31 times per field, and whatever sending it does (a comment posted, a message mailed) happens each time",
    );
    expect(items[1]).toMatch(/^Default passwords — a login is sent up to 14 wrong sign-ins/);
    // What the API writes in capitals, in sentence case: past the first three, a click away.
    await userEvent.click(within(changes).getByRole("button", { name: /more$/ }));
    const all = within(list).getAllByRole("listitem").map((li) => li.textContent);
    expect(all).toContain("An account that locks after 3 wrong passwords is locked, and the run says so");
    expect(all).toContain("Up to 3 accounts are made and stay on the target — the run cannot remove them, and names each");
    expect(all).toContain("If the property is taken, one of them is an administrator until a person removes it");
  });
});

describe("a plan under review · the decision", () => {
  it("sits at the foot of the dialog, says who is recorded, and approves and runs a read-only plan at once", async () => {
    const { calls } = serve(WAITING);
    const dialog = within(await open(WAITING));
    expect(dialog.getByText("You are recorded as the approver.")).toBeInTheDocument();
    // After the summary, in the footer: the summary blocks come first in the dialog.
    const approve = dialog.getByRole("button", { name: "Approve and run" });
    const limits = dialog.getByRole("region", { name: "Limits" });
    expect(limits.compareDocumentPosition(approve) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    await userEvent.click(approve);
    // It changes nothing on the target: no second question.
    await vi.waitFor(() => expect(calls).toContain("POST /scans/s1/approve"));
    expect(screen.queryByRole("dialog", { name: "Run a plan that changes the target?" })).not.toBeInTheDocument();
  });

  it("asks once more before running a plan that changes the target, restating what it changes", async () => {
    const { calls } = serve(DESTRUCTIVE);
    const dialog = within(await open(DESTRUCTIVE));
    await userEvent.click(dialog.getByRole("button", { name: "Approve and run" }));
    const confirm = within(await screen.findByRole("dialog", { name: "Run a plan that changes the target?" }));
    expect(confirm.getByText("Shop web · shop.example")).toBeInTheDocument();
    expect(confirm.getByText(/closes 13 Dec 2099/)).toBeInTheDocument();
    expect(within(confirm.getByRole("list", { name: "What it changes on the target" })).getByText(/SQL injection/)).toBeInTheDocument();
    expect(calls).not.toContain("POST /scans/s1/approve");
    await userEvent.click(confirm.getByRole("button", { name: "Run it now" }));
    await vi.waitFor(() => expect(calls).toContain("POST /scans/s1/approve"));
  });

  it("rejects from the same place, with a reason the person who asked reads", async () => {
    const { calls, bodies } = serve(WAITING);
    const dialog = within(await open(WAITING));
    await userEvent.click(dialog.getByRole("button", { name: "Reject…" }));
    const ask = within(await screen.findByRole("dialog", { name: "Reject this plan?" }));
    // No reason, no rejection.
    expect(ask.getByRole("button", { name: "Reject the plan" })).toBeDisabled();
    await userEvent.type(ask.getByRole("textbox", { name: "Why" }), "Wait for the client's go-ahead");
    await userEvent.click(ask.getByRole("button", { name: "Reject the plan" }));
    await vi.waitFor(() => expect(calls).toContain("POST /scans/s1/reject"));
    expect(bodies["/scans/s1/reject"]).toEqual({ note: "Wait for the client's go-ahead" });
  });

  it("leaves approval to a second person where the policy asks for one", async () => {
    const mine = { ...WAITING, requested_by: "u1", plan: { ...WAITING.plan, second_approver_required: true } } as Scan;
    const { calls } = serve(mine);
    const dialog = within(await open(mine));
    expect(dialog.getByText("You asked for this scan: a second person must approve it.")).toBeInTheDocument();
    expect(dialog.getByRole("button", { name: "Needs a second approver" })).toBeDisabled();
    // Rejecting stays open to the one who asked.
    expect(dialog.getByRole("button", { name: "Reject…" })).toBeEnabled();
    expect(calls).not.toContain("POST /scans/s1/approve");
  });

  it("offers no decision to someone who may not run scans", async () => {
    serve(WAITING);
    const dialog = within(await open(WAITING, ["targets:read"]));
    expect(dialog.getByRole("region", { name: "What it sends" })).toBeInTheDocument();
    expect(dialog.queryByRole("button", { name: "Approve and run" })).not.toBeInTheDocument();
    expect(dialog.queryByRole("button", { name: "Reject…" })).not.toBeInTheDocument();
    expect(dialog.queryByText("You are recorded as the approver.")).not.toBeInTheDocument();
  });

  it("names the target by its name and port, and shows the note of the person who asked", async () => {
    const noted = {
      ...WAITING,
      target_label: "Patient portal",
      target_hostname: "127.0.0.1",
      target_base_url: "http://127.0.0.1:8101",
      requested_by: "u2",
      requested_by_name: "Priya Raman",
      plan: { ...WAITING.plan, request_note: "Client asked for a passive run first" },
    } as unknown as Scan;
    serve(noted);
    renderApp(<ScanDetailDialog scan={noted} open onOpenChange={() => {}} />, {
      permissions: ["targets:read", "scans:run"],
      user: ME,
    });
    const dialog = within(await screen.findByRole("dialog", { name: "Review scan plan" }));
    expect(dialog.getByText("Patient portal")).toBeInTheDocument();
    expect(dialog.getByText("127.0.0.1:8101")).toBeInTheDocument();
    expect(dialog.getByText("Note from Priya Raman")).toBeInTheDocument();
    expect(dialog.getByText("Client asked for a passive run first")).toBeInTheDocument();
  });
});

describe("a plan's limits", () => {
  it("give the estimate where it is under the budget and no engine runs", () => {
    renderApp(
      <PlanSummary
        plan={{ test_classes: ["directory_listing", "sensitive_files"], max_requests: 5000, estimated_requests: 612, rate_per_second: 4 }}
        destructive={false}
      />,
    );
    const limits = screen.getByRole("region", { name: "Limits" });
    expect(limits).toHaveTextContent("Up to 612 requests");
    expect(limits).not.toHaveTextContent("5,000");
    expect(screen.getByRole("region", { name: "What it sends" })).toHaveTextContent("2 checks on the base address");
    // Two checks fit the line: nothing to show all of.
    expect(screen.queryByRole("button", { name: "Show all" })).not.toBeInTheDocument();
  });
});

describe("planFacts", () => {
  it("never calls a plan read-only when its notes say in capitals that something stays", () => {
    const f = planFacts(
      {
        notes: [
          "Flow: 'Checkout' is walked once by the scan's browser. Its requests go through the scan to this target's origin only, including ones that change something: WHAT THE FLOW MAKES — an order, a transfer, a booking — IS MADE, ONCE, AND STAYS. At most 40 requests",
        ],
      },
      false,
    );
    expect(f.changes).toEqual([{ title: "What the flow makes — an order, a transfer, a booking — is made, once, and stays" }]);
  });

  it("does not take methods and abbreviations for a warning", () => {
    expect(
      shoutedClauses([
        "Nuclei: templates that send POST, PUT, PATCH or DELETE run",
        "Non-destructive: GET/HEAD/OPTIONS only, all traffic scope-enforced",
        "Ports 22, 80, 443 and CVE-2021-41773",
      ]),
    ).toEqual([]);
  });

  it("counts Nuclei's most as its rate times its time limit", () => {
    const f = planFacts({ test_classes: ["nuclei"], nuclei_rate_limit: 20, nuclei_timeout_seconds: 3600 }, false);
    expect(f.nuclei).toEqual({ requests: 72000, seconds: 3600, rate: 20 });
  });
});
