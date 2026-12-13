/* What a scan plan comes to, in the three answers a reviewer looks for
   before approving it: what it sends, what it changes on the target, and
   what holds it in. Read off the plan the API froze (api/app/scanning/
   planner.py) — its fields first, and its notes where only they say it.

   One rule for every place that states them: the plan's own summary
   (PlanSummary), the card that asks for its approval (features/approvals)
   and the review before a plan is sent all read them from here. */
import { TEST_CLASS } from "@/lib/labels";
import type { ScanPlan, TestClass } from "@/lib/types";

/** A plan as the API sends it: a scan's, or the one a pentest round's
 *  proposal would make (the same document, read before it exists). */
export type PlanLike = Partial<ScanPlan> & {
  /** Pages an earlier round of a pentest found, attacked again in this one. */
  pages?: unknown[];
  crawl_render?: boolean;
  graphql_mutations?: { mutations?: unknown[] };
};

/** Something the plan does to the target: a title, and a few words more. */
export interface PlanChange {
  title: string;
  detail?: string;
}

export interface PlanFacts {
  /** It asks network services and sends no HTTP request: a network range's
   *  plan (host discovery, then the ports of each host found), or a port scan
   *  alone. Its estimate counts connection attempts, which no request budget
   *  holds. */
  range: boolean;
  /** The HTTP methods it may send, or the kind of traffic. */
  methods: string;
  /** Every check of the plan, by key, as the plan lists them. */
  checks: string[];
  /** Asked for, but switched off in Scan configuration. */
  skipped: string[];
  /** What the checks are sent at: "on up to 30 pages, 2 links deep". */
  scope: string;
  /** The external engines and the port scan, in a phrase each. */
  engines: string[];
  /** "12 input tests on 3 forms", where it has any. */
  inputTests: string | null;
  /** May send state-changing requests (both keys turned). */
  destructive: boolean;
  /** What it does to the target; empty for a read-only plan. A plan whose
   *  notes say in capitals that something is made or stays is never read as
   *  read-only, whatever its flag. */
  changes: PlanChange[];
  /** The built-in checks' request budget (0 / null: none). */
  budget: number | null;
  /** The whole estimate, engines included. A port scan beside web checks is
   *  left out: its connection attempts are no requests, and are in `limits`. */
  estimate: number | null;
  /** The API says the estimate is above the budget: it stops there. */
  overBudget: boolean;
  /** What holds it in, a few words each, the binding bound first: "Up to 612
   *  requests", "5,000 requests" (the budget) and the engines' time limits,
   *  "1,068 connection attempts". What an approval's card says, and what the
   *  plan's own Limits say first. */
  limits: string[];
  /** Nuclei's own limits: the most it can send, in how long, how fast. */
  nuclei: { requests: number; seconds: number; rate: number } | null;
  /** ZAP's time limit, and whether it attacks. */
  zap: { seconds: number; active: boolean } | null;
  /** Requests (a range: connection attempts) a second. */
  rate: number | null;
}

const ENGINES = new Set(["nuclei", "zap"]);

/** The attack classes by the names a person approving a round knows them by
 *  (api/app/scanning/families.py). */
export const ATTACK_LABEL: Record<string, string> = {
  active_sql_injection: "SQL injection",
  command_injection: "Command injection",
  brute_force: "Default passwords",
  file_upload_abuse: "File upload",
  api_access_control: "API access control",
  api_input_validation: "API input validation",
  business_flow: "Business flow",
  // Not a class of the engine's: requests a model writes (api/app/ai/composer.py),
  // which a run records beside the classes.
  model_requests: "Requests a model writes",
};

export const attackLabel = (key: string) => ATTACK_LABEL[key] ?? sentenceStart(key.replace(/_/g, " "));

/** A check by the name a person knows it by. */
export const checkLabel = (key: string) => TEST_CLASS[key as TestClass]?.label ?? key;

export const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;

/** "a", "a and b", "a, b and c". */
export function andList(items: string[]): string {
  if (items.length <= 1) return items[0] ?? "";
  return `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`;
}

const sentenceStart = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

/** A time limit as the API's notes say it (api/app/scanning/settings.py,
 *  `format_duration`): "45 s", "15 min", "60 min". */
export function limitDuration(seconds: number): string {
  return seconds < 120 ? `${Math.ceil(seconds)} s` : `${Math.ceil(seconds / 60).toLocaleString()} min`;
}

/** The checks of a port scan: connections, greetings and queries to network
 *  services, no HTTP request (api/app/scanning/netscan.py). */
const NETWORK = new Set(["host_discovery", "network_services"]);

export function planFacts(plan: PlanLike, destructive: boolean): PlanFacts {
  const checks = plan.test_classes ?? [];
  const notes = plan.notes ?? [];
  const discovery = checks.includes("host_discovery");
  // Nothing but connection attempts: a range, or a port scan of one host alone.
  const range = checks.length > 0 && checks.every((c) => NETWORK.has(c));
  // A port scan beside the web checks.
  const portScan = !range && checks.includes("network_services");
  const ports = plan.ports?.length ?? 0;
  const functions = plan.scoped_endpoints?.length ?? 0;
  const given = plan.pages?.length ?? 0;

  const scope = discovery
    ? `Host discovery, then ${plural(ports, "port")} on each host found`
    : range
      ? `A port scan of ${plural(ports, "port")}`
      : functions > 0
      ? `on ${plural(functions, "approved function")}`
      : plan.crawl
        ? `on up to ${plural(plan.crawl_max_pages ?? 0, "page")}, ${plural(plan.crawl_max_depth ?? 0, "link")} deep`
        : given > 0
          ? `on ${plural(given, "page")} earlier rounds found`
          : "on the base address";

  const engines: string[] = [];
  if (checks.includes("nuclei")) engines.push("Nuclei templates");
  if (checks.includes("zap")) engines.push(plan.zap_active ? "a ZAP active scan" : "a ZAP passive scan");
  if (portScan) engines.push(`a port scan of ${plural(ports, "port")}`);

  const forms = plan.input_tests?.forms ?? [];
  const tests = forms.reduce((n, f) => n + (f.cases?.length ?? 0), 0);

  const nucleiRate = plan.nuclei_rate_limit ?? 0;
  const nucleiSeconds = plan.nuclei_timeout_seconds ?? 0;
  const nuclei =
    checks.includes("nuclei") && nucleiRate > 0 && nucleiSeconds > 0
      ? { requests: nucleiRate * nucleiSeconds, seconds: nucleiSeconds, rate: nucleiRate }
      : null;
  const zap =
    checks.includes("zap") && plan.zap_timeout_seconds ? { seconds: plan.zap_timeout_seconds, active: !!plan.zap_active } : null;

  const budget = plan.max_requests ? plan.max_requests : null;
  const whole = plan.estimated_requests ?? null;
  // The API's estimate holds a port scan's attempts too; the budget does not count them.
  const estimate = whole !== null && portScan ? Math.max(0, whole - ports) : whole;
  // Without an engine the estimate is the built-in checks' own: under the
  // budget, it is the nearer bound. With one, the budget binds the built-in
  // checks and each engine stops at its own time limit.
  const within = !nuclei && !zap && estimate !== null && (budget === null || estimate <= budget);
  const limits: string[] = [];
  if (range) {
    if (whole !== null) limits.push(`Up to ${whole.toLocaleString()} connection attempts`);
  } else {
    if (within) limits.push(`Up to ${estimate.toLocaleString()} requests`);
    else if (budget !== null) limits.push(`${budget.toLocaleString()} requests`);
    else if (estimate !== null) limits.push(`Up to ${estimate.toLocaleString()} requests`);
    if (portScan && ports > 0) limits.push(`${ports.toLocaleString()} connection attempts`);
    if (nuclei) limits.push(`Nuclei ${limitDuration(nuclei.seconds)}`);
    if (zap) limits.push(`ZAP ${limitDuration(zap.seconds)}`);
  }

  // A plan says itself whether its port scan asks a silent service what it is
  // (planner.py: service_probes, udp_ports, icmp_discovery). One made before
  // it did opens connections and sends nothing.
  const asks = !!plan.service_probes || (plan.udp_ports?.length ?? 0) > 0;
  const wire = !asks
    ? "TCP connections"
    : plan.icmp_discovery
      ? "TCP connections, service greetings, UDP queries and ICMP echo"
      : "TCP connections, service greetings and UDP queries";
  const logins = plan.network_logins ? "; default credentials at network services" : "";
  const methods = range
    ? `${asks ? wire : "TCP connections only"}${logins}`
    : `${destructive ? "GET, POST and other methods" : "GET, HEAD and OPTIONS"}${portScan ? `, and ${wire}${logins}` : destructive ? "" : " only"}`;
  return {
    range,
    methods,
    checks,
    skipped: plan.skipped_checks ?? [],
    scope,
    engines,
    inputTests: forms.length > 0 ? `${plural(tests, "input test")} on ${plural(forms.length, "form")}` : null,
    destructive,
    changes: destructive ? planChanges(plan) : shoutedClauses(notes).map((title) => ({ title })),
    budget,
    estimate,
    // A port scan the API counted in its estimate does not take the web checks over the budget.
    overBudget: !within && notes.some((n) => /exceeds the request budget/i.test(n)),
    limits,
    nuclei,
    zap,
    rate: plan.rate_per_second ?? null,
  };
}

/** What a state-changing plan does to the target: each attack class with
 *  what it leaves behind, what the API writes in capitals (what is made,
 *  what stays, what is locked), and the engines and forms that write. */
function planChanges(plan: PlanLike): PlanChange[] {
  const notes = plan.notes ?? [];
  const out: PlanChange[] = [];
  const effects = attackEffects(notes);
  for (const dc of plan.destructive_classes ?? []) {
    const said = effects[dc];
    out.push({ title: attackLabel(dc), detail: said ? firstSentence(said) : undefined });
  }
  const posted = (plan.input_tests?.forms ?? []).filter((f) => f.method === "POST").length;
  if (posted > 0) {
    out.push({ title: `${plural(posted, "form")} sent by POST`, detail: "each submission does what the form does" });
  }
  if (plan.zap_active) {
    out.push({ title: "ZAP active scan", detail: "a form sent by POST is sent many times, doing what it does each time" });
  }
  if (plan.zap_active_stored_xss) {
    out.push({ title: "ZAP stored scripting rules", detail: "script text it writes stays on the target" });
  }
  if ((plan.test_classes ?? []).includes("nuclei")) {
    out.push({ title: "Nuclei templates that write", detail: "templates that send POST, PUT, PATCH or DELETE run" });
  }
  const told = out.map((c) => `${c.title} ${c.detail ?? ""}`.toLowerCase());
  for (const clause of shoutedClauses(notes)) {
    if (!told.some((t) => t.includes(clause.toLowerCase()))) out.push({ title: clause });
  }
  // Both keys are turned, whatever this build could name of it.
  if (out.length === 0) out.push({ title: "State-changing requests are allowed" });
  return out;
}

// "…What they still do to the target — active sql injection: …; brute force: …"
const STILL_DO = /What they still do to the target — (.+)$/s;

/** Each attack class's own words on what it does to the target, by key. */
function attackEffects(notes: readonly string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const note of notes) {
    const said = STILL_DO.exec(note)?.[1];
    if (!said) continue;
    // A class's words can hold a ";" of their own: split only before the next class's name.
    for (const part of said.split(/;\s+(?=[a-z][a-z ]*:\s)/)) {
      const at = part.indexOf(": ");
      if (at > 0) out[part.slice(0, at).trim().replace(/ /g, "_")] = part.slice(at + 2).trim();
    }
  }
  return out;
}

/** The first sentence of a class's words, without the end stop. */
function firstSentence(text: string): string {
  const cut = text.search(/\.\s+[A-Z]/);
  return (cut > 0 ? text.slice(0, cut) : text).replace(/[.;\s]+$/, "");
}

// Abbreviations and methods are written in capitals anyway: no warning by themselves.
const ACRONYMS = new Set([
  "API", "CSRF", "CVE", "DELETE", "DNS", "GET", "HEAD", "HTTP", "HTTPS", "ID", "JSON", "OPTIONS", "PATCH",
  "POST", "PUT", "SQL", "SSRF", "TCP", "TLS", "TRACE", "URL", "XML", "XSS", "ZAP",
]);

// Three or more words in capitals in a row, with what may stand between them.
const SHOUT = /(?:\b[A-Z0-9][A-Z0-9'’]*\b[\s,—–-]*){3,}/;

/** The clauses of the notes that the API writes in capitals — what is made
 *  and stays, an account that is locked — each once, in sentence case. */
export function shoutedClauses(notes: readonly string[]): string[] {
  const out: string[] = [];
  for (const note of notes) {
    for (const clause of note.split(/(?<=[.;:])\s+/)) {
      const run = SHOUT.exec(clause)?.[0];
      if (!run) continue;
      const words = run.match(/[A-Z0-9][A-Z0-9'’]*/g) ?? [];
      if (words.filter((w) => /[A-Z]{2,}/.test(w) && !ACRONYMS.has(w)).length < 2) continue;
      const said = sentenceCase(clause.replace(/[.;:\s]+$/, ""));
      if (!out.includes(said)) out.push(said);
    }
  }
  return out;
}

/** "UP TO 3 ACCOUNTS ARE MADE" → "Up to 3 accounts are made": the words in
 *  capitals lowered, abbreviations kept. */
function sentenceCase(text: string): string {
  const lowered = text.replace(/\b[A-Z][A-Z'’]+\b|\bA\b/g, (w) => (ACRONYMS.has(w) ? w : w.toLowerCase()));
  return sentenceStart(lowered.trimStart().replace(/^Destructive:\s*/i, ""));
}

/** The checks as one line reads them: the built-in checks, then the engines. */
export function checkNames(checks: readonly string[]): string[] {
  const own = checks.filter((c) => !ENGINES.has(c)).map(checkLabel);
  const engines = checks.filter((c) => ENGINES.has(c)).map(checkLabel);
  return [...own, ...engines];
}

/** What a scan's plan left out that a reader may look for: destructive
 *  tests, a port scan, a crawl (a range's host discovery is both). */
export function notInPlan(scan: { destructive: boolean; plan: { test_classes?: string[]; crawl?: boolean } }): string[] {
  const checks = scan.plan.test_classes ?? [];
  return [
    !scan.destructive ? "destructive tests" : "",
    !checks.includes("network_services") && !checks.includes("host_discovery") ? "port scan" : "",
    !scan.plan.crawl && !checks.includes("host_discovery") ? "crawl" : "",
  ].filter(Boolean);
}
