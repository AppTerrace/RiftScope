/* What a project needs before it can be activated, and before its first scan;
   how its window stands; and what its row in the list says it needs. Pure
   functions, shared by the project's page and the projects list. */
import { daySpan, relativeTime, windowPhase } from "@/lib/format";
import type { Project, ProjectRow } from "@/lib/types";
import type { TargetSummary } from "@/lib/types_ext";

/* ── Activation ──────────────────────────────────────────────────────────── */

/** A part of the signed Rules of Engagement: activation needs all three. */
export type RoePart = "document" | "signer" | "date";

type RoeFields = Pick<Project, "roe_document" | "roe_signed_by" | "roe_signed_on">;

export function roeParts(e: RoeFields): RoePart[] {
  return [
    !e.roe_document && ("document" as const),
    !e.roe_signed_by.trim() && ("signer" as const),
    !e.roe_signed_on && ("date" as const),
  ].filter((x): x is RoePart => !!x);
}

const PART_WORDS: Record<RoePart, string> = {
  document: "the signed document",
  signer: "who signed it",
  date: "the date it was signed",
};

/** "a, b and c". */
export function inWords(items: string[]): string {
  return items.length <= 1 ? (items[0] ?? "") : `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`;
}

/** What the Rules of Engagement still lack, in words: "the signed document,
 *  who signed it and the date it was signed". "" when nothing is missing. */
export function roeMissingWords(e: RoeFields): string {
  return inWords(roeParts(e).map((p) => PART_WORDS[p]));
}

/** Why a draft cannot be activated yet, for its Activate button
 *  ("Activate · the RoE is missing"); null once it can be. */
export function activationBlocker(e: RoeFields): string | null {
  const missing = roeParts(e);
  if (missing.length === 0) return null;
  if (missing.includes("document")) return "the RoE is missing";
  if (missing.length === 2) return "the signer and date are missing";
  return missing[0] === "signer" ? "the signer is missing" : "the signing date is missing";
}

/* ── The window ──────────────────────────────────────────────────────────── */

/** How the window stands for the project: a closed project is closed
 *  whatever its dates, and a draft's open window does not let anything run. */
export function windowState(
  e: Pick<Project, "status" | "window_start" | "window_end">,
  now = Date.now(),
): { label: string; tone: "accent" | "outline" } {
  if (e.status === "closed") return { label: "Project closed", tone: "outline" };
  const w = windowPhase(e.window_start, e.window_end, now);
  if (w.phase === "upcoming") return { label: "Not yet open", tone: "outline" };
  if (w.phase === "closed") return { label: "Ended", tone: "outline" };
  return e.status === "active" ? { label: "Open now", tone: "accent" } : { label: "Open, not active", tone: "outline" };
}

/** Where the window stands, in a few words: "opens in 7 wk.", "closes in 3
 *  days", "ended 2 days ago". Nothing for a closed project. */
export function windowWhen(
  e: Pick<Project, "status" | "window_start" | "window_end">,
  now = Date.now(),
): string | null {
  if (e.status === "closed") return null;
  const w = windowPhase(e.window_start, e.window_end, now);
  return w.phase === "closed" ? `ended ${relativeTime(e.window_end, now)}` : w.label;
}

/** The window for a header or a row: "12 Jan – 6 Feb 2027 · opens in 7 wk." */
export function windowLine(e: Pick<Project, "status" | "window_start" | "window_end">, now = Date.now()): string {
  const when = windowWhen(e, now);
  return [daySpan(e.window_start, e.window_end), when].filter(Boolean).join(" · ");
}

/** A moment as a datetime-local input shows it: on the browser's clock, to the minute. */
export function toLocalInput(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** Caught before the round trip; the API holds to the same rule. */
export function windowProblem(start: string, end: string): string | null {
  return start && end && new Date(end) <= new Date(start) ? "Must be after the window opens." : null;
}

/* ── Before the first scan ───────────────────────────────────────────────── */

/** What the Rules of Engagement authorize on the network, recorded on the
 *  project. */
export type NetworkGrant = "allow_private_ips" | "allow_port_scan";

export const NETWORK_GRANT: Record<NetworkGrant, { label: string; short: string; hint: string; on: string; off: string }> = {
  allow_private_ips: {
    label: "Allow private and internal addresses",
    short: "Private and internal addresses",
    hint: "10.x, 172.16–31.x, 192.168.x and loopback",
    on: "Private and internal addresses allowed",
    off: "Private and internal addresses no longer allowed",
  },
  allow_port_scan: {
    label: "Allow port scans",
    short: "Port scans",
    hint: "TCP ports of a target's host, and network ranges",
    on: "Port scans allowed",
    off: "Port scans no longer allowed",
  },
};

export const NETWORK_GRANTS = Object.keys(NETWORK_GRANT) as NetworkGrant[];

/** An IPv4 address's four numbers, or null. */
function ipv4(text: string): number[] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  if (!m) return null;
  const n = m.slice(1).map(Number);
  return n.every((x) => x <= 255) ? n : null;
}

/** Whether a target's host — an address, or the first address of a range —
 *  is private, internal, loopback or link-local: scanning it needs the
 *  project to allow private addresses. A host name is judged when it is
 *  resolved, at scan time, so it is not one here. */
export function isPrivateHost(hostname: string): boolean {
  const host = hostname.split("/", 1)[0]!.replace(/^\[|\]$/g, "").toLowerCase();
  const v4 = ipv4(host);
  if (v4) {
    const [a, b] = v4 as [number, number, number, number];
    return (
      a === 10 ||
      a === 127 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 169 && b === 254) ||
      a === 0
    );
  }
  if (!host.includes(":")) return false;
  return host === "::1" || host === "::" || /^f[cd]/.test(host) || /^fe[89ab]/.test(host);
}

/** What stands between the project and its first scan, as warnings: no
 *  targets yet, targets whose ownership is not verified, and targets the
 *  project's network grants do not cover yet. A mobile app is analysed from
 *  its file, and a retired target is not tested: neither counts. */
export interface FirstScanNeeds {
  noTargets: boolean;
  unverified: TargetSummary[];
  /** Network ranges, which are nothing but a port scan, while port scans are not allowed. */
  ranges: TargetSummary[];
  /** Targets at private addresses, while private addresses are not allowed. */
  privateTargets: TargetSummary[];
  /** The grants those targets need, in the order Settings lists them. */
  grants: NetworkGrant[];
  count: number;
}

export function firstScanNeeds(
  e: Pick<Project, "allow_port_scan" | "allow_private_ips">,
  targets: readonly TargetSummary[],
): FirstScanNeeds {
  const network = targets.filter((t) => t.type !== "mobile_app" && t.status !== "retired");
  const unverified = network.filter((t) => t.verification_status !== "verified");
  const ranges = e.allow_port_scan ? [] : network.filter((t) => t.type === "network_range");
  const privateTargets = e.allow_private_ips ? [] : network.filter((t) => isPrivateHost(t.hostname));
  const grants = NETWORK_GRANTS.filter((g) =>
    g === "allow_port_scan" ? ranges.length > 0 : privateTargets.length > 0,
  );
  const noTargets = targets.length === 0;
  // One to do for each line the panel shows: what the RoE must cover is one line.
  const count =
    (noTargets ? 1 : 0) + (unverified.length > 0 ? 1 : 0) + (ranges.length > 0 || privateTargets.length > 0 ? 1 : 0);
  return { noTargets, unverified, ranges, privateTargets, grants, count };
}

/* ── What a row of the list needs ────────────────────────────────────────── */

export interface Need {
  key: string;
  label: string;
  /** "warning": a lead has something to do; "neutral": someone else does. */
  tone: "warning" | "accent" | "neutral";
}

const plural = (n: number, one: string, many: string) => `${n.toLocaleString()} ${n === 1 ? one : many}`;

/** What a project in the list waits for, most pressing first. */
export function projectNeeds(e: ProjectRow, now = Date.now()): Need[] {
  if (e.status === "closed") return [];
  const out: Need[] = [];
  if (e.status === "draft") {
    const parts = roeParts(e);
    if (parts.includes("document")) out.push({ key: "roe", label: "RoE missing", tone: "warning" });
    else if (parts.length > 0) out.push({ key: "roe", label: "RoE not signed", tone: "warning" });
    else out.push({ key: "activate", label: "To activate", tone: "accent" });
  } else if (windowPhase(e.window_start, e.window_end, now).phase === "closed") {
    out.push({ key: "window", label: "Window ended", tone: "warning" });
  }
  if (e.unverified_targets) {
    out.push({ key: "unverified", label: plural(e.unverified_targets, "unverified", "unverified"), tone: "warning" });
  }
  if (e.plans_waiting) {
    out.push({ key: "plans", label: plural(e.plans_waiting, "plan waiting", "plans waiting"), tone: "neutral" });
  }
  return out;
}
