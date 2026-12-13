import type { ScanRow, ScanStatus } from "@/lib/types";
import { partialResults } from "./coverage";
import { IN_FLIGHT } from "./queue";

/** Runs that have a findings report to compare (a halted or stopped run keeps what it found). */
export const COMPARABLE: ReadonlySet<ScanStatus> = new Set<ScanStatus>(["completed", "killed", "cancelled"]);

/** A line of a scan list: a scan on its own, or a pentest — its rounds,
 *  oldest first, listed as one run that opens to show each round. */
export type ScanEntry = { kind: "scan"; scan: ScanRow } | { kind: "pentest"; id: string; rounds: ScanRow[] };

/** The scans as a list shows them: a pentest's rounds gathered where its
 *  newest round stands. The target's scan history and the Scans page list
 *  them alike. */
export function groupScans(scans: readonly ScanRow[]): ScanEntry[] {
  const byPentest = new Map<string, ScanRow[]>();
  const out: ScanEntry[] = [];
  for (const s of scans) {
    if (!s.pentest_id) {
      out.push({ kind: "scan", scan: s });
      continue;
    }
    let rounds = byPentest.get(s.pentest_id);
    if (!rounds) {
      rounds = [];
      byPentest.set(s.pentest_id, rounds);
      out.push({ kind: "pentest", id: s.pentest_id, rounds });
    }
    rounds.push(s);
  }
  for (const rounds of byPentest.values()) rounds.sort((a, b) => (a.round ?? 0) - (b.round ?? 0));
  return out;
}

export interface PentestSummary {
  /** The round still waiting, queued or running: there is at most one, and
   *  its actions (approve, stop) are the pentest's. */
  open: ScanRow | null;
  /** The round whose status the pentest's line shows. */
  shown: ScanRow;
  partial: boolean;
  /** Each finding once, however many rounds reported it; null before a round ran. */
  findings: number | null;
  requests: number;
  blocked: number;
  /** When it began: the first round's start, or its request. */
  at: string;
}

/** What a pentest's line says of it, read off its rounds (oldest first). */
export function pentestSummary(rounds: readonly ScanRow[]): PentestSummary {
  const open = rounds.find((r) => IN_FLIGHT.has(r.status) || r.status === "awaiting_approval") ?? null;
  const ran = rounds.filter((r) => COMPARABLE.has(r.status));
  const newest = rounds[rounds.length - 1]!;
  // Its status: the open round's; otherwise "Completed" once a round ran to
  // the end — a round rejected after it is not the pentest's state.
  const shown = open ?? [...rounds].reverse().find((r) => r.status === "completed") ?? newest;
  const first = rounds[0]!;
  return {
    open,
    shown,
    partial: !open && rounds.some(partialResults),
    findings: ran.length > 0 ? (first.pentest_findings ?? ran.reduce((n, r) => n + r.findings_total, 0)) : null,
    // A round's count is written when it ends; until then it would read as "sent nothing".
    requests: rounds.filter((r) => !IN_FLIGHT.has(r.status)).reduce((n, r) => n + r.requests_made, 0),
    blocked: rounds.reduce((n, r) => n + r.requests_blocked, 0),
    at: first.started_at ?? first.created_at,
  };
}

/** The scan whose status a line shows: the scan, or the pentest's round. */
export function entryScan(e: ScanEntry): ScanRow {
  return e.kind === "pentest" ? pentestSummary(e.rounds).shown : e.scan;
}

/** "3 rounds". */
export const roundCount = (n: number) => `${n.toLocaleString()} ${n === 1 ? "round" : "rounds"}`;
