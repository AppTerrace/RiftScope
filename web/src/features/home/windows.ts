import { windowPhase } from "@/lib/format";
import type { Project } from "@/lib/types";
import { inWords, shortDate } from "./format";

/** What a draft still lacks before it can be activated; null when nothing. */
export function draftMissing(p: Pick<Project, "roe_document" | "roe_signed_by" | "roe_signed_on">): string | null {
  if (!p.roe_document) return "Rules of Engagement not uploaded";
  if (!p.roe_signed_by || !p.roe_signed_on) return "Signer of the Rules of Engagement not recorded";
  return null;
}

export interface WindowRow {
  project: Project;
  line: string;
  /** A window about to close, or closed on an active project. */
  warn: boolean;
  missing: string | null;
  /** Sorts open windows first, the soonest to close first. */
  order: number;
}

/** Where each project's window stands, for the projects not closed. */
export function windowRows(projects: readonly Project[], now: number): WindowRow[] {
  const rows: WindowRow[] = [];
  for (const p of projects) {
    if (p.status === "closed") continue;
    const start = Date.parse(p.window_start);
    const end = Date.parse(p.window_end);
    if (p.status === "draft") {
      const missing = draftMissing(p);
      rows.push({
        project: p,
        line: `Draft · opens ${shortDate(p.window_start, now)}${missing ? "" : " · ready to activate"}`,
        warn: false,
        missing,
        order: 3e15 + start,
      });
      continue;
    }
    const w = windowPhase(p.window_start, p.window_end, now);
    if (w.phase === "open") {
      rows.push({
        project: p,
        line: `Open · closes ${shortDate(p.window_end, now)} (${inWords(p.window_end, now)})`,
        warn: w.soon,
        missing: null,
        order: end,
      });
    } else if (w.phase === "upcoming") {
      rows.push({
        project: p,
        line: `Active · opens ${shortDate(p.window_start, now)} (${inWords(p.window_start, now)})`,
        warn: false,
        missing: null,
        order: 1e15 + start,
      });
    } else {
      rows.push({
        project: p,
        line: `Window closed ${shortDate(p.window_end, now)} · nothing can be scanned`,
        warn: true,
        missing: null,
        order: 2e15 + end,
      });
    }
  }
  return rows.sort((a, b) => a.order - b.order);
}

/** The open window that closes first: "Q4 External Assessment closes in 18
 *  days". Null when no window is open. */
export function nearestClosing(projects: readonly Project[], now: number): string | null {
  const open = projects
    .filter((p) => p.status === "active" && windowPhase(p.window_start, p.window_end, now).phase === "open")
    .sort((a, b) => Date.parse(a.window_end) - Date.parse(b.window_end))[0];
  return open ? `${open.name} closes ${inWords(open.window_end, now)}.` : null;
}
