import { scanStatusLabel } from "@/features/scans/queue";
import { dateTime } from "@/lib/format";
import { browserZone } from "@/lib/timezones";
import type { ScanSchedule, ScanScheduleBody, ScheduleCadence } from "@/lib/types_scans";

export const WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"] as const;

/** The "when" part of the schedule form. */
export interface CadenceDraft {
  cadence: ScheduleCadence;
  intervalHours: string;
  /** "HH:MM", in `zone`. */
  time: string;
  weekdays: number[];
  /** The IANA zone the time and the days are in. */
  zone: string;
}

/** A new schedule's time is the reader's own: 02:00 means 02:00 where they are. */
export const EMPTY_CADENCE: CadenceDraft = {
  cadence: "daily",
  intervalHours: "24",
  time: "02:00",
  weekdays: [0],
  zone: browserZone(),
};

export function cadenceFrom(s: ScanSchedule): CadenceDraft {
  return {
    cadence: s.cadence,
    intervalHours: String(s.interval_hours ?? 24),
    time: s.time_of_day ?? "02:00",
    weekdays: s.weekdays ?? [0],
    // An interval has no time of day; should it become one, the reader's zone is offered.
    zone: s.cadence === "interval" ? browserZone() : s.timezone || "UTC",
  };
}

/** Why the cadence cannot be saved ("" = it can). */
export function cadenceProblem(d: CadenceDraft): string {
  if (d.cadence === "interval") {
    const n = Number(d.intervalHours);
    return Number.isInteger(n) && n >= 1 && n <= 1440 ? "" : "Between 1 and 1,440 hours";
  }
  if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(d.time)) return "A time as HH:MM";
  if (d.cadence === "weekly" && d.weekdays.length === 0) return "Pick at least one day";
  return "";
}

export function cadenceBody(
  d: CadenceDraft,
): Pick<ScanScheduleBody, "cadence" | "interval_hours" | "time_of_day" | "weekdays" | "timezone"> {
  if (d.cadence === "interval") {
    return {
      cadence: "interval",
      interval_hours: Number(d.intervalHours),
      time_of_day: null,
      weekdays: null,
      timezone: "UTC",
    };
  }
  return {
    cadence: d.cadence,
    interval_hours: null,
    time_of_day: d.time,
    weekdays: d.cadence === "weekly" ? [...d.weekdays].sort((a, b) => a - b) : null,
    timezone: d.zone,
  };
}

/** Whether the signed-in user may record the standing approval, and if not, why. */
export function approvalState(
  s: Pick<ScanSchedule, "approved_by" | "approval_problem" | "second_approver_required" | "changed_by" | "changed_by_name">,
  userId: string | undefined,
): { approved: boolean; canApprove: boolean; reason: string } {
  const approved = !!s.approved_by && !s.approval_problem;
  if (approved) return { approved, canApprove: false, reason: "" };
  if (s.second_approver_required && s.changed_by === userId) {
    return {
      approved,
      canApprove: false,
      reason: "You last changed this schedule — the approval policy requires a second person to approve it.",
    };
  }
  return { approved, canApprove: true, reason: "" };
}

/** When it runs next, in words — or why it will not. */
export function nextRunText(s: ScanSchedule): string {
  if (!s.enabled) return s.last_result === "disabled" ? "Disabled" : "Paused";
  if (!s.approved_by || s.approval_problem) return "Will not run until it is approved";
  return s.next_run_at ? `Next run ${dateTime(s.next_run_at)}` : "Not scheduled";
}

/** How the last firing went, in words. */
export function lastResultText(s: ScanSchedule): string {
  if (s.last_result === "skipped") return `Skipped ${dateTime(s.last_run_at)} · ${s.last_detail}`;
  if (s.last_result === "disabled") return `Disabled itself: ${s.last_detail}`;
  const scan = s.last_scan;
  if (!scan) return "Has not run yet";
  const when = dateTime(scan.finished_at ?? scan.created_at);
  if (scan.status !== "completed") {
    return `Last run ${when} · ${scanStatusLabel(scan)}${scan.error ? ` — ${scan.error}` : ""}`;
  }
  const c = scan.summary?.counts;
  const changes = c
    ? ` — ${c.new} new, ${c.reopened} reopened, ${c.no_longer_observed} no longer observed`
    : "";
  return `Last run ${when} · completed, ${scan.findings_total} finding${scan.findings_total === 1 ? "" : "s"}${changes}`;
}
