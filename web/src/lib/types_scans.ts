/* Scan orchestration: change summaries, comparison, schedules and presets.
   Kept out of types.ts so that file stays a small merge surface. */
import type { FindingStatus, Scan, ScanIntensity, ScanProfile, ScanRow, Severity, TestClass } from "./types";

/** A finding as a change summary or a comparison lists it. */
export interface ScanFindingBrief {
  id: string;
  title: string;
  severity: Severity;
  status: FindingStatus;
  endpoint: string;
  cwe: string;
}

/** What a completed scan changed against the target's previous completed scan. */
export interface ScanSummary {
  previous_scan_id: string | null;
  previous_finished_at: string | null;
  counts: {
    new: number;
    reopened: number;
    no_longer_observed: number;
    unchanged: number;
    /** Reported by the previous run but outside what this run looked at. */
    not_checked: number;
  };
  /** Up to 50 of each; the counts carry the totals. */
  new: ScanFindingBrief[];
  reopened: ScanFindingBrief[];
  no_longer_observed: ScanFindingBrief[];
}

export interface ScanComparison {
  a: ScanRow;
  b: ScanRow;
  only_a: ScanFindingBrief[];
  only_b: ScanFindingBrief[];
  both: ScanFindingBrief[];
}

/** What to run — shared by schedules and presets. */
export interface ScanRecipe {
  profile: ScanProfile;
  intensity: ScanIntensity;
  /** null = the intensity's own checks. */
  checks: TestClass[] | null;
  rate_per_second: number | null;
  use_nuclei: boolean;
  /** Options this version does not model yet (e.g. crawl); kept as given. */
  options: Record<string, unknown>;
}

export type ScheduleCadence = "interval" | "daily" | "weekly";

export interface ScanSchedule extends ScanRecipe {
  id: string;
  project_id: string;
  target_id: string;
  name: string;
  cadence: ScheduleCadence;
  interval_hours: number | null;
  /** "HH:MM", UTC. */
  time_of_day: string | null;
  /** 0 = Monday … 6 = Sunday. */
  weekdays: number[] | null;
  cadence_label: string;
  enabled: boolean;
  next_run_at: string | null;
  last_run_at: string | null;
  last_result: "" | "started" | "skipped" | "disabled";
  last_detail: string;
  last_scan: Scan | null;
  created_by: string;
  /** Who last changed what or when it runs — the "requester" for four eyes. */
  changed_by: string;
  changed_by_name: string;
  approved_by: string | null;
  approved_by_name: string | null;
  approved_at: string | null;
  second_approver_required: boolean;
  /** Why the standing approval does not hold right now ("" = it holds). */
  approval_problem: string;
  created_at: string;
  updated_at: string;
}

export interface ScanScheduleBody extends ScanRecipe {
  name: string;
  cadence: ScheduleCadence;
  interval_hours: number | null;
  time_of_day: string | null;
  weekdays: number[] | null;
  enabled: boolean;
}

export interface ScanPreset extends ScanRecipe {
  id: string;
  name: string;
  description: string;
  created_at: string;
  updated_at: string;
}

/* ── Watching a run: its stages, the executors, the monitor ─────────────── */

export type ScanStageState = "pending" | "running" | "done" | "partial" | "failed" | "stopped" | "skipped";

/** One stage of a run. `key` is the name the request log files its requests under. */
export interface ScanStage {
  key: string;
  kind: "auth" | "crawl" | "check" | "engine" | "destructive" | "store";
  state: ScanStageState;
  started_at: string | null;
  /** How long it took; null while it runs, and for a stage that never began. */
  seconds: number | null;
  requests: number;
  detail: string;
}

export type ScanExecutorState = "alive" | "late" | "lost" | "stopped";

/** A process that executes scans, as it last reported itself. */
export interface ScanExecutor {
  owner: string;
  kind: "embedded" | "worker";
  hostname: string;
  pid: number;
  started_at: string;
  last_seen_at: string;
  silent_seconds: number;
  poll_seconds: number;
  running: number;
  state: ScanExecutorState;
}

export interface ScanMonitorRunning {
  id: string;
  project_id: string;
  target_id: string;
  target_hostname: string;
  claimed_by: string | null;
  executor_state: ScanExecutorState | null;
  started_at: string | null;
  running_seconds: number | null;
  stop_requested: boolean;
  reporting: boolean;
  phase: string | null;
  stage: string | null;
  step: number | null;
  steps: number | null;
  sent: number | null;
  budget: number | null;
  silent_seconds: number | null;
  stalled: boolean;
}

export interface ScanMonitorAlert {
  level: "danger" | "warning";
  code: string;
  message: string;
  executor?: string | null;
  scan_id?: string | null;
}

/** GET /system/scan-monitor: whether scanning is healthy right now. */
export interface ScanMonitor {
  generated_at: string;
  ok: boolean;
  mode: "embedded" | "external";
  halted: boolean;
  concurrency: { limit: number; running: number };
  executors: ScanExecutor[];
  queue: { waiting: number; oldest_wait_seconds: number | null; awaiting_approval: number };
  running: ScanMonitorRunning[];
  /** Scans that ended in the last `hours`, by how they ended; `partial` counts completed runs that were partial. */
  recent: { hours: number; partial: number } & Partial<Record<import("./types").ScanStatus, number>>;
  alerts: ScanMonitorAlert[];
}
