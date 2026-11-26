import type { TargetRow } from "./types_ext";

/** One answer to "can this target be scanned now?", in place of separate
 *  Verification, Status and Gate columns and badges: a short label for a chip,
 *  a tone, and the reasons for its ⓘ (the gate's own words where it gives any). */
export type TargetStateKey =
  | "ready"
  | "app"
  | "project_closed"
  | "retired"
  | "needs_verification"
  | "project_draft"
  | "outside_window"
  | "not_marked_ready"
  | "locked";

export interface TargetState {
  key: TargetStateKey;
  label: string;
  /** accent: it can be scanned; warning: someone can unlock it; neutral: it is over. */
  tone: "accent" | "warning" | "neutral";
  reasons: string[];
}

export type TargetStateInput = Pick<
  TargetRow,
  "type" | "status" | "verification_status" | "project_status" | "window_open" | "actionable" | "gate_reasons"
>;

/** A mobile app has no scanning gate: its builds are uploaded and analysed. */
export function isAppTarget(t: Pick<TargetRow, "type">): boolean {
  return t.type === "mobile_app";
}

export function targetState(t: TargetStateInput): TargetState {
  const reasons = t.gate_reasons.filter(Boolean);
  if (isAppTarget(t)) {
    return { key: "app", label: "Static analysis", tone: "neutral", reasons };
  }
  if (t.actionable) {
    return {
      key: "ready",
      label: "Ready to scan",
      tone: "accent",
      reasons: reasons.length > 0 ? reasons : ["Every authorization check passes."],
    };
  }
  const why = (fallback: string) => (reasons.length > 0 ? reasons : [fallback]);
  if (t.project_status === "closed") {
    return { key: "project_closed", label: "Project closed", tone: "neutral", reasons: why("Its project is closed.") };
  }
  if (t.status === "retired") {
    return { key: "retired", label: "Retired", tone: "neutral", reasons: why("This target was retired.") };
  }
  if (t.verification_status !== "verified") {
    return {
      key: "needs_verification",
      label: "Needs verification",
      tone: "warning",
      reasons: why("Ownership is not verified yet."),
    };
  }
  if (t.project_status === "draft") {
    return {
      key: "project_draft",
      label: "Project not active",
      tone: "warning",
      reasons: why("Its project is still a draft."),
    };
  }
  if (!t.window_open) {
    return {
      key: "outside_window",
      label: "Outside its window",
      tone: "neutral",
      reasons: why("The project's authorization window is not open."),
    };
  }
  if (t.status !== "ready") {
    return {
      key: "not_marked_ready",
      label: "Not marked ready",
      tone: "warning",
      reasons: why("Mark it ready once it is verified."),
    };
  }
  return { key: "locked", label: "Locked", tone: "warning", reasons: why("An authorization check does not pass.") };
}
