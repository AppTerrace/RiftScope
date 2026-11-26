import { targetPath } from "./nav";
import type { TargetRow } from "./types_ext";

/** One answer to "can this target be scanned now?", in place of separate
 *  Verification, Status and Gate columns and badges: a short label for a chip,
 *  a tone, the reasons it opens (the gate's own words where it gives any) and
 *  the filter of the Targets list it falls under. */
export type TargetStateKey =
  | "ready"
  | "app"
  | "project_closed"
  | "retired"
  | "needs_verification"
  | "letter_in_review"
  | "project_draft"
  | "outside_window"
  | "roe_not_covered"
  | "not_marked_ready"
  | "locked";

/** The Targets list's filters, one per state in the chips' own words: every
 *  state but the first three is "Not scannable", so the four add up to All. */
export type TargetFilter = "ready" | "needs_verification" | "letter_in_review" | "not_scannable";

export const TARGET_FILTER_LABEL: Record<TargetFilter, string> = {
  ready: "Ready to scan",
  needs_verification: "Needs verification",
  letter_in_review: "Letter in review",
  not_scannable: "Not scannable",
};

export interface TargetState {
  key: TargetStateKey;
  label: string;
  /** accent: it can be scanned; warning: someone can unlock it; neutral: it is over. */
  tone: "accent" | "warning" | "neutral";
  reasons: string[];
  filter: TargetFilter;
}

export type TargetStateInput = Pick<
  TargetRow,
  "type" | "status" | "verification_status" | "project_status" | "window_open" | "actionable" | "gate_reasons"
> &
  Partial<Pick<TargetRow, "roe_gaps">>;

/** A mobile app has no scanning gate: its builds are uploaded and analysed. */
export function isAppTarget(t: Pick<TargetRow, "type">): boolean {
  return t.type === "mobile_app";
}

function state(
  key: TargetStateKey,
  label: string,
  tone: TargetState["tone"],
  reasons: string[],
  filter: TargetFilter = "not_scannable",
): TargetState {
  return { key, label, tone, reasons, filter };
}

export function targetState(t: TargetStateInput): TargetState {
  const reasons = t.gate_reasons.filter(Boolean);
  if (isAppTarget(t)) {
    return state("app", "Static analysis only", "neutral", reasons);
  }
  if (t.actionable) {
    return state(
      "ready",
      "Ready to scan",
      "accent",
      reasons.length > 0 ? reasons : ["Every authorization check passes."],
      "ready",
    );
  }
  const why = (fallback: string) => (reasons.length > 0 ? reasons : [fallback]);
  if (t.project_status === "closed") {
    return state("project_closed", "Project closed", "neutral", why("Its project is closed."));
  }
  if (t.status === "retired") {
    return state("retired", "Retired", "neutral", why("This target was retired."));
  }
  if (t.verification_status === "pending_review") {
    return state(
      "letter_in_review",
      "Letter in review",
      "warning",
      why("A signed letter waits for a second reviewer."),
      "letter_in_review",
    );
  }
  if (t.verification_status !== "verified") {
    return state(
      "needs_verification",
      "Needs verification",
      "warning",
      why("Ownership is not verified yet."),
      "needs_verification",
    );
  }
  if (t.project_status === "draft") {
    return state("project_draft", "Project not active", "warning", why("Its project is still a draft."));
  }
  if (!t.window_open) {
    return state(
      "outside_window",
      "Outside its window",
      "neutral",
      why("The project's authorization window is not open."),
    );
  }
  if ((t.roe_gaps ?? []).length > 0) {
    return state(
      "roe_not_covered",
      "Not covered by the RoE",
      "warning",
      why("The Rules of Engagement do not cover what testing it takes."),
    );
  }
  if (t.status !== "ready") {
    return state("not_marked_ready", "Not marked ready", "warning", why("Mark it ready once it is verified."));
  }
  return state("locked", "Not scannable", "warning", why("An authorization check does not pass."));
}

/** What lifts a state, and what the reader can do about it now: "who" names
 *  who lifts it (a Lead or Admin, never "a manager"); `action` is the reader's
 *  own way to it, when they may. Nothing for a state that is over. */
export interface StateFix {
  who: string | null;
  action: { label: string; to: string } | null;
}

export type StateFixTarget = Pick<TargetRow, "id" | "project_id"> &
  Partial<Pick<TargetRow, "can_approve_letter" | "letter_uploaded_by_name">>;

export function stateFix(
  t: StateFixTarget,
  key: TargetStateKey,
  can: (permission: string) => boolean,
): StateFix {
  const settings = `${targetPath(t.project_id, t.id)}?tab=settings`;
  const project = `/projects/${t.project_id}`;
  const fix = (who: string | null, label: string, to: string, allowed: boolean): StateFix => ({
    who,
    action: allowed ? { label, to } : null,
  });
  switch (key) {
    case "ready":
      return fix(null, "New scan", `/scans?new=1&target=${t.id}`, can("scans:run"));
    case "needs_verification":
      return fix("A Lead or Admin verifies it", "Verify", settings, can("targets:verify"));
    case "letter_in_review":
      return fix(
        t.letter_uploaded_by_name
          ? `Uploaded by ${t.letter_uploaded_by_name} · a second Lead or Admin approves it`
          : "A second Lead or Admin approves it",
        "Review the letter",
        settings,
        !!t.can_approve_letter,
      );
    case "project_draft":
      return fix("A Lead or Admin activates the project", "Open the project", project, can("projects:manage"));
    case "outside_window":
      return fix("A Lead or Admin moves the project's window", "Open the project", project, can("projects:manage"));
    case "roe_not_covered":
      return fix(
        "If the signed RoE covers it, a Lead or Admin records that on the project",
        "Project settings",
        `${project}?tab=settings`,
        can("projects:manage"),
      );
    case "not_marked_ready":
      return fix("A Lead or Admin marks it ready", "Mark ready", settings, can("targets:manage"));
    default:
      return { who: null, action: null };
  }
}
