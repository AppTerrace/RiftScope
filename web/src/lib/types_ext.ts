import type { Target } from "./types";

export interface TargetRow extends Target {
  engagement_name: string;
  engagement_status: "draft" | "active" | "closed";
  window_open: boolean;
  actionable: boolean;
  gate_reasons: string[];
}
