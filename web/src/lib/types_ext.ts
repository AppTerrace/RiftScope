import type { Target } from "./types";

export interface TargetRow extends Target {
  engagement_name: string;
  engagement_status: "draft" | "active" | "closed";
  window_open: boolean;
  actionable: boolean;
  gate_reasons: string[];
}

/* ── Phase 7: on-prem & offline ────────────────────────────────────────── */

export type LicenseState = "valid" | "grace" | "expired" | "invalid" | "unlicensed";

export interface LicenseStatus {
  installed: boolean;
  state: LicenseState;
  org: string | null;
  license_id: string | null;
  target_cap: number | null;
  targets_used: number;
  modules: string[];
  issued_at: string | null;
  expires_at: string | null;
  days_to_expiry: number | null;
  grace_days_left: number | null;
  message: string;
}

export interface OfflineBundle {
  id: string;
  bundle_version: string;
  bundle_date: string;
  key_id: string;
  sha256: string;
  counts: Record<string, number>;
  kinds: string[];
  active: boolean;
  created_at: string;
}

export interface OfflineStatus {
  air_gapped: boolean;
  vendor_key_id: string;
  dev_vendor_key: boolean;
  license: LicenseStatus;
  active_bundle: OfflineBundle | null;
}
