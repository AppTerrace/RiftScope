/* GET /system/entitlements as the API answers it, per edition (the matrix in
   api/app/entitlements.py), for tests that need the license to say something. */
import type { Edition, Entitlements } from "@/lib/types_ext";

const COMMUNITY = ["reports", "scan"];
const STANDARD = [
  ...COMMUNITY,
  "agent_access",
  "api_tokens",
  "content.updates",
  "notifications",
  "reports.unwatermarked",
  "scan.authenticated",
  "scan.destructive",
  "scan.nuclei",
  "scan.schedules",
  "scan.zap",
];
const PROFESSIONAL = [...STANDARD, "ai.models", "client_portal", "focus", "sso.provisioning", "trackers"];
const FEATURES: Record<string, string[]> = {
  community: COMMUNITY,
  standard: STANDARD,
  professional: PROFESSIONAL,
  enterprise: [...PROFESSIONAL, "mobile"],
};

const NEEDS: Record<string, Edition> = Object.fromEntries([
  ...COMMUNITY.map((f) => [f, "community"]),
  ...STANDARD.filter((f) => !COMMUNITY.includes(f)).map((f) => [f, "standard"]),
  ...PROFESSIONAL.filter((f) => !STANDARD.includes(f)).map((f) => [f, "professional"]),
  ["mobile", "enterprise"],
]);

const LIMITS: Record<string, [number, number, number, number]> = {
  community: [2, 5, 1, 1],
  standard: [5, 50, 2, 1],
  professional: [10, 250, 4, 0],
  enterprise: [0, 0, 0, 0],
};

const LABEL: Record<string, string> = {
  community: "Community",
  standard: "Standard",
  professional: "Professional",
  enterprise: "Enterprise",
};

/** The entitlements of `edition`, nothing in use but one seat and one
 *  organization, then `over`. */
export function entitlements(
  edition: "community" | "standard" | "professional" | "enterprise" = "community",
  over: Partial<Entitlements> = {},
): Entitlements {
  const [seats, targets, scans, orgs] = LIMITS[edition]!;
  const licensed = edition !== "community";
  return {
    edition,
    edition_label: LABEL[edition]!,
    term: licensed ? "subscription" : null,
    state: licensed ? "valid" : "unlicensed",
    licensed,
    activation: licensed ? "not_required" : "none",
    activation_days_left: null,
    features: [...FEATURES[edition]!].sort(),
    limits: {
      seats: { used: 1, max: seats },
      active_targets: { used: 0, max: targets },
      concurrent_scans: { used: 0, max: scans },
      organizations: { used: 1, max: orgs },
    },
    needs: NEEDS,
    watermark: licensed ? null : "RiftScope Community edition",
    message: licensed ? "Licensed to Acme; 365 day(s) remaining" : "",
    expires_at: licensed ? "2027-11-12" : null,
    updates_until: licensed ? "2027-11-12" : null,
    days_to_expiry: licensed ? 365 : null,
    grace_days_left: licensed ? 14 : null,
    ...over,
  };
}
