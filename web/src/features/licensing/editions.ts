/* Words for editions, terms, features and limits. Which edition includes what
   is the server's matrix (api/app/entitlements.py), read from GET
   /system/entitlements; only the names live here. */
import type { Edition, Entitlements, Feature, LicenseTerm, LimitKey } from "@/lib/types_ext";

export const EDITION_LABEL: Record<Edition, string> = {
  community: "Community",
  standard: "Standard",
  professional: "Professional",
  enterprise: "Enterprise",
  // A license issued before editions.
  legacy: "Licensed",
};

/** What a sentence calls the license in force: "Community", or for a license
 *  from before editions, "This license". */
export function licenseName(e: Entitlements): string {
  return e.edition === "legacy" ? "This license" : e.edition_label;
}

/** An edition's name; one this build does not know reads as the server sent it. */
export function editionLabel(edition: string): string {
  return (EDITION_LABEL as Partial<Record<string, string>>)[edition] ?? edition;
}

/** Each edition adds to the one before it. */
export const EDITION_RANK: Record<Edition, number> = {
  community: 0,
  standard: 1,
  professional: 2,
  enterprise: 3,
  legacy: 3,
};

/** "1 day", "12 days". */
export function days(n: number): string {
  return `${n} day${n === 1 ? "" : "s"}`;
}

export const TERM_LABEL: Record<LicenseTerm, string> = {
  subscription: "Subscription",
  perpetual: "Perpetual",
  trial: "Trial",
  engagement: "Engagement",
};

/** Features in the order the Licensing page lists them. `plural` keeps the
 *  sentence a marker's tooltip makes ("API tokens need …") grammatical. */
export const FEATURES: { key: Feature; label: string; plural?: boolean }[] = [
  { key: "scan", label: "Scanning and retests", plural: true },
  { key: "reports", label: "Reports", plural: true },
  { key: "reports.unwatermarked", label: "Reports without a watermark", plural: true },
  { key: "scan.authenticated", label: "Authenticated scanning" },
  { key: "scan.nuclei", label: "The Nuclei engine" },
  { key: "scan.zap", label: "ZAP passive scans", plural: true },
  { key: "scan.destructive", label: "Destructive testing" },
  { key: "scan.schedules", label: "Scheduled scans", plural: true },
  { key: "api_tokens", label: "API tokens", plural: true },
  { key: "agent_access", label: "Agent access" },
  { key: "notifications", label: "Notifications", plural: true },
  { key: "content.updates", label: "Definition updates", plural: true },
  { key: "focus", label: "Focus scans and function catalogs", plural: true },
  { key: "trackers", label: "Issue-tracker sync" },
  { key: "ai.models", label: "Model-backed AI proposals", plural: true },
  { key: "sso.provisioning", label: "Creating users at their first SSO sign-in" },
  { key: "client_portal", label: "Client viewer accounts", plural: true },
  { key: "mobile", label: "Mobile app analysis" },
];

const FEATURE = new Map(FEATURES.map((f) => [f.key, f]));

export const LIMITS: { key: LimitKey; label: string; noun: string }[] = [
  { key: "seats", label: "Tester seats", noun: "tester seats" },
  { key: "active_targets", label: "Active targets", noun: "active targets" },
  { key: "concurrent_scans", label: "Concurrent scans", noun: "concurrent scans" },
  { key: "organizations", label: "Organizations", noun: "organizations" },
];

/** Sold as an add-on to Standard and Professional; part of Enterprise. */
const ADD_ON: Partial<Record<string, string>> = { mobile: "Mobile add-on" };

export function addOnLabel(key: string): string {
  return ADD_ON[key] ?? key;
}

/** The edition a feature needs, as its marker reads: "Professional", or for a
 *  feature also sold as an add-on, "Enterprise or Mobile add-on". */
export function neededLabel(feature: Feature, edition: Edition): string {
  const addOn = ADD_ON[feature];
  return addOn ? `${editionLabel(edition)} or ${addOn}` : editionLabel(edition);
}

/** Why a feature is not available: "API tokens need Standard or above.
 *  This install runs Community." */
export function featureReason(feature: Feature, edition: Edition, current: Entitlements): string {
  const addOn = ADD_ON[feature];
  const where = addOn
    ? `${editionLabel(edition)} or the ${addOn}`
    : edition === "enterprise"
      ? "Enterprise"
      : `${editionLabel(edition)} or above`;
  const now =
    current.edition === "legacy"
      ? "This license does not include it."
      : `This install runs ${current.edition_label}.`;
  const f = FEATURE.get(feature);
  return `${f?.label ?? feature} ${f?.plural ? "need" : "needs"} ${where}. ${now}`;
}

/** The highest of the editions some features need, or null for none. */
export function highestEdition(editions: (Edition | null)[]): Edition | null {
  let top: Edition | null = null;
  for (const e of editions) if (e && (top === null || (EDITION_RANK[e] ?? 0) > (EDITION_RANK[top] ?? 0))) top = e;
  return top;
}
