import { calendarDate } from "@/lib/format";
import type { Entitlements, LimitKey } from "@/lib/types_ext";
import { LIMITS, licenseName, TERM_LABEL } from "./editions";

export interface LicenseNotice {
  /** Changes when the situation does, so a banner put away comes back then. */
  key: string;
  text: string;
  /** Lost features (expired, invalid) read as danger; grace and limits stay calm. */
  tone: "danger" | "neutral";
}

/** Limits that refuse additions. Concurrent scans only queue, so a busy
 *  install is not warned about them. */
const WARNED: LimitKey[] = ["seats", "active_targets", "organizations"];

/** At 90% or more of a limit, or over it. A limit of one in use is the
 *  edition as designed (Community and Standard have one organization), not a
 *  warning; going over it is. */
function near(u: { used: number; max: number } | undefined): boolean {
  if (!u || u.max <= 0) return false;
  return u.used > u.max || (u.max > 1 && u.used >= u.max * 0.9);
}

/** What the app-wide banner says, or null for no banner: only while the
 *  license is in grace, expired or invalid, or a limit is at 90% or more. */
export function licenseNotice(e: Entitlements | null): LicenseNotice | null {
  if (!e) return null;
  if (e.state === "grace") {
    const n = e.grace_days_left ?? 0;
    return {
      key: `grace:${n}`,
      tone: "neutral",
      text: `The ${e.edition === "legacy" ? "" : `${e.edition_label} `}license has expired: ${n} day${n === 1 ? "" : "s"} of grace left, then RiftScope runs as Community.`,
    };
  }
  if (e.state === "expired") {
    return { key: "expired", tone: "danger", text: "The license has expired: running as Community." };
  }
  if (e.state === "invalid") {
    return { key: "invalid", tone: "danger", text: "The license is not valid: running as Community." };
  }
  const full = LIMITS.filter((l) => WARNED.includes(l.key)).flatMap((l) => {
    const u = e.limits[l.key];
    return u && near(u) ? [`${u.used} of ${u.max} ${l.noun}`] : [];
  });
  if (full.length === 0) return null;
  const list = full.length > 1 ? `${full.slice(0, -1).join(", ")} and ${full.at(-1)}` : full[0];
  const of = e.edition === "legacy" ? licenseName(e) : `${e.edition_label} edition`;
  return { key: `limits:${full.join(",")}`, tone: "neutral", text: `${of}: ${list} in use.` };
}

/** One line for the status bar's tooltip: the edition, its term and how long
 *  it runs, or what the license says when none is in force. */
export function editionSummary(e: Entitlements): string {
  if (e.state === "unlicensed") return `${e.edition_label} edition · no license installed`;
  if (e.state !== "valid" && e.state !== "grace") return e.message || `${e.edition_label} edition`;
  const parts = [`${e.edition_label} edition`];
  if (e.term) parts.push(TERM_LABEL[e.term] ?? e.term);
  if (e.term === "perpetual") {
    if (e.updates_until) parts.push(`updates until ${calendarDate(e.updates_until)}`);
  } else if (e.expires_at) {
    parts.push(`until ${calendarDate(e.expires_at)}`);
  }
  return parts.join(" · ");
}
