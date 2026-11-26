/** The records this person opened last (projects, targets, scans, findings), kept
 *  in this browser only, for the command palette's "Recently opened". */

export type RecentKind = "project" | "target" | "scan" | "finding";

export interface RecentItem {
  kind: RecentKind;
  label: string;
  to: string;
}

const KEY = "rs.recent";
const MAX = 8;

export function recentItems(): RecentItem[] {
  try {
    const raw = window.localStorage.getItem(KEY);
    const list = raw ? (JSON.parse(raw) as unknown) : [];
    return Array.isArray(list)
      ? list.filter((r): r is RecentItem => !!r && typeof r.to === "string" && typeof r.label === "string")
      : [];
  } catch {
    return [];
  }
}

export function rememberRecent(item: RecentItem): void {
  if (!item.label) return;
  try {
    const rest = recentItems().filter((r) => r.to !== item.to);
    window.localStorage.setItem(KEY, JSON.stringify([item, ...rest].slice(0, MAX)));
  } catch {
    // Storage may be unavailable (private mode); recent items are a convenience.
  }
}

/** The kind of record a path shows, if it shows one. */
export function recentKindOf(pathname: string): RecentKind | null {
  if (/^\/projects\/[^/]+$/.test(pathname)) return "project";
  if (/^\/targets\/[^/]+$/.test(pathname)) return "target";
  if (/^\/scans\/[^/]+$/.test(pathname)) return "scan";
  if (/^\/findings\/[^/]+$/.test(pathname) && pathname !== "/findings/rules") return "finding";
  return null;
}
