const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: "auto", style: "short" });

const STEPS: [Intl.RelativeTimeFormatUnit, number][] = [
  ["year", 365 * 24 * 3600],
  ["month", 30 * 24 * 3600],
  ["week", 7 * 24 * 3600],
  ["day", 24 * 3600],
  ["hour", 3600],
  ["minute", 60],
];

export function relativeTime(iso: string | null, now = Date.now()): string {
  if (!iso) return "Never";
  const secs = (new Date(iso).getTime() - now) / 1000;
  if (Math.abs(secs) < 45) return "Just now";
  for (const [unit, size] of STEPS) {
    if (Math.abs(secs) >= size) return rtf.format(Math.round(secs / size), unit);
  }
  return rtf.format(Math.round(secs / 60), "minute");
}

export function absoluteTime(iso: string | null): string {
  if (!iso) return "No sign-in recorded";
  return new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" });
}

export function initials(nameOrEmail: string): string {
  const base = nameOrEmail.includes("@") ? nameOrEmail.split("@")[0]! : nameOrEmail;
  const parts = base.split(/[\s._-]+/).filter(Boolean);
  const chars = parts.length > 1 ? parts[0]![0]! + parts[1]![0]! : base.slice(0, 2);
  return chars.toUpperCase();
}

/** A target's base URL without the default https:// scheme, so IPs and ports read at a glance. */
export function displayAddress(baseUrl: string): string {
  return baseUrl.replace(/^https:\/\//, "");
}
