const STAMP = new Intl.DateTimeFormat("en-GB", {
  day: "numeric",
  month: "short",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  hourCycle: "h23",
});

/** A moment as the app writes it everywhere: "17 Nov 2026, 04:04", in the
 *  reader's own time zone (which is therefore not named). `empty` stands in
 *  for no moment at all. */
export function stamp(iso: string | null | undefined, empty = "Never"): string {
  if (!iso) return empty;
  const at = new Date(iso);
  return Number.isNaN(at.getTime()) ? empty : STAMP.format(at);
}

/** How long something has waited, from `iso` to `now`: "12 min", "3 hr",
 *  "2 days". */
export function waited(iso: string, now = Date.now()): string {
  const minutes = Math.max(0, (now - Date.parse(iso)) / 60_000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${Math.round(minutes)} min`;
  const hours = minutes / 60;
  if (hours < 48) return `${Math.round(hours)} hr`;
  return `${Math.round(hours / 24)} days`;
}
