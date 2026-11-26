/* Calendar days as the API takes them ("2027-02-26"). */

/** The day `months` from `from` (today), at noon so no time zone moves it. */
export function monthsAhead(months: number, from = new Date()): string {
  const d = new Date(from.getFullYear(), from.getMonth() + months, from.getDate(), 12);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}
