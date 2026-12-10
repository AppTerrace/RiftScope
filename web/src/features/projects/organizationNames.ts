import type { Organization } from "@/lib/types";

// Legal forms say nothing about which organization it is: "PT Garuda
// Logistik" and "Garuda Logistik" are compared without them.
const LEGAL_FORMS = new Set(["pt", "tbk", "cv", "persero", "inc", "ltd", "llc", "corp", "co", "gmbh", "plc", "bv"]);

const key = (name: string) =>
  name
    .toLowerCase()
    .normalize("NFKD")
    .split(/[^a-z0-9]+/)
    .filter((word) => word && !LEGAL_FORMS.has(word))
    .join("");

function distance(a: string, b: string): number {
  let row = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const next = [i];
    for (let j = 1; j <= b.length; j++) {
      next[j] = Math.min(row[j]! + 1, next[j - 1]! + 1, row[j - 1]! + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    row = next;
  }
  return row[b.length]!;
}

/** The organization of that name, whatever its capitals and outer spaces. */
export function sameOrganization(name: string, orgs: readonly Organization[]): Organization | null {
  const wanted = name.trim().toLowerCase();
  return wanted ? (orgs.find((o) => o.name.trim().toLowerCase() === wanted) ?? null) : null;
}

/** An organization whose name is so close to a new one that the new one is
 *  probably a slip: the same but for a legal form or punctuation, or a
 *  letter or two apart. */
export function nearOrganization(name: string, orgs: readonly Organization[]): Organization | null {
  const wanted = key(name);
  if (wanted.length < 4) return null;
  const slips = wanted.length >= 8 ? 2 : 1;
  return orgs.find((o) => distance(wanted, key(o.name)) <= slips) ?? null;
}
