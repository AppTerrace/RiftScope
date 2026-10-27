/** Subsequence match with a bonus for word starts. Returns -1 for no match. */
export function score(query: string, text: string): number {
  if (!query) return 0;
  const q = query.toLowerCase();
  const t = text.toLowerCase();
  if (t.startsWith(q)) return 100 - t.length;
  if (t.includes(q)) return 60 - t.indexOf(q);
  let ti = 0;
  let s = 0;
  for (const ch of q) {
    const i = t.indexOf(ch, ti);
    if (i === -1) return -1;
    s += i === 0 || t[i - 1] === " " ? 3 : 1;
    ti = i + 1;
  }
  return s;
}
