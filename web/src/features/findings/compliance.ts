/** Controls in the order they came, gathered under their framework. */
export function byFramework<T extends { framework_label?: string }>(controls: T[]): [string, T[]][] {
  const groups = new Map<string, T[]>();
  for (const c of controls) {
    const label = c.framework_label || "Other";
    groups.set(label, [...(groups.get(label) ?? []), c]);
  }
  return [...groups];
}
