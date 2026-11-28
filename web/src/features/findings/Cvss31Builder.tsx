/* A CVSS 3.1 base-metric editor, like the 4.0 one beside it. A person picks
   the eight metrics; the score is computed by the server, by the
   specification's equations and rounding. */

const METRICS: { key: string; label: string; options: [string, string][] }[] = [
  { key: "AV", label: "Attack vector", options: [["N", "Network"], ["A", "Adjacent"], ["L", "Local"], ["P", "Physical"]] },
  { key: "AC", label: "Attack complexity", options: [["L", "Low"], ["H", "High"]] },
  { key: "PR", label: "Privileges required", options: [["N", "None"], ["L", "Low"], ["H", "High"]] },
  { key: "UI", label: "User interaction", options: [["N", "None"], ["R", "Required"]] },
  { key: "S", label: "Scope", options: [["U", "Unchanged"], ["C", "Changed"]] },
  { key: "C", label: "Confidentiality", options: [["H", "High"], ["L", "Low"], ["N", "None"]] },
  { key: "I", label: "Integrity", options: [["H", "High"], ["L", "Low"], ["N", "None"]] },
  { key: "A", label: "Availability", options: [["H", "High"], ["L", "Low"], ["N", "None"]] },
];

const DEFAULTS: Record<string, string> = { AV: "N", AC: "L", PR: "N", UI: "N", S: "U", C: "N", I: "N", A: "N" };

function parse(vector: string): Record<string, string> {
  const m = { ...DEFAULTS };
  for (const part of vector.split("/")) {
    const [k, v] = part.split(":");
    if (k && v && k in m) m[k] = v;
  }
  return m;
}

function buildVector(metrics: Record<string, string>): string {
  return "CVSS:3.1/" + METRICS.map(({ key }) => `${key}:${metrics[key] ?? DEFAULTS[key]}`).join("/");
}

export function Cvss31Builder({ vector, onChange }: { vector: string; onChange: (v: string) => void }) {
  const metrics = parse(vector);

  function set(key: string, val: string) {
    onChange(buildVector({ ...metrics, [key]: val }));
  }

  return (
    <div className="grid grid-cols-2 gap-x-3 gap-y-2 sm:grid-cols-4">
      {METRICS.map(({ key, label, options }) => (
        <label key={key} className="flex flex-col gap-1">
          <span className="text-2xs text-fg-subtle">{label}</span>
          <select
            value={metrics[key]}
            onChange={(e) => set(key, e.target.value)}
            aria-label={label}
            className="h-7 rounded-[var(--radius-sm)] border border-border bg-surface px-1.5 text-xs text-fg focus-visible:outline-2 focus-visible:outline-[var(--ring)]"
          >
            {options.map(([v, l]) => (
              <option key={v} value={v}>
                {l}
              </option>
            ))}
          </select>
        </label>
      ))}
    </div>
  );
}
