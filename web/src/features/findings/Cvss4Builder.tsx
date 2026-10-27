/* A compact CVSS 4.0 base-metric editor. The engine proposes a vector; a human
   adjusts the metrics here and confirms. The score is computed server-side. */

const METRICS: { key: string; label: string; options: [string, string][] }[] = [
  { key: "AV", label: "Attack vector", options: [["N", "Network"], ["A", "Adjacent"], ["L", "Local"], ["P", "Physical"]] },
  { key: "AC", label: "Attack complexity", options: [["L", "Low"], ["H", "High"]] },
  { key: "AT", label: "Attack requirements", options: [["N", "None"], ["P", "Present"]] },
  { key: "PR", label: "Privileges required", options: [["N", "None"], ["L", "Low"], ["H", "High"]] },
  { key: "UI", label: "User interaction", options: [["N", "None"], ["P", "Passive"], ["A", "Active"]] },
  { key: "VC", label: "Confidentiality (VC)", options: [["H", "High"], ["L", "Low"], ["N", "None"]] },
  { key: "VI", label: "Integrity (VI)", options: [["H", "High"], ["L", "Low"], ["N", "None"]] },
  { key: "VA", label: "Availability (VA)", options: [["H", "High"], ["L", "Low"], ["N", "None"]] },
  { key: "SC", label: "Subsequent conf. (SC)", options: [["H", "High"], ["L", "Low"], ["N", "None"]] },
  { key: "SI", label: "Subsequent integ. (SI)", options: [["H", "High"], ["L", "Low"], ["N", "None"]] },
  { key: "SA", label: "Subsequent avail. (SA)", options: [["H", "High"], ["L", "Low"], ["N", "None"]] },
];

const DEFAULTS: Record<string, string> = {
  AV: "N", AC: "L", AT: "N", PR: "N", UI: "N", VC: "N", VI: "N", VA: "N", SC: "N", SI: "N", SA: "N",
};

function parse(vector: string): Record<string, string> {
  const m = { ...DEFAULTS };
  for (const part of vector.split("/")) {
    const [k, v] = part.split(":");
    if (k && v && k in m) m[k] = v;
  }
  return m;
}

function buildVector(metrics: Record<string, string>): string {
  return "CVSS:4.0/" + METRICS.map(({ key }) => `${key}:${metrics[key] ?? DEFAULTS[key]}`).join("/");
}

export function Cvss4Builder({
  vector,
  onChange,
}: {
  vector: string;
  onChange: (v: string) => void;
}) {
  const metrics = parse(vector);

  function set(key: string, val: string) {
    onChange(buildVector({ ...metrics, [key]: val }));
  }

  return (
    <div className="grid grid-cols-2 gap-x-3 gap-y-2 sm:grid-cols-3">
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
