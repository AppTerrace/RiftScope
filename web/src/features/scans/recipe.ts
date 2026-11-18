import type { ScanIntensity, ScanProfile, TestClass } from "@/lib/types";
import type { ScanRecipe } from "@/lib/types_scans";
import { DEFAULT_PORTS, isPortPreset, portsFrom, portsProblem } from "./ports";

/** A recipe as a form holds it: the rate is the text in its input. */
export interface RecipeDraft {
  profile: ScanProfile;
  intensity: ScanIntensity;
  /** null = the intensity's own checks. */
  checks: TestClass[] | null;
  rate: string;
  useNuclei: boolean;
  /** Extra options. `crawl: true` opts in to the crawl, `zap: true` to ZAP's
   *  passive scan and `port_scan: true` to a port scan over `ports` (a preset's
   *  name or a list); others are carried through untouched. */
  options: Record<string, unknown>;
}

export const EMPTY_RECIPE: RecipeDraft = {
  profile: "full",
  intensity: "active",
  checks: null,
  rate: "",
  useNuclei: false,
  options: {},
};

/** What a schedule of a network range starts from: a range is scanned for its
 *  hosts and their services, which is a port scan and nothing else. */
export const RANGE_RECIPE: RecipeDraft = {
  ...EMPTY_RECIPE,
  options: { port_scan: true, ports: DEFAULT_PORTS },
};

/** The ports a draft's port scan asks; the common preset when none are stored. */
export function draftPorts(options: Record<string, unknown>): string {
  return typeof options.ports === "string" ? options.ports : DEFAULT_PORTS;
}

/** A draft's options with the port scan switched on over `ports`, or off:
 *  off stores neither key, like the crawl. */
export function withPortScan(options: Record<string, unknown>, ports: string | null): Record<string, unknown> {
  const rest = Object.fromEntries(Object.entries(options).filter(([k]) => k !== "port_scan" && k !== "ports"));
  return ports === null ? rest : { ...rest, port_scan: true, ports };
}

export function draftFrom(recipe: ScanRecipe): RecipeDraft {
  const options = recipe.options ?? {};
  return {
    profile: recipe.profile,
    intensity: recipe.intensity === "safe" ? "active" : recipe.intensity,
    checks: recipe.checks,
    rate: recipe.rate_per_second === null ? "" : String(recipe.rate_per_second),
    useNuclei: recipe.use_nuclei,
    // In a form, empty ports mean "Custom, nothing typed yet"; stored, they mean the common preset.
    options: "ports" in options ? { ...options, ports: portsFrom(options.ports) } : options,
  };
}

export function recipeBody(draft: RecipeDraft): ScanRecipe {
  const rate = draft.rate.trim() === "" ? null : Number(draft.rate);
  return {
    profile: draft.profile,
    intensity: draft.intensity,
    checks: draft.checks,
    rate_per_second: rate,
    use_nuclei: draft.useNuclei,
    options:
      typeof draft.options.ports === "string"
        ? { ...draft.options, ports: draft.options.ports.trim() }
        : draft.options,
  };
}

/** Why the draft cannot be saved ("" = it can). */
export function recipeProblem(draft: RecipeDraft): string {
  const rate = draft.rate.trim() === "" ? null : Number(draft.rate);
  if (rate !== null && !(rate >= 0.1 && rate <= 50)) return "The rate must be between 0.1 and 50";
  if (
    draft.checks !== null &&
    draft.checks.length === 0 &&
    !draft.useNuclei &&
    draft.options.zap !== true &&
    draft.options.port_scan !== true
  )
    return "Select at least one check";
  if (draft.options.port_scan === true) return portsProblem(draftPorts(draft.options));
  return "";
}

/** A recipe's port scan in a few words: "Port scan", or with what it asks
 *  when that is not the common preset. */
function portScanSummary(options: Record<string, unknown>): string {
  const ports = portsFrom(options.ports);
  if (ports === DEFAULT_PORTS) return "Port scan";
  return isPortPreset(ports) ? `Port scan (${ports})` : "Port scan (custom ports)";
}

/** One line for a list: "Full · Passive · 3 checks · 1 req/s · Nuclei". */
export function recipeSummary(
  recipe: ScanRecipe,
  labels: { profile: Record<ScanProfile, { label: string }>; intensity: Record<ScanIntensity, { label: string }> },
): string {
  const parts = [labels.profile[recipe.profile].label, labels.intensity[recipe.intensity].label];
  if (recipe.checks) parts.push(`${recipe.checks.length} check${recipe.checks.length === 1 ? "" : "s"}`);
  if (recipe.rate_per_second !== null) parts.push(`${recipe.rate_per_second} req/s`);
  if (recipe.use_nuclei) parts.push("Nuclei");
  if (recipe.options?.zap === true) parts.push("ZAP");
  if (recipe.options?.crawl === true) parts.push("crawl");
  if (recipe.options?.port_scan === true) parts.push(portScanSummary(recipe.options));
  // The ports of a port scan that is off say nothing on their own.
  const known = new Set(["crawl", "zap", "port_scan", "ports"]);
  const extra = Object.keys(recipe.options ?? {}).filter((k) => !known.has(k));
  if (extra.length) parts.push(`+ ${extra.join(", ")}`);
  return parts.join(" · ");
}
