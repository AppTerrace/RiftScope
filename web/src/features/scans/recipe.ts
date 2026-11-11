import type { ScanIntensity, ScanProfile, TestClass } from "@/lib/types";
import type { ScanRecipe } from "@/lib/types_scans";

/** A recipe as a form holds it: the rate is the text in its input. */
export interface RecipeDraft {
  profile: ScanProfile;
  intensity: ScanIntensity;
  /** null = the intensity's own checks. */
  checks: TestClass[] | null;
  rate: string;
  useNuclei: boolean;
  /** Extra options. `crawl: true` opts in to the crawl and `zap: true` to ZAP's
   *  passive scan; others are carried through untouched. */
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

export function draftFrom(recipe: ScanRecipe): RecipeDraft {
  return {
    profile: recipe.profile,
    intensity: recipe.intensity === "safe" ? "active" : recipe.intensity,
    checks: recipe.checks,
    rate: recipe.rate_per_second === null ? "" : String(recipe.rate_per_second),
    useNuclei: recipe.use_nuclei,
    options: recipe.options ?? {},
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
    options: draft.options,
  };
}

/** Why the draft cannot be saved ("" = it can). */
export function recipeProblem(draft: RecipeDraft): string {
  const rate = draft.rate.trim() === "" ? null : Number(draft.rate);
  if (rate !== null && !(rate >= 0.1 && rate <= 50)) return "The rate must be between 0.1 and 50";
  if (draft.checks !== null && draft.checks.length === 0 && !draft.useNuclei && draft.options.zap !== true)
    return "Select at least one check";
  return "";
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
  const extra = Object.keys(recipe.options ?? {}).filter((k) => k !== "crawl" && k !== "zap");
  if (extra.length) parts.push(`+ ${extra.join(", ")}`);
  return parts.join(" · ");
}
