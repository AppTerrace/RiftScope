import type { ScanRecipe } from "@/lib/types_scans";

export type AttackerKey = "outsider" | "signed_in" | "two_users" | "api";

/** Who the scan attacks as. Each fills the form as a preset does, and says
 *  what it needs of the target. None carries the state-changing opt-in: that
 *  stays a person's own switch, below. */
export const ATTACKERS: { key: AttackerKey; label: string; aside: string; recipe: ScanRecipe }[] = [
  {
    key: "outsider",
    label: "Outsider",
    aside: "no account: what anyone can reach",
    recipe: { profile: "full", intensity: "active", checks: null, rate_per_second: null, use_nuclei: false, options: { crawl: true, render: true } },
  },
  {
    key: "signed_in",
    label: "Signed-in user",
    aside: "one account: what a customer can reach",
    // Thorough's checks at Active's pace: at Thorough's own eight requests a
    // second a sign-in in the scan's browser was seen to fail, and a scan
    // that cannot sign in tests nothing of what this attacker reaches.
    recipe: { profile: "full", intensity: "thorough", checks: null, rate_per_second: 4, use_nuclei: false, options: { crawl: true, render: true } },
  },
  {
    key: "two_users",
    label: "Two users",
    aside: "two accounts: what one can reach of the other's",
    recipe: { profile: "full", intensity: "active", checks: null, rate_per_second: null, use_nuclei: false, options: { crawl: true, render: true } },
  },
  {
    key: "api",
    label: "API with its description",
    aside: "the approved functions of its catalog",
    recipe: { profile: "focus", intensity: "active", checks: null, rate_per_second: null, use_nuclei: false, options: {} },
  },
];
