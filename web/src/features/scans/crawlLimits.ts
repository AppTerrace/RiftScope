import type { ScanIntensity } from "@/lib/types";
import type { ScanSettings } from "@/lib/types_ext";

/** How far a crawl reads in a scan of `intensity`: Scan configuration keeps a
 *  page cap and a depth for Passive, Active and Thorough each. A server that
 *  names only the one pair (an older one) means it for every intensity. */
export function crawlLimits(
  settings: Partial<ScanSettings>,
  intensity: ScanIntensity,
): { pages: number; depth: number } {
  const active = { pages: settings.crawl_max_pages ?? 0, depth: settings.crawl_max_depth ?? 0 };
  if (intensity === "passive") {
    return {
      pages: settings.crawl_max_pages_passive ?? active.pages,
      depth: settings.crawl_max_depth_passive ?? active.depth,
    };
  }
  if (intensity === "thorough") {
    return {
      pages: settings.crawl_max_pages_thorough ?? active.pages,
      depth: settings.crawl_max_depth_thorough ?? active.depth,
    };
  }
  return active;
}
