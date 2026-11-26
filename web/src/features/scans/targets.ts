import { api } from "@/lib/api";
import type { TargetRow } from "@/lib/types_ext";

/** Every target the signed-in user may see — under the key the Targets page
 *  reads them by, so the two share one cache. */
export const TARGETS_KEY = ["targets"] as const;
export const fetchTargets = () => api.get<TargetRow[]>("/targets");
