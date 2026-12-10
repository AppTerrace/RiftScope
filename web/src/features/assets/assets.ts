/* A project's assets: the read, and what the list keeps in the URL. */
import { api } from "@/lib/api";
import type { AssetList } from "./types";

/** The list's search, filters and sort, in the URL: a filtered list survives a
 *  reload and can be linked to. The project page clears them when it leaves
 *  the tab. */
export const ASSETS_URL = { q: "", kind: "", scope: "", sort: "", dir: "" };

/** A project's assets, under one key. */
export function projectAssetsQuery(projectId: string) {
  return {
    queryKey: ["project", projectId, "assets"],
    queryFn: () => api.get<AssetList>(`/projects/${projectId}/assets`),
  };
}
