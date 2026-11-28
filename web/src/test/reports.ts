import type { Report } from "@/lib/types";

/** The release fields of a report fixture: a first version, released. */
export const RELEASED: Pick<
  Report,
  "version" | "replaces_report_id" | "superseded" | "status" | "released_at" | "released_by_name" | "releasable"
> = {
  version: 1,
  replaces_report_id: null,
  superseded: false,
  status: "released",
  released_at: "2026-11-01T00:00:00Z",
  released_by_name: "Lead",
  releasable: false,
};

/** The same for a draft the reader may release. */
export const DRAFT: typeof RELEASED = {
  ...RELEASED,
  status: "draft",
  released_at: null,
  released_by_name: "",
  releasable: true,
};
