import type { Report } from "@/lib/types";

/** The release fields of a report fixture: a first version, released. */
export const RELEASED: Pick<
  Report,
  "version" | "replaces_report_id" | "superseded" | "status" | "released_at" | "released_by_name" | "releasable" | "sha256" | "digest_origin"
> = {
  version: 1,
  replaces_report_id: null,
  superseded: false,
  status: "released",
  released_at: "2026-11-01T00:00:00Z",
  released_by_name: "Lead",
  releasable: false,
  sha256: "9f86d081884c7d659a2feae0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  digest_origin: "capture",
};

/** The same for a draft the reader may release. */
export const DRAFT: typeof RELEASED = {
  ...RELEASED,
  status: "draft",
  released_at: null,
  released_by_name: "",
  releasable: true,
};
