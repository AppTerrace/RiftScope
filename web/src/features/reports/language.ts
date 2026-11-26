import type { ReportLang } from "@/lib/types";

/** A report's language as a person names it: "Indonesian", never the code
 *  ("ID") nor the language's own name. */
export const REPORT_LANGUAGE: Record<ReportLang, string> = {
  en: "English",
  id: "Indonesian",
};

export const REPORT_LANGS = Object.keys(REPORT_LANGUAGE) as ReportLang[];
