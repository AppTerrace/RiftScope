import type { ReportLang } from "@/lib/types";

/** Whose reports these are: the testing firm's identity (Admin). */
export interface ReportIdentity {
  firm_name: string;
  /** What the name falls back to: the organization of the installed license. */
  license_name: string;
  contact_line: string;
  confidentiality: Record<ReportLang, string>;
  cover_text: Record<ReportLang, string>;
  signatories: { name: string; title: string }[];
  has_logo: boolean;
  logo_content_type: string;
  require_separate_releaser: boolean;
  updated_at: string | null;
  updated_by_name: string;
}

/** The texts a person may write for a project's reports. */
export type ReportSection = "executive_summary" | "conclusion" | "limitations";

export interface ReportText {
  revision: string;
  section: ReportSection;
  lang: ReportLang;
  text: string;
  written_by_name: string;
  updated_at: string;
  from_proposal_id: string | null;
}

/** The reporter agent's approved draft, as a text to start from. */
export interface ReportDraft {
  proposal_id: string;
  text: string;
  approved_by_name: string;
  approved_at: string | null;
  mode: string;
}

export interface ProjectTester {
  id: string;
  user_id: string;
  name: string;
  account_role: string;
  role_in_test: string;
  qualifications: string;
}

export interface TesterCandidate {
  id: string;
  name: string;
  role: string;
}

/** Each section: its name, what stands in a report where nobody wrote it,
 *  and how it works (shown behind an ⓘ). */
export const REPORT_SECTIONS: Record<ReportSection, { label: string; unwritten: string; about: string }> = {
  executive_summary: {
    label: "Executive summary",
    unwritten: "Generated from counts",
    about:
      "What you write here stands in the executive and the technical report in place of the sentences made from counts, marked as written by you. Empty, the generated sentences stand as before.",
  },
  conclusion: {
    label: "Conclusion",
    unwritten: "None",
    about:
      "A closing section of the executive and the technical report, marked as written by you. Empty, the reports have no conclusion.",
  },
  limitations: {
    label: "Limitations",
    unwritten: "The engine's records only",
    about:
      "What could not be tested, and why. The technical report always has this section: your text first, then what the engine's own records say was not tested.",
  },
};

export const SECTIONS = Object.keys(REPORT_SECTIONS) as ReportSection[];
export const MAX_REPORT_TEXT = 20000;
