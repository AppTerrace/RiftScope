/* A finding a person works on: what its text is called, what the API takes
   and gives for its edits, attachments, CVSS 3.1 rating and imports. Pure
   functions and types, no requests. */
import type { Finding, FindingReference, FindingRow, Severity } from "@/lib/types";

/** The tools an import reads, by the name a person knows them by. */
export const TOOL_NAME: Record<string, string> = {
  burp: "Burp Suite",
  zap: "ZAP",
  nuclei: "Nuclei",
  nessus: "Nessus",
};

export const toolName = (tool: string) => TOOL_NAME[tool] ?? tool;

/** The title a reader is shown: a person's, where they gave an engine's
 *  finding one. */
export function shownTitle(f: Pick<Finding | FindingRow, "title" | "title_override">): string {
  return f.title_override || f.title;
}

/** One file attached to a finding (GET /findings/{id}/attachments). */
export interface FindingAttachment {
  id: string;
  finding_id: string;
  filename: string;
  content_type: string;
  size: number;
  sha256: string;
  caption: string;
  created_at: string;
  /** Who attached it, by name; "" for a client viewer. */
  uploaded_by_name: string;
  /** The retest by hand it is evidence of; null for the finding's own. */
  retest_id?: string | null;
  /** "evidence" of the finding, or "acceptance": the client's signed
   *  acceptance of its risk, which is kept on file and is not evidence. */
  kind?: "evidence" | "acceptance";
  /** In the answer to an upload that asked for masking: how many values
   *  were masked before the file was stored. */
  masked?: number | null;
}

/** The kinds of file the server can mask at upload: text, and a HAR. */
export const canBeMasked = (filename: string): boolean => /\.(txt|log|md|har)$/i.test(filename);

/** What the API accepts as an attachment, for the file chooser. The server
 *  decides by what the file holds. */
export const ATTACHMENT_ACCEPT = ".png,.jpg,.jpeg,.pdf,.txt,.log,.md,.har";
export const ATTACHMENT_MAX_MB = 15;
export const ATTACHMENTS_PER_FINDING = 20;

export const isPicture = (a: Pick<FindingAttachment, "content_type">) =>
  a.content_type === "image/png" || a.content_type === "image/jpeg";

export const attachmentPath = (a: Pick<FindingAttachment, "id" | "finding_id">) =>
  `/api/findings/${a.finding_id}/attachments/${a.id}`;

export function fileSize(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
  return `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

/** The vector the CVSS 3.1 builder starts from: nothing lost, so it scores 0.0. */
export const CVSS31_START = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N";

/** What a CVSS 3.1 base vector scores (GET /cvss31/score). */
export interface Cvss31Score {
  vector: string;
  score: number;
  severity: Severity;
}

/** One result of an imported file, named. */
export interface ImportExample {
  title: string;
  where: string;
  why: string;
  finding_id: string | null;
}

/** What an import did (POST /targets/{id}/findings/import). */
export interface FindingImportResult {
  tool: string;
  filename: string;
  sha256: string;
  parsed: number;
  imported: number;
  already_known: number;
  not_this_target: number;
  refused: number;
  imported_examples: ImportExample[];
  already_known_examples: ImportExample[];
  not_this_target_examples: ImportExample[];
  refused_examples: ImportExample[];
  other_hosts: string[];
}

export const IMPORT_ACCEPT = ".xml,.json,.jsonl,.ndjson,.nessus,.txt";
export const IMPORT_MAX_MB = 30;

/* ── The text a person edits ──────────────────────────────────────────────── */

/** The fields of the edit form, as text. */
export interface FindingText {
  title: string;
  title_override: string;
  description: string;
  severity: Severity;
  cwe: string;
  cve: string;
  owasp_category: string;
  endpoint: string;
  param: string;
  evidence: string;
  steps_to_reproduce: string;
  impact: string;
  tester_remediation: string;
  /** One reference a line: "Title | https://…", or the address alone. */
  references: string;
  test_case_id: string;
}

export function referencesText(refs: FindingReference[] | undefined): string {
  return (refs ?? []).map((r) => (r.title ? `${r.title} | ${r.url}` : r.url)).join("\n");
}

/** The references a text of lines names. A line's last "|" parts its title
 *  from its address. */
export function parseReferences(text: string): FindingReference[] {
  return text
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const at = line.lastIndexOf("|");
      return at < 0
        ? { title: "", url: line }
        : { title: line.slice(0, at).trim(), url: line.slice(at + 1).trim() };
    });
}

export function textOf(f: Finding): FindingText {
  return {
    title: f.title,
    title_override: f.title_override ?? "",
    description: f.description,
    severity: f.severity,
    cwe: f.cwe,
    cve: f.cve,
    owasp_category: f.owasp_category,
    endpoint: f.endpoint,
    param: f.param,
    evidence: f.evidence,
    steps_to_reproduce: f.steps_to_reproduce ?? "",
    impact: f.impact ?? "",
    tester_remediation: f.tester_remediation ?? "",
    references: referencesText(f.tester_references),
    test_case_id: f.test_case_id ?? "",
  };
}

/** The body of PATCH /findings/{id}/text: only what changed, and only the
 *  fields this finding takes. */
export function changedText(f: Finding, form: FindingText): Record<string, unknown> {
  const before = textOf(f);
  const allowed = new Set(f.editable_fields ?? []);
  const body: Record<string, unknown> = {};
  for (const key of Object.keys(form) as (keyof FindingText)[]) {
    if (form[key] === before[key]) continue;
    if (key === "references") {
      if (allowed.has("tester_references")) body.tester_references = parseReferences(form.references);
    } else if (allowed.has(key)) {
      body[key] = form[key];
    }
  }
  return body;
}
