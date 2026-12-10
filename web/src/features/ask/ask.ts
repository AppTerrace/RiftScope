/* Ask, apart from the component that shows it: where a record's page is, an
   answer's text cut into words and the records it names, and what each state
   in which nothing answers is called. */
import { scanPath, targetPath } from "@/lib/nav";
import type { AgentKind, AskMessage, AskRecord, AskRecordKind, AskState, AskSuggestion } from "@/lib/types_ext";

/** The panel's part of the URL: the open conversation. A page that holds the
 *  panel in a tab clears it when another tab opens. */
export const ASK_URL = { conversation: "" };

export const askKeys = {
  status: (projectId: string) => ["ask", "status", projectId] as const,
  list: (projectId: string, targetId?: string) => ["ask", "conversations", projectId, targetId ?? ""] as const,
  one: (id: string) => ["ask", "conversation", id] as const,
};

export const RECORD_KIND: Record<AskRecordKind, string> = {
  finding: "Finding",
  scan: "Scan",
  target: "Target",
  pentest: "Pentest",
  project: "Project",
};

/** Where a record's page is; null where it has none (a pentest whose target
 *  is not known: it is on that target's page). */
export function recordPath(r: Pick<AskRecord, "kind" | "id" | "target_id">): string | null {
  switch (r.kind) {
    case "finding":
      return `/findings/${r.id}`;
    case "scan":
      return scanPath(r.id);
    case "target":
      return targetPath("", r.id);
    case "project":
      return `/projects/${r.id}`;
    case "pentest":
      return r.target_id ? `${targetPath("", r.target_id)}?tab=runs` : null;
  }
}

/** A piece of an answer: words, or a record it names. */
export type Piece = { text: string } | { record: AskRecord };

// The one form an answer names a record in (api/app/ai/ask/citations.py).
const REFERENCE = /\[(finding|scan|target|pentest|project):\s*([0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})\s*\]/g;

/** An answer's text in order: its words, and in place of each reference the
 *  record it names. The server has already removed every reference to a
 *  record that was not read; one that is not among `records` all the same is
 *  shown as its kind, without a link. */
export function pieces(text: string, records: AskRecord[]): Piece[] {
  const byKey = new Map(records.map((r) => [`${r.kind}:${r.id.toLowerCase()}`, r]));
  const out: Piece[] = [];
  let at = 0;
  for (const found of text.matchAll(REFERENCE)) {
    const [whole, kind, id] = found as unknown as [string, AskRecordKind, string];
    if (found.index > at) out.push({ text: text.slice(at, found.index) });
    const record = byKey.get(`${kind}:${id.toLowerCase()}`);
    out.push(record ? { record } : { text: RECORD_KIND[kind].toLowerCase() });
    at = found.index + whole.length;
  }
  if (at < text.length) out.push({ text: text.slice(at) });
  return out;
}

const SUGGEST: Partial<Record<AgentKind, string>> = {
  triage: "Propose a rating",
  remediation: "Propose fix advice",
  compliance: "Propose a compliance mapping",
  round_designer: "Propose the next round",
};

/** What a suggestion's button says: the proposal it would ask for. */
export const suggestionAction = (s: AskSuggestion): string => SUGGEST[s.agent] ?? "Propose";
export const suggestionKey = (s: AskSuggestion): string => `${s.agent}:${s.subject_id}`;

/** What each state in which no model answers is called. Why, and the setting
 *  that would change it, are the server's words. */
export const STATE_TITLE: Record<Exclude<AskState, "ready">, string> = {
  disabled: "The AI layer is switched off",
  misconfigured: "The model's configuration does not hold here",
  no_model: "No model is configured to answer questions",
  not_licensed: "Answers by a model are not in this edition",
  level: "The AI level is below Half",
  project_level: "This project's AI level is below Half",
  cap: "This month's cap is used up",
};

/** The page on which the setting behind a state is changed, and what
 *  somebody must hold to change it there. None for a server's own setting. */
export function settingPage(
  state: AskState,
  projectId: string,
): { to: string; label: string; permission: string } | null {
  switch (state) {
    case "no_model":
    case "misconfigured":
    case "level":
    case "cap":
      return { to: "/admin/ai-settings", label: "AI settings", permission: "system:manage" };
    case "not_licensed":
      return { to: "/admin/licensing", label: "Licensing", permission: "system:manage" };
    case "project_level":
      return { to: `/projects/${projectId}?tab=settings`, label: "Project settings", permission: "projects:manage" };
    default:
      return null;
  }
}

const n = (count: number, one: string, many = `${one}s`) => `${count.toLocaleString()} ${count === 1 ? one : many}`;

/** What stands under an answer, as states and counts: which model, whether
 *  what it read left the installation, how much it read and how much was
 *  masked or held back first. */
export function answerFacts(a: AskMessage): string[] {
  return [
    a.model || "model",
    a.left_installation ? "Left this installation" : "Stayed in this installation",
    n(a.tool_calls, "reading"),
    ...(a.masked > 0 ? [`${n(a.masked, "value")} masked`] : []),
    ...(a.withheld > 0 ? [`${n(a.withheld, "part")} of the design withheld`] : []),
    ...(a.left_out > 0 ? [`${n(a.left_out, "claim")} left out`] : []),
  ];
}

/** A conversation's messages as turns: each question with what came of it. */
export function turns(messages: AskMessage[]): { question: AskMessage; answer: AskMessage | null }[] {
  const out: { question: AskMessage; answer: AskMessage | null }[] = [];
  for (const m of messages) {
    if (m.role === "user") out.push({ question: m, answer: null });
    else if (out.length && out[out.length - 1]!.answer === null) out[out.length - 1]!.answer = m;
  }
  return out;
}
