/* What approving a proposal would apply, in full, agent by agent: the
   findings a code review would file, the controls a mapping would write, the
   decisions a catalog triage would take, the tests a design would plan, a
   pentest round's families — and every other field the agent proposed, each
   shown whole. A proposal is a model's output: it is shown as text only. */
import { useQuery } from "@tanstack/react-query";
import { EyeOff } from "lucide-react";
import { Fragment, type ReactNode, useState } from "react";

import { Badge, InfoTip, SeverityBadge, type Severity, Table, Tbody, Td, Th, Thead, Tooltip, Tr } from "@/components/ui";
import { stamp } from "@/features/admin/when";
import { useAuth } from "@/features/auth/useAuth";
import { byFramework } from "@/features/findings/compliance";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { CATALOG_STATUS, DATA_SENSITIVITY, INPUT_TEST } from "@/lib/labels";
import type { DataSensitivity, SpecDocumentDetail } from "@/lib/types";
import type { AgentKind, AiExchange, AiProposal, NamedProposal } from "@/lib/types_ext";

import { isHosted } from "./levels";
import { plainFramework } from "./proposals";

interface ProposedCodeFinding {
  title?: string;
  severity?: string;
  confidence?: string;
  cwe?: string;
  file?: string;
  line?: number | null;
  description?: string;
  evidence?: string;
}

const SEVERITIES = ["critical", "high", "medium", "low", "info"];

/** What an APK code review proposes to file: each finding with where it is in
 *  the code and the lines it rests on. Approving files all of them, so they
 *  are shown — not counted — before anyone approves. */
function ProposedCodeFindings({ proposed }: { proposed: Record<string, unknown> }) {
  const findings = (Array.isArray(proposed.findings) ? proposed.findings : []) as ProposedCodeFinding[];
  if (findings.length === 0) return <p className="text-sm text-fg-muted">The review proposes no findings.</p>;
  return (
    <ul aria-label="Proposed findings" className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
      {findings.map((f, i) => (
        <li key={i} className="space-y-1 px-3 py-2">
          <div className="flex flex-wrap items-center gap-2">
            {SEVERITIES.includes(f.severity ?? "") && <SeverityBadge severity={f.severity as Severity} />}
            <span className="text-sm text-fg">{f.title}</span>
          </div>
          <div className="font-mono text-2xs [overflow-wrap:anywhere] text-fg-subtle">
            {f.file}
            {f.line ? `:${f.line}` : ""}
            {f.cwe ? ` · ${f.cwe}` : ""}
            {f.confidence ? ` · ${f.confidence} confidence` : ""}
          </div>
          {f.description && <p className="text-xs text-fg-muted">{f.description}</p>}
          {f.evidence && (
            <pre className="overflow-x-auto rounded-[var(--radius-sm)] bg-bg-subtle px-2 py-1 font-mono text-2xs text-fg">
              {f.evidence}
            </pre>
          )}
        </li>
      ))}
    </ul>
  );
}

interface ProposedInput {
  key?: string;
  name?: string;
  label?: string;
  kind?: string;
  method?: string;
  path?: string;
  purpose?: string;
  risk?: "low" | "medium" | "high";
  sample?: string | null;
  tests?: string[];
  values?: Record<string, string>;
  why?: string;
}

const RISK_TONE = { high: "danger", medium: "neutral", low: "outline" } as const;

/** What an input-test design proposes, input by input: what each field holds,
 *  how much a broken rule there matters, and the tests of the catalog to send
 *  it. What was not in the catalog, or did not apply, was dropped before the
 *  proposal was stored. */
function ProposedInputTests({ proposed }: { proposed: Record<string, unknown> }) {
  const items = (Array.isArray(proposed.inputs) ? proposed.inputs : []) as ProposedInput[];
  if (items.length === 0) return <p className="text-sm text-fg-muted">The design proposes no tests.</p>;
  return (
    <div className="space-y-1.5">
      <ul aria-label="Proposed input tests" className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
        {items.map((i) => (
          <li key={i.key} className="space-y-1 px-3 py-2">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={RISK_TONE[i.risk ?? "low"]} mono>
                {i.risk ?? "low"}
              </Badge>
              <span className="font-mono text-sm text-fg">{i.name}</span>
              {i.purpose && <span className="text-sm text-fg-muted">{i.purpose}</span>}
              <span className="font-mono text-2xs text-fg-subtle">
                {i.method} {i.path}
                {i.kind ? ` · ${i.kind}` : ""}
                {i.label ? ` · “${i.label}”` : ""}
              </span>
            </div>
            <div className="flex flex-wrap gap-1">
              {(i.tests ?? []).map((t) => (
                <Badge key={t} tone="outline" mono>
                  {INPUT_TEST[t] ?? t}
                </Badge>
              ))}
            </div>
            {/* What of the proposal's own would reach the target: shown, not tucked away. */}
            {(i.sample || Object.keys(i.values ?? {}).length > 0) && (
              <p className="text-xs text-fg [overflow-wrap:anywhere]">
                Proposed values, sent as written:{" "}
                <span className="font-mono">
                  {[
                    ...(i.sample ? [`“${i.sample}” as the valid value`] : []),
                    ...Object.entries(i.values ?? {}).map(([t, v]) => `“${v}” for ${INPUT_TEST[t] ?? t}`),
                  ].join("; ")}
                </span>
              </p>
            )}
            {i.why && <p className="text-xs text-fg-muted">{i.why}</p>}
          </li>
        ))}
      </ul>
      {Number(proposed.post_forms) > 0 &&
        (proposed.post_forms_authorized ? (
          <p role="note" className="border-l-2 border-danger bg-danger-weak px-2.5 py-1.5 text-xs text-fg">
            {String(proposed.post_forms)} of the forms {Number(proposed.post_forms) === 1 ? "is" : "are"} sent by
            POST: the scan this plans submits them — once with valid values, once per test — and each submission
            does what the form does.
          </p>
        ) : (
          <p className="text-xs text-fg-subtle">
            Forms sent by POST are left out: the project does not authorize destructive testing.
          </p>
        ))}
    </div>
  );
}

interface ProposedRoundFamily {
  family: string;
  title?: string;
  does?: string;
  effects?: string;
  both_keys?: boolean;
  tries?: number;
  why?: string;
}

/** What the round designer proposes for a pentest's next round: families of
 *  tests from a fixed list, with why, the pages and forms they go back to —
 *  all found by the engine's own crawl — and what it leaves for a person. */
function ProposedRound({ proposed }: { proposed: Record<string, unknown> }) {
  const families = (Array.isArray(proposed.families) ? proposed.families : []) as ProposedRoundFamily[];
  const pages = (Array.isArray(proposed.pages) ? proposed.pages : []) as { ref: string; path?: string; params?: string[] }[];
  const forms = (Array.isArray(proposed.forms) ? proposed.forms : []) as { ref: string; method?: string; action?: string; fields?: string[] }[];
  const left = (Array.isArray(proposed.left_for_person) ? proposed.left_for_person : []) as string[];
  const cannot = (Array.isArray(proposed.not_available) ? proposed.not_available : []) as { family: string; title?: string; reason?: string }[];
  const pathOf = (url?: string) => {
    try {
      const u = new URL(url ?? "");
      return u.pathname + u.search;
    } catch {
      return url ?? "";
    }
  };
  return (
    <div className="space-y-2">
      {!!proposed.destructive && (
        <p role="note" className="border-l-2 border-danger bg-danger-weak px-2.5 py-1.5 text-xs text-fg">
          It sends state-changing requests under the project&apos;s destructive authorization: each family marked
          state-changing does what it says to the target.
        </p>
      )}
      <ul aria-label="Proposed families of tests" className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
        {families.map((f) => (
          <li key={f.family} className="space-y-0.5 px-3 py-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm font-medium text-fg">{f.title ?? f.family}</span>
              {f.both_keys && (
                <Badge tone="danger" mono>
                  state-changing
                </Badge>
              )}
              {(f.tries ?? 0) > 0 && <span className="font-mono text-2xs text-fg-subtle">run {f.tries}× before</span>}
            </div>
            {f.why && <p className="text-xs text-fg">{f.why}</p>}
            {f.does && <p className="text-xs text-fg-muted">{f.does}.</p>}
            {f.effects && <p className="text-xs text-fg-muted">What it does to the target: {f.effects}.</p>}
          </li>
        ))}
      </ul>
      {pages.length > 0 && (
        <p className="text-xs text-fg-muted [overflow-wrap:anywhere]">
          {proposed.pages_all ? "Every page the rounds found" : `${pages.length} of ${String(proposed.pages_total ?? pages.length)} pages`}
          {": "}
          <span className="font-mono">
            {pages.slice(0, 12).map((p) => p.path).join(", ")}
            {pages.length > 12 ? ` and ${pages.length - 12} more` : ""}
          </span>
        </p>
      )}
      {forms.length > 0 && (
        <p className="text-xs text-fg-muted [overflow-wrap:anywhere]">
          {proposed.forms_all ? "Every form the engine can test" : `${forms.length} of ${String(proposed.forms_total ?? forms.length)} forms`}
          {": "}
          <span className="font-mono">
            {forms.slice(0, 12).map((f) => `${f.method} ${pathOf(f.action)}`).join(", ")}
            {forms.length > 12 ? ` and ${forms.length - 12} more` : ""}
          </span>
        </p>
      )}
      {left.length > 0 && (
        <div>
          <p className="label-mono">Left for a person</p>
          <ul aria-label="Left for a person" className="list-disc pl-4">
            {left.map((x) => (
              <li key={x} className="text-xs text-fg">
                {x}
              </li>
            ))}
          </ul>
        </div>
      )}
      {cannot.length > 0 && (
        <p className="text-xs text-fg-subtle [overflow-wrap:anywhere]">
          Cannot run for this target now: {cannot.map((c) => `${c.title ?? c.family} (${c.reason})`).join("; ")}.
        </p>
      )}
    </div>
  );
}

interface ProposedControl {
  framework?: string;
  framework_label?: string;
  control?: string;
  title?: string;
  reason?: string;
}

/** The reason every proposed control gives, where they all give the same one
 *  (the built-in catalog gives one for the whole mapping). */
function sharedReason(proposed: Record<string, unknown>): string {
  const controls = (Array.isArray(proposed.controls) ? proposed.controls : []) as ProposedControl[];
  const reasons = new Set(controls.map((c) => c.reason ?? ""));
  return controls.length > 1 && reasons.size === 1 ? (controls[0]?.reason ?? "") : "";
}

/** What a compliance mapping proposes, control by control under its
 *  framework: approving writes exactly these to the finding, in place of any
 *  mapping it has. Each comes from the built-in catalog; what a model named
 *  outside it was dropped before the proposal was stored, and the count of
 *  those is shown. */
function ProposedControls({ proposed }: { proposed: Record<string, unknown> }) {
  const controls = (Array.isArray(proposed.controls) ? proposed.controls : []) as ProposedControl[];
  const dropped = typeof proposed.not_in_catalog === "number" ? proposed.not_in_catalog : 0;
  // A reason every control shares is said once, with the agent's words.
  const shared = sharedReason(proposed);
  return (
    <div className="space-y-2">
      {controls.length === 0 ? (
        <p className="text-sm text-fg-muted">The mapping proposes no control: there is nothing to approve.</p>
      ) : (
        <div className="overflow-hidden rounded-[var(--radius-md)] border border-border">
          {byFramework(controls).map(([framework, items]) => (
            <div key={framework} className="border-b border-border last:border-b-0">
              {/* The instruments a regulator's label lists are on hover: the controls name theirs. */}
              <div
                title={framework}
                className="truncate border-b border-border bg-bg-subtle px-3 py-1.5 text-xs font-medium text-fg"
              >
                {plainFramework(framework)}
              </div>
              <ul aria-label={plainFramework(framework)} className="divide-y divide-border">
                {items.map((c) => (
                  <li key={c.control} className="grid gap-x-4 gap-y-0.5 px-3 py-1.5 text-sm sm:grid-cols-[11rem_minmax(0,1fr)]">
                    <span className="font-mono text-xs/5 text-fg">{c.control}</span>
                    <span className="min-w-0">
                      <span className="text-fg">{c.title}</span>
                      {c.reason && !shared && <span className="block text-xs text-fg-muted">{c.reason}</span>}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      )}
      {dropped > 0 && (
        <p className="text-xs text-fg-muted">
          {dropped} control{dropped === 1 ? "" : "s"} the model named {dropped === 1 ? "is" : "are"} not in the
          catalog and {dropped === 1 ? "was" : "were"} left out.
        </p>
      )}
    </div>
  );
}

interface ProposedDisposition {
  function_id?: string;
  disposition?: string;
  data_sensitivity?: string;
  reason?: string;
}

/** What a catalog triage proposes, function by function: approving sets each
 *  one's decision and sensitivity, so every one is named — not counted —
 *  before anyone approves. The proposal carries function ids only; the method
 *  and path come from the catalog it is about. */
function ProposedDispositions({ proposal: p }: { proposal: AiProposal }) {
  const rows = (Array.isArray(p.proposed.dispositions) ? p.proposed.dispositions : []) as ProposedDisposition[];
  const spec = useQuery({
    queryKey: ["spec", p.subject_id],
    queryFn: () => api.get<SpecDocumentDetail>(`/specs/${p.subject_id}`),
    enabled: rows.length > 0,
  });
  if (rows.length === 0) return <p className="text-sm text-fg-muted">The triage proposes no decisions.</p>;
  const functions = new Map(spec.data?.functions.map((fn) => [fn.id, fn]));
  return (
    <div className="space-y-1.5">
      {spec.isError && (
        <p role="alert" className="text-xs text-danger">
          The catalog couldn't be loaded, so the functions are listed by id only: {(spec.error as ApiError).message}
        </p>
      )}
      <div className="max-h-96 overflow-auto rounded-[var(--radius-md)] border border-border">
        <Table framed={false} aria-label="Proposed decisions">
          <Thead>
            <Tr>
              <Th>Function</Th>
              <Th>Decision</Th>
              <Th>Sensitivity</Th>
              <Th>Reason</Th>
            </Tr>
          </Thead>
          <Tbody>
            {rows.map((d, i) => {
              const fn = functions.get(d.function_id ?? "");
              const sensitivity = DATA_SENSITIVITY[d.data_sensitivity as DataSensitivity];
              return (
                <Tr key={d.function_id ?? i}>
                  <Td className="font-mono text-xs [overflow-wrap:anywhere]">
                    {fn ? (
                      <>
                        <span className="text-fg-subtle">{fn.method} </span>
                        <span className="text-fg">{fn.path}</span>
                        {fn.name && <span className="block font-sans text-fg-muted">{fn.name}</span>}
                        {/* A person's decision made since the proposal stands; approving skips these. */}
                        {p.status === "pending" && fn.status !== "pending" && (
                          <span className="block font-sans text-fg-subtle">
                            Already {CATALOG_STATUS[fn.status].label.toLowerCase()}: left as it is
                          </span>
                        )}
                      </>
                    ) : spec.isPending ? (
                      <span className="text-fg-subtle">…</span>
                    ) : (
                      <span className="text-fg-muted">{d.function_id}</span>
                    )}
                  </Td>
                  <Td>
                    <Badge tone={d.disposition === "approve" ? "accent" : "outline"}>
                      {d.disposition === "approve" ? "Approve" : d.disposition === "exclude" ? "Exclude" : String(d.disposition)}
                    </Badge>
                  </Td>
                  <Td className="text-xs text-fg-muted">{sensitivity?.label ?? String(d.data_sensitivity ?? "—")}</Td>
                  <Td className="text-xs [overflow-wrap:anywhere] text-fg-muted">{d.reason || "—"}</Td>
                </Tr>
              );
            })}
          </Tbody>
        </Table>
      </div>
    </div>
  );
}

/** One proposed value, whole. It is a model's output, and approving applies
 *  it: nothing is cut short or counted, and it is shown as text only — never
 *  as markup, and a URL in it is not made a link. */
export function ProposedValue({ value }: { value: unknown }) {
  if (value == null || value === "" || (Array.isArray(value) && value.length === 0)) return <>—</>;
  if (typeof value === "boolean") return <>{value ? "Yes" : "No"}</>;
  if (Array.isArray(value)) {
    return (
      <ul className="list-disc space-y-0.5 pl-4">
        {value.map((item, i) => (
          <li key={i} className="[overflow-wrap:anywhere]">
            {typeof item === "string" ? item : JSON.stringify(item)}
          </li>
        ))}
      </ul>
    );
  }
  const text = typeof value === "object" ? JSON.stringify(value, null, 2) : String(value);
  if (!isLongValue(value)) return <span className="[overflow-wrap:anywhere]">{text}</span>;
  return (
    <div className="max-h-64 overflow-y-auto rounded-[var(--radius-sm)] bg-bg-subtle px-2.5 py-1.5 [overflow-wrap:anywhere] whitespace-pre-wrap">
      {text}
    </div>
  );
}

/** A value that takes the full width: a list, an object, or more than a line of text. */
function isLongValue(value: unknown): boolean {
  if (value !== null && typeof value === "object") return true;
  const text = String(value ?? "");
  return text.length > 60 || text.includes("\n");
}

/** The field of a remediation proposal that approving writes to the finding's
 *  fix note: the first of these that has text (api/app/ai/agents/remediation.py). */
function appliedFixNoteKey(p: AiProposal): string | null {
  if (p.agent !== "remediation") return null;
  return (
    ["permanent_fix", "short_term", "summary"].find((k) => {
      const v = p.proposed[k];
      return typeof v === "string" && v.trim() !== "";
    }) ?? null
  );
}

/** The fields an agent's own view, or the change line above it, already
 *  shows: listed again, they would only repeat it. */
const SHOWN_ELSEWHERE: Partial<Record<AgentKind, readonly string[]>> = {
  triage: ["priority", "cvss4_score", "severity", "false_positive"],
  planner: ["profile", "intensity"],
  apk_review: ["findings"],
  spec: ["dispositions"],
  compliance: ["controls", "not_in_catalog"],
  input_tests: ["inputs"],
  remediation: ["code_language"],
};

function ownFields(p: AiProposal): [string, unknown][] {
  const elsewhere = SHOWN_ELSEWHERE[p.agent] ?? [];
  return Object.entries(p.proposed).filter(
    ([k]) =>
      k !== "rationale" &&
      !elsewhere.includes(k) &&
      // A round's families, pages and forms have their own view; its number is in the change line.
      !(p.agent === "round_designer" && k !== "notes"),
  );
}

/** The agent's own words about the proposal — its summary and its reasons —
 *  each said once: not where it repeats the title or a field shown below, and
 *  not where it only says what approving does (the card says that). */
function agentWords(p: NamedProposal, fields: [string, unknown][]): string[] {
  const shown = fields.flatMap(([, v]) => (typeof v === "string" && v.trim() ? [v.trim()] : []));
  const said: string[] = [];
  const candidates = p.agent === "input_tests" || p.agent === "round_designer" ? [p.rationale] : [p.summary, p.rationale];
  for (const raw of candidates) {
    const t = (raw ?? "").trim();
    if (!t || t === p.title || said.includes(t)) continue;
    // A summary is often the start of a field, cut at 200 characters.
    if (shown.some((s) => s === t || s.startsWith(t.replace(/…$/, "")))) continue;
    said.push(t);
  }
  const shared = p.agent === "compliance" ? sharedReason(p.proposed) : "";
  if (shared && !said.includes(shared)) said.push(shared);
  return said;
}

const FIELD_LABEL: Record<string, string> = {
  cvss4_vector: "CVSS 4.0 vector",
  short_term: "Short term",
  permanent_fix: "Permanent fix",
  code_example: "Code example",
  recommended_next_steps: "Next steps",
  key_risks: "Key risks",
  executive_summary: "Executive summary",
  use_focus: "Focused scan",
};

/** Where a field is code or a vector: kept in a fixed-width face. */
const isCode = (k: string) => k === "code_example" || k.endsWith("_vector");

/** What answered, what was masked before it, and — where the line above
 *  does not say it — who asked and who decided. */
function Provenance({ proposal: p, asked, decided }: { proposal: NamedProposal; asked: boolean; decided: boolean }) {
  const masked = Object.values(p.redaction).reduce((a, b) => a + b, 0);
  const answered =
    isHosted(p.mode)
      ? `a hosted model · ${p.model}`
      : p.mode === "self_hosted"
        ? `a self-hosted model · ${p.model}`
        : "the built-in proposer";
  const parts: ReactNode[] = [
    <span key="answered">Answered by {answered}</span>,
    p.note && (
      <span key="note" className="inline-flex items-center gap-1">
        No model asked
        <InfoTip label="Why no model was asked">{p.note}</InfoTip>
      </span>
    ),
    masked > 0 && (
      <Tooltip key="masked" content={Object.entries(p.redaction).map(([k, v]) => `${k.replace(/_/g, " ")}: ${v}`).join(", ")}>
        <span className="inline-flex items-center gap-1">
          <EyeOff className="size-3" aria-hidden /> {masked} value{masked === 1 ? "" : "s"} masked before the model
        </span>
      </Tooltip>
    ),
    p.prompt_version && (
      <span key="prompt" className="inline-flex items-center gap-1">
        Prompt version {p.prompt_version.split("@")[0] || "not recorded"}
        <InfoTip label="About the prompt version">
          The version of this agent&apos;s instructions when the model was asked, with the start of their
          digest: <span className="font-mono">{p.prompt_version}</span>. Two answers with the same stamp were
          asked in the same words.
        </InfoTip>
      </span>
    ),
    asked && (
      <span key="asked">
        Asked by {p.created_by_name}, {stamp(p.created_at)}
      </span>
    ),
    decided && p.reviewed_by_name && p.reviewed_at && (
      <span key="decided">
        Decided by {p.reviewed_by_name}, {stamp(p.reviewed_at)}
      </span>
    ),
  ].filter(Boolean);
  return (
    <p className="flex flex-wrap items-center gap-x-1.5 gap-y-1 text-xs text-fg-subtle">
      {parts.map((part, i) => (
        <Fragment key={i}>
          {i > 0 && <span aria-hidden>·</span>}
          {part}
        </Fragment>
      ))}
    </p>
  );
}

/** What approving a proposal would apply, in full: the agent's words once,
 *  its own view of what it proposes, every other field whole, and where the
 *  answer came from. */
export function ProposalDetails({
  proposal: p,
  asked = true,
  decided = true,
}: {
  proposal: NamedProposal;
  /** Say who asked, and when: false where the card already does. */
  asked?: boolean;
  /** Say who decided, and when: false where the row already does. */
  decided?: boolean;
}) {
  const fixNoteKey = appliedFixNoteKey(p);
  const fields = ownFields(p);
  const words = agentWords(p, fields);
  return (
    <div className="space-y-3">
      {words.length > 0 && (
        <div aria-label="What the agent says" className="space-y-1 border-l-2 border-border-strong pl-3 text-sm">
          {words.map((t, i) => (
            <p key={i} className={cn("[overflow-wrap:anywhere]", i === 0 ? "text-fg" : "text-fg-muted")}>
              {t}
            </p>
          ))}
        </div>
      )}
      {p.agent === "apk_review" && <ProposedCodeFindings proposed={p.proposed} />}
      {p.agent === "spec" && <ProposedDispositions proposal={p} />}
      {p.agent === "compliance" && <ProposedControls proposed={p.proposed} />}
      {p.agent === "input_tests" && <ProposedInputTests proposed={p.proposed} />}
      {p.agent === "round_designer" && <ProposedRound proposed={p.proposed} />}
      {fields.length > 0 && (
        <dl className="grid grid-cols-1 gap-x-6 gap-y-3 sm:grid-cols-2">
          {fields.map(([k, v]) => (
            <div key={k} className={cn("min-w-0", isLongValue(v) && "sm:col-span-2")}>
              <dt className="label-mono mb-1">
                {FIELD_LABEL[k] ?? k.replace(/_/g, " ")}
                {k === "code_example" && typeof p.proposed.code_language === "string" && p.proposed.code_language && (
                  <span className="font-sans tracking-normal normal-case"> · {p.proposed.code_language}</span>
                )}
                {k === fixNoteKey && (
                  <span className="font-sans tracking-normal text-accent-text normal-case">
                    {" "}
                    · approving writes this to the finding's fix note
                  </span>
                )}
              </dt>
              <dd className={cn("text-sm text-fg", isCode(k) && "font-mono text-xs")}>
                <ProposedValue value={v} />
              </dd>
            </div>
          ))}
        </dl>
      )}
      <Provenance proposal={p} asked={asked} decided={decided} />
      <Exchange proposal={p} />
    </div>
  );
}

/** What the model was sent for this proposal and what it answered: fetched
 *  when whoever manages the system asks for it, and each read is recorded. */
function Exchange({ proposal: p }: { proposal: NamedProposal }) {
  const { can } = useAuth();
  const [open, setOpen] = useState(false);
  const q = useQuery({
    queryKey: ["ai-exchange", p.id],
    queryFn: () => api.get<AiExchange>(`/ai/proposals/${p.id}/exchange`),
    enabled: open,
    staleTime: Infinity,
  });
  if (!p.has_exchange || !can("system:manage")) return null;
  return (
    <div className="text-xs">
      <button
        type="button"
        className="text-fg-muted underline underline-offset-2 hover:text-fg"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
      >
        {open ? "Hide what the model was sent" : "Show what the model was sent"}
      </button>
      {open && q.isPending && <p className="mt-1 text-fg-subtle">Loading…</p>}
      {open && q.isError && <p className="mt-1 text-fg-subtle">It could not be read.</p>}
      {open && q.data && !q.data.held && (
        <p className="mt-1 text-fg-subtle">
          {q.data.removed
            ? "The texts were removed when the AI log's retention period passed. Their digest is kept: "
            : "Nothing was recorded for this proposal. "}
          {q.data.removed && <span className="font-mono">{q.data.prompt_sha256}</span>}
        </p>
      )}
      {open && q.data?.held && (
        <div className="mt-1 space-y-2">
          <div>
            <p className="text-fg-subtle">Sent, after secrets and personal data were masked</p>
            <pre className="max-h-64 overflow-auto whitespace-pre-wrap rounded-[var(--radius-md)] border border-border bg-bg-subtle p-2 font-mono">
              {q.data.prompt}
            </pre>
          </div>
          <div>
            <p className="text-fg-subtle">Answered</p>
            <pre className="max-h-64 overflow-auto whitespace-pre-wrap rounded-[var(--radius-md)] border border-border bg-bg-subtle p-2 font-mono">
              {q.data.answer}
            </pre>
          </div>
          <p className="text-fg-subtle">
            Digest of the whole prompt: <span className="font-mono">{q.data.prompt_sha256}</span>
          </p>
        </div>
      )}
    </div>
  );
}
