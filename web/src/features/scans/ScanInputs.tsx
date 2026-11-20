import { useMutation } from "@tanstack/react-query";
import { Sparkles } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";

import { Badge, Button, Pagination } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { INPUT_SUBMIT, INPUT_TEST, INPUT_TEST_OUTCOME } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { InputTestCase, Scan, ScanInput, ScanPlan } from "@/lib/types";
import type { AiProposal } from "@/lib/types_ext";
import { usePagination } from "@/lib/usePagination";

const PAGE = 12;
const NO_INPUTS: ScanInput[] = [];
const NO_CASES: InputTestCase[] = [];

/** The outcomes that are a finding's worth: the server took what the page
 *  refuses, failed on it, or wrote it back unencoded. */
const TAKEN = new Set(["accepted", "server_error", "reflected"]);

const pathOf = (url: string) => {
  try {
    return new URL(url).pathname || "/";
  } catch {
    return url;
  }
};

/** What a page asks of an input, in a few words. */
function inputRules(i: ScanInput): string[] {
  const rules: string[] = [];
  if (i.required) rules.push("required");
  if (i.minlength !== null && i.maxlength !== null) rules.push(`${i.minlength}–${i.maxlength} chars`);
  else if (i.maxlength !== null) rules.push(`at most ${i.maxlength} chars`);
  else if (i.minlength !== null) rules.push(`at least ${i.minlength} chars`);
  if (i.pattern) rules.push(`pattern ${i.pattern}`);
  if (i.min && i.max) rules.push(`${i.min} to ${i.max}`);
  else if (i.min) rules.push(`from ${i.min}`);
  else if (i.max) rules.push(`up to ${i.max}`);
  if (i.options.length > 0) rules.push(`${i.options.length} option${i.options.length === 1 ? "" : "s"}`);
  if (i.readonly) rules.push("read-only");
  if (i.disabled) rules.push("disabled");
  return rules;
}

const COLUMNS = "grid grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)_minmax(0,1.4fr)_5.5rem] gap-2";

/** The inputs the scan's crawl found: what its pages ask a visitor to fill in,
 *  the rules each page states, and whether the engine can send it. From here
 *  the AI is asked to design tests for them: it proposes, a person approves
 *  the proposal (which plans a scan), and a person approves that scan. */
export function ScanInputs({ scan }: { scan: Scan }) {
  const { can } = useAuth();
  const inputs = scan.engines.crawl?.inputs ?? NO_INPUTS;
  const paging = usePagination(inputs, PAGE);
  const [proposal, setProposal] = useState<AiProposal | null>(null);
  const propose = useMutation({
    mutationFn: () => api.post<AiProposal>("/ai/proposals", { agent: "input_tests", subject_id: scan.id }),
    onSuccess: (p) => {
      setProposal(p);
      toast("Input tests proposed", { tone: "success", description: p.title });
    },
    onError: (e) => toast("Couldn't propose input tests", { tone: "error", description: (e as ApiError).message }),
  });
  if (inputs.length === 0) return null;
  const testable = inputs.filter((i) => i.submit === "http").length;
  return (
    <div>
      <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
        <div className="label-mono">
          Inputs · {inputs.length}
          {scan.engines.crawl?.inputs_truncated ? "+" : ""}
        </div>
        {can("ai:propose") && testable > 0 && (
          <Button size="sm" loading={propose.isPending} onClick={() => propose.mutate()}>
            <Sparkles /> Propose input tests
          </Button>
        )}
      </div>
      <p className="mb-1.5 text-xs text-fg-muted">
        What this crawl's pages ask a visitor to fill in, and the rules each page states. {testable} of them
        {testable === 1 ? " is" : " are"} sent by a form the engine can send too: the AI designs tests for those —
        does the server keep the rules the page states? Nothing is sent until a person approves the plan.
      </p>
      {proposal && (
        <p role="status" className="mb-1.5 border-l-2 border-accent-line px-3 py-1.5 text-xs text-fg">
          Proposed: {proposal.title}.{" "}
          <Link to="/system/ai" className="underline underline-offset-2">
            Review it in the AI console
          </Link>
          .
        </p>
      )}
      <div className="overflow-hidden rounded-[var(--radius-md)] border border-border text-xs">
        <div className={`${COLUMNS} border-b border-border px-3 py-1.5 text-fg-subtle`}>
          <span>Field</span>
          <span>Form</span>
          <span>Rules the page states</span>
          <span className="text-right">Sent by</span>
        </div>
        <ul aria-label="Inputs" className="divide-y divide-border">
          {paging.pageItems.map((i) => {
            const rules = inputRules(i);
            const shown = i.label || i.placeholder;
            return (
              <li key={i.key} className={`${COLUMNS} px-3 py-1.5`}>
                <span className="min-w-0">
                  <span className="block truncate font-mono text-fg">{i.name || "(no name)"}</span>
                  <span className="block truncate text-fg-subtle" title={shown}>
                    {i.kind}
                    {shown ? ` · ${shown}` : ""}
                  </span>
                </span>
                <span className="min-w-0 truncate font-mono text-fg-muted" title={i.form_action || i.page}>
                  {i.form_method ? `${i.form_method} ${pathOf(i.form_action)}` : pathOf(i.page)}
                </span>
                <span className="min-w-0 truncate text-fg-muted" title={rules.join(" · ")}>
                  {rules.join(" · ") || "—"}
                </span>
                <span className="text-right">
                  <Badge tone="outline" mono title={INPUT_SUBMIT[i.submit]?.hint}>
                    {INPUT_SUBMIT[i.submit]?.label ?? i.submit}
                  </Badge>
                </span>
              </li>
            );
          })}
        </ul>
        <Pagination {...paging} className="px-3" />
      </div>
    </div>
  );
}

/** Each input test this run sent, and how the server answered it. */
export function InputTestResults({ scan }: { scan: Scan }) {
  const cases = scan.engines.input_validation?.cases ?? NO_CASES;
  const paging = usePagination(cases, PAGE);
  if (cases.length === 0) return null;
  const taken = cases.filter((c) => TAKEN.has(c.outcome)).length;
  const sent = cases.filter((c) => c.outcome !== "not_sent").length;
  return (
    <div>
      <div className="label-mono mb-1.5">Input tests · {cases.length}</div>
      <p className="mb-1.5 text-xs text-fg-muted">
        {sent} of {cases.length} test{cases.length === 1 ? "" : "s"} sent; {taken} got an answer the page would
        not give — the server took a value its page refuses, failed on it, or wrote it back unencoded. Each
        test is held up against the same form sent with valid values.
      </p>
      <div className="overflow-hidden rounded-[var(--radius-md)] border border-border text-xs">
        <ul aria-label="Input tests" className="divide-y divide-border">
          {paging.pageItems.map((c, n) => {
            const outcome = INPUT_TEST_OUTCOME[c.outcome];
            return (
              <li key={`${c.key}-${c.test}-${n}`} className="px-3 py-1.5">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                  <Badge tone={outcome?.tone ?? "outline"} mono>
                    {outcome?.label ?? c.outcome}
                  </Badge>
                  <span className="font-mono text-fg">{c.name}</span>
                  <span className="text-fg-muted">{INPUT_TEST[c.test] ?? c.test}</span>
                  <span className="font-mono text-fg-subtle">
                    {c.method} {c.action}
                    {c.status !== undefined ? ` · ${c.status}` : ""}
                  </span>
                </div>
                <div className="mt-0.5 text-fg-subtle [overflow-wrap:anywhere]">
                  {c.value && (
                    <>
                      sent <span className="font-mono text-fg-muted">{c.value}</span> ·{" "}
                    </>
                  )}
                  {c.why}
                </div>
              </li>
            );
          })}
        </ul>
        <Pagination {...paging} className="px-3" />
      </div>
    </div>
  );
}

/** The input tests a plan carries: what the approver lets the engine send. */
export function PlannedInputTests({ plan }: { plan: Partial<ScanPlan> }) {
  const forms = plan.input_tests?.forms ?? [];
  const left = plan.input_tests?.left_out ?? [];
  if (forms.length === 0 && left.length === 0) return null;
  const tests = forms.reduce((n, f) => n + f.cases.length, 0);
  return (
    <div className="border-t border-border px-3 py-2">
      <div className="label-mono mb-1.5">
        Input tests · {tests} on {forms.length} form{forms.length === 1 ? "" : "s"}
      </div>
      <ul className="space-y-1.5">
        {forms.map((f) => {
          const fields = new Map<string, string[]>();
          for (const c of f.cases) fields.set(c.name, [...(fields.get(c.name) ?? []), c.test]);
          return (
            <li key={`${f.method} ${f.action}`} className="text-xs">
              <div className="flex items-center gap-1.5">
                <Badge tone="outline" mono>
                  {f.method}
                </Badge>
                <span className="font-mono text-fg">{pathOf(f.action)}</span>
              </div>
              <ul className="mt-1 space-y-0.5 pl-2">
                {[...fields].map(([name, kinds]) => (
                  <li key={name} className="text-fg-muted">
                    <span className="font-mono text-fg">{name}</span> — {kinds.map((k) => INPUT_TEST[k] ?? k).join(", ")}
                  </li>
                ))}
              </ul>
            </li>
          );
        })}
      </ul>
      {left.length > 0 && (
        <p className="mt-1.5 text-xs text-fg-subtle">
          {left.length} test{left.length === 1 ? "" : "s"} left out: {[...new Set(left.map((x) => x.reason))].join("; ")}
        </p>
      )}
    </div>
  );
}
