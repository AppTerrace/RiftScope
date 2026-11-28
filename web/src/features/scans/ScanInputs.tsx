import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FileUp, Sparkles } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";

import { Badge, Button, InfoTip, Pagination, Spinner } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { INPUT_SUBMIT, INPUT_TEST, INPUT_TEST_OUTCOME, KEPT_FIELD_TESTS } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { InputTestCase, PlannedInputForm, Scan, ScanInput, ScanInputs as Inventory, ScanPlan } from "@/lib/types";
import type { SpecDocumentDetail } from "@/lib/types";
import type { AiProposal } from "@/lib/types_ext";
import { usePagination } from "@/lib/usePagination";

const PAGE = 12;
const NO_INPUTS: ScanInput[] = [];
const NO_CASES: InputTestCase[] = [];
const NO_FORMS: PlannedInputForm[] = [];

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

const COLUMNS = "grid grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)_minmax(0,1.2fr)_minmax(6.5rem,0.9fr)] gap-2";

/** The inputs the scan's crawl found: what its pages ask a visitor to fill in,
 *  the rules each page states, and whether the engine can send it. From here
 *  the AI is asked to design tests for them: it proposes, a person approves
 *  the proposal (which plans a scan), and a person approves that scan.
 *
 *  The inventory is not part of the scan as lists of scans carry it: it is
 *  read here, when somebody looks. */
/** A scan that was served the target's own API specification kept it: one
 *  click sends it to the Function Catalog, where a person approves its
 *  functions. Nothing is asked of the target for it again. */
export function FoundSpecification({ scan }: { scan: Scan }) {
  const { can } = useAuth();
  const queryClient = useQueryClient();
  const [sent, setSent] = useState<SpecDocumentDetail | null>(null);
  const path = scan.engines.api_exposure?.spec;
  const send = useMutation({
    mutationFn: () => api.post<SpecDocumentDetail>(`/scans/${scan.id}/found-spec/import`),
    onSuccess: (spec) => {
      setSent(spec);
      void queryClient.invalidateQueries({ queryKey: ["specs", scan.target_id] });
      toast("Specification sent to the Function Catalog", {
        tone: "success",
        description: `${spec.function_count} function(s) wait for approval`,
      });
    },
    onError: (e) =>
      toast("Couldn't read the specification", { tone: "error", description: (e as ApiError).message }),
  });
  if (!path) return null;
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 rounded-[var(--radius-md)] border border-border bg-bg-subtle px-3 py-2 text-xs">
      <p className="min-w-0 text-fg-muted">
        This scan was served the target&apos;s own API specification at{" "}
        <span className="font-mono text-fg">{path}</span> and kept it.{" "}
        {sent ? (
          `Its ${sent.function_count} function(s) are in the Function Catalog, waiting for approval.`
        ) : (
          <InfoTip label="About the API specification">
            Send it to the Function Catalog to scope a Focus scan to its functions — nothing is asked of the
            target again.
          </InfoTip>
        )}
      </p>
      {can("scans:run") && !sent && (
        <Button size="sm" loading={send.isPending} onClick={() => send.mutate()}>
          <FileUp /> Send to Function Catalog
        </Button>
      )}
    </div>
  );
}

/** A scan that rendered pages saw the calls their scripts make to the
 *  application's own API, and kept their shape — no value of any of them.
 *  One click sends the ones the Function Catalog does not hold yet to it,
 *  where a person approves each. Nothing is tested until then. */
export function SeenApi({ scan }: { scan: Scan }) {
  const { can } = useAuth();
  const queryClient = useQueryClient();
  const [sent, setSent] = useState<SpecDocumentDetail | null>(null);
  const [nothingNew, setNothingNew] = useState(false);
  const seen = scan.engines.crawl?.seen_api ?? 0;
  const send = useMutation({
    mutationFn: () => api.post<SpecDocumentDetail>(`/scans/${scan.id}/seen-api/import`),
    onSuccess: (spec) => {
      setSent(spec);
      void queryClient.invalidateQueries({ queryKey: ["specs", scan.target_id] });
      toast("Calls sent to the Function Catalog", {
        tone: "success",
        description: `${spec.function_count} function(s) wait for approval`,
      });
    },
    onError: (e) => {
      // 409: the catalog holds every one of them already.
      if ((e as ApiError).status === 409) setNothingNew(true);
      else toast("Couldn't send the calls", { tone: "error", description: (e as ApiError).message });
    },
  });
  if (!seen) return null;
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 rounded-[var(--radius-md)] border border-border bg-bg-subtle px-3 py-2 text-xs">
      <p className="min-w-0 text-fg-muted">
        This scan&apos;s browser saw the application&apos;s scripts make{" "}
        <span className="font-medium text-fg">{seen}</span> different call(s) to its own API, and kept their
        shape: method, path and parameter names, no values.{" "}
        {sent ? (
          `${sent.function_count} function(s) are in the Function Catalog, waiting for approval.`
        ) : nothingNew ? (
          "The Function Catalog holds every one of them already."
        ) : (
          <InfoTip label="About the calls the browser saw">
            Send them to the Function Catalog to have the tests that work on API functions run against them —
            each waits for approval first, and nothing is asked of the target now.
          </InfoTip>
        )}
      </p>
      {can("scans:run") && !sent && !nothingNew && (
        <Button size="sm" loading={send.isPending} onClick={() => send.mutate()}>
          <FileUp /> Send to Function Catalog
        </Button>
      )}
    </div>
  );
}

export function ScanInputs({ scan }: { scan: Scan }) {
  const { can } = useAuth();
  const counted = scan.engines.crawl?.inputs;
  // A scan from before the inventory had a place of its own carries it here.
  const found = Array.isArray(counted) ? counted.length : (counted?.found ?? 0);
  const inventory = useQuery({
    queryKey: ["scan-inputs", scan.id],
    queryFn: () => api.get<Inventory>(`/scans/${scan.id}/inputs`),
    enabled: found > 0,
    staleTime: Infinity, // a finished scan's inventory does not change
  });
  const inputs = inventory.data?.inputs ?? NO_INPUTS;
  const tests = inventory.data?.tests;
  const untested = inventory.data?.untested;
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
  if (found === 0) return null;
  const testable = inputs.filter((i) => (tests?.[i.key]?.length ?? 0) > 0).length;
  return (
    <div>
      <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
        <div className="label-mono flex items-center gap-1.5">
          <span>
            Inputs · {found}
            {scan.engines.crawl?.inputs_truncated ? "+" : ""}
          </span>
          <InfoTip label="About Inputs">
            What this crawl&apos;s pages ask a visitor to fill in, and the rules each page states. For the ones a
            form the engine can send as a visitor would sends, the AI designs tests — does the server keep the
            rules the page states? Nothing is sent until a person approves the plan.
          </InfoTip>
        </div>
        {can("ai:propose") && testable > 0 && (
          <Button size="sm" loading={propose.isPending} onClick={() => propose.mutate()}>
            <Sparkles /> Propose input tests
          </Button>
        )}
      </div>
      {inventory.isPending ? (
        <div className="flex items-center gap-2 py-2 text-xs text-fg-muted">
          <Spinner /> Loading the inputs…
        </div>
      ) : inventory.isError ? (
        <p className="text-xs text-danger">{(inventory.error as Error).message}</p>
      ) : (
        <>
          <p className="mb-1.5 text-xs text-fg-muted">
            {testable} of them{testable === 1 ? " is" : " are"} sent by a form the engine can send as a visitor
            would.
          </p>
          {proposal && (
            <p role="status" className="mb-1.5 border-l-2 border-accent-line px-3 py-1.5 text-xs text-fg">
              Proposed: {proposal.title}.{" "}
              <Link to="/admin/ai" className="underline underline-offset-2">
                Review it under AI agents
              </Link>
              .
            </p>
          )}
          <div className="overflow-hidden rounded-[var(--radius-md)] border border-border text-xs">
            <div className={`${COLUMNS} border-b border-border px-3 py-1.5 text-fg-subtle`}>
              <span>Field</span>
              <span>Form</span>
              <span>Rules the page states</span>
              <span className="text-right">Tests</span>
            </div>
            <ul aria-label="Inputs" className="divide-y divide-border">
              {paging.pageItems.map((i) => {
                const rules = inputRules(i);
                const shown = i.label || i.placeholder;
                const applies = tests?.[i.key] ?? [];
                return (
                  <li key={i.key} className={`${COLUMNS} px-3 py-1.5`}>
                    <span className="min-w-0">
                      <span className="block truncate font-mono text-fg">
                        {i.name || (i.id ? `#${i.id}` : "(no name)")}
                      </span>
                      <span className="block truncate text-fg-subtle" title={shown}>
                        {i.kind}
                        {i.handle ? " · no name" : ""}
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
                      {applies.length > 0 ? (
                        <Badge tone="accent" mono title={applies.map((t) => INPUT_TEST[t] ?? t).join(", ")}>
                          {applies.length} test{applies.length === 1 ? "" : "s"}
                        </Badge>
                      ) : i.submit !== "http" ? (
                        <Badge tone="outline" mono title={INPUT_SUBMIT[i.submit]?.hint}>
                          {INPUT_SUBMIT[i.submit]?.label ?? i.submit}
                        </Badge>
                      ) : (
                        // Why not, in the engine's own words: the page's own
                        // field, a login, a form named for what it does…
                        <span className="block truncate text-fg-subtle" title={untested?.[i.key]}>
                          {(untested?.[i.key] ?? "no test").split(":")[0]}
                        </span>
                      )}
                    </span>
                  </li>
                );
              })}
            </ul>
            <Pagination {...paging} className="px-3" />
          </div>
        </>
      )}
    </div>
  );
}

/** Each input test this run sent, and how the server answered it. */
export function InputTestResults({ scan }: { scan: Scan }) {
  const cases = scan.engines.input_validation?.cases ?? NO_CASES;
  const paging = usePagination(cases, PAGE);
  if (cases.length === 0) return null;
  const taken = cases.filter((c) => TAKEN.has(c.outcome)).length;
  const unsent = cases.filter((c) => c.outcome === "not_sent" || c.outcome === "inconclusive").length;
  const putBack = scan.engines.input_validation?.put_back ?? [];
  return (
    <div>
      <div className="label-mono mb-1.5 flex items-center gap-1.5">
        <span>Input tests · {cases.length}</span>
        <InfoTip label="About Input tests">
          <p>
            An answer the page would not give: the server took a value its page refuses, failed on it, or wrote it
            back unencoded. Each test is held up against the same form sent with valid values; “No effect” is a
            test that breaks no rule of the page and changed nothing.
          </p>
          <p>A test that could not be judged: the form refused valid values too, or was left alone.</p>
        </InfoTip>
      </div>
      <p className="mb-1.5 text-xs text-fg-muted">
        {cases.length - unsent} of {cases.length} test{cases.length === 1 ? "" : "s"} judged; {taken} got an answer
        the page would not give
        {unsent > 0 ? `; ${unsent} could not be judged` : ""}.
      </p>
      {putBack.length > 0 && (
        <p className="mb-1.5 text-xs text-fg-muted">
          Put back after the tests: <span className="font-mono text-fg">{putBack.join(", ")}</span>{" "}
          <InfoTip label="About putting forms back">
            A form that keeps what it is sent (a profile, settings) was sent once more with the values its page first
            had, and its page read again to see them there.
          </InfoTip>
        </p>
      )}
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
                  {c.page_says !== undefined && (
                    <>
                      {" "}
                      · the page itself refuses it
                      {c.page_says ? (
                        <>
                          : <span className="text-fg-muted">“{c.page_says}”</span>
                        </>
                      ) : null}
                    </>
                  )}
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

/** The values of a form that are the plan's own — a valid sample for a
 *  field, the value of a test — rather than made by the engine: everything a
 *  model had a say in that reaches the target. */
function ownValues(f: PlannedInputForm): string[] {
  const samples = Object.entries(f.samples ?? {}).map(([name, value]) => `${name} = “${value}” (valid sample)`);
  const values = f.cases
    .filter((c) => c.value !== undefined)
    .map((c) => `${c.name} = “${c.value}” (${INPUT_TEST[c.test] ?? c.test})`);
  return [...samples, ...values];
}

/** The input tests a plan carries: what the approver lets the engine send. */
export function PlannedInputTests({ plan }: { plan: Partial<ScanPlan> }) {
  const forms = plan.input_tests?.forms ?? NO_FORMS;
  const held = plan.input_tests?.held ?? NO_FORMS;
  const left = plan.input_tests?.left_out ?? [];
  if (forms.length === 0 && left.length === 0) return null;
  const tests = forms.reduce((n, f) => n + f.cases.length, 0);
  const posted = forms.filter((f) => f.method === "POST").length;
  // What the plan changes that a visitor could not: named, so that whoever
  // approves it sees which prices, roles or states are being put to the test.
  const keptFields = [
    ...new Set(forms.flatMap((f) => f.cases.filter((c) => KEPT_FIELD_TESTS.has(c.test)).map((c) => c.name))),
  ];
  const forged = forms.filter((f) => (f.form_tests ?? []).includes("csrf")).length;
  const swept = plan.input_tests?.sweep?.length ?? 0;
  return (
    <div className="border-t border-border px-3 py-2">
      <div className="label-mono mb-1.5">
        Input tests · {tests} on {forms.length} form{forms.length === 1 ? "" : "s"}
      </div>
      {posted > 0 && (
        <p role="note" className="mb-1.5 border-l-2 border-danger bg-danger-weak px-2.5 py-1.5 text-xs text-fg">
          {posted} of these forms {posted === 1 ? "is" : "are"} sent by POST: each submission does what the form does
          — once with valid values, and once per test. A form that makes something new (an account registered, a
          message sent) makes one each time, and that stays on the target. A form that keeps what it is sent (a
          profile, settings) is put back as its page first showed it once its tests are done, and is sent no
          password or other secret.
        </p>
      )}
      {keptFields.length > 0 && (
        <p role="note" className="mb-1.5 border-l-2 border-danger bg-danger-weak px-2.5 py-1.5 text-xs text-fg">
          {keptFields.length} field{keptFields.length === 1 ? "" : "s"} the page keeps from its visitor{" "}
          {keptFields.length === 1 ? "is" : "are"} sent with another value of the same kind (a number one lower, a
          yes for a no): <span className="font-mono">{keptFields.join(", ")}</span>. Where the application takes
          it, what the page fixed there is changed until the form's own values are put back.
        </p>
      )}
      {forged > 0 && (
        <p className="mb-1.5 text-xs text-fg-muted">
          {forged} form{forged === 1 ? " is" : "s are"} also sent as another site would send {forged === 1 ? "it" : "them"}{" "}
          — without the anti-forgery token, with another site named as the origin, and both: up to three
          submissions more a form.
        </p>
      )}
      {swept > 0 && posted > 0 && (
        <p className="mb-1.5 text-xs text-fg-muted">
          Afterwards up to {swept} page{swept === 1 ? "" : "s"} of the target {swept === 1 ? "is" : "are"} read once
          more, to see whether a marked value a form kept is written back there.
        </p>
      )}
      <ul className="space-y-1.5">
        {forms.map((f) => {
          const fields = new Map<string, string[]>();
          for (const c of f.cases) fields.set(c.name, [...(fields.get(c.name) ?? []), c.test]);
          const own = ownValues(f);
          return (
            <li key={`${f.method} ${f.action}`} className="text-xs">
              <div className="flex items-center gap-1.5">
                <Badge tone={f.method === "POST" ? "danger" : "outline"} mono>
                  {f.method}
                </Badge>
                <span className="font-mono text-fg">{pathOf(f.action)}</span>
              </div>
              <ul className="mt-1 space-y-0.5 pl-2">
                {[...fields].map(([name, kinds]) => (
                  <li key={name} className="text-fg-muted">
                    <span className="font-mono text-fg">{name}</span>
                    {f.purposes?.[name] ? ` (${f.purposes[name]})` : ""} —{" "}
                    {kinds.map((k) => INPUT_TEST[k] ?? k).join(", ")}
                  </li>
                ))}
              </ul>
              {own.length > 0 && (
                <p className="mt-1 pl-2 text-fg-subtle [overflow-wrap:anywhere]">
                  Values of the plan's own, not made by the engine: <span className="font-mono">{own.join("; ")}</span>
                </p>
              )}
            </li>
          );
        })}
      </ul>
      {left.length > 0 && (
        <p className="mt-1.5 text-xs text-fg-subtle">
          {left.length} test{left.length === 1 ? "" : "s"} left out: {[...new Set(left.map((x) => x.reason))].join("; ")}
          {held.length > 0
            ? `. ${held.length} form${held.length === 1 ? " is" : "s are"} kept with the plan: planned again once the project authorizes destructive testing, ${held.length === 1 ? "it is" : "they are"} tested too.`
            : ""}
        </p>
      )}
    </div>
  );
}
