import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FileText, ListChecks, RotateCw, Sparkles, Upload } from "lucide-react";
import { useRef, useState } from "react";

import { Badge, Button, InfoTip, Panel, PanelHeader } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { EditionLock } from "@/features/licensing/EditionLock";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type {
  AiProposal,
  DesignCatalogProposal,
  DesignCompare,
  DesignDocument,
  DesignItem,
  DesignItemStatus,
  DesignOverview,
  DesignRuleLedger,
  DesignVerdict,
  TargetRow,
} from "@/lib/types_ext";

const KIND: Record<string, string> = {
  function: "Function",
  role: "Role",
  permission: "Permission",
  ownership: "Ownership",
  input_rule: "Input rule",
  flow: "Flow",
  limit: "Limit",
  integration: "Integration",
  technology: "Technology",
};
const READ_STATE: Record<DesignDocument["read_state"], string> = {
  none: "Nothing to read",
  queued: "Waiting",
  reading: "Reading",
  read: "Read",
  failed: "Stopped",
};
const VERDICT: Record<DesignVerdict, { label: string; tone: "danger" | "accent" | "neutral" | "outline" }> = {
  broken: { label: "Not held", tone: "danger" },
  held: { label: "Held", tone: "accent" },
  partly: { label: "Tested in part", tone: "neutral" },
  not_tested: { label: "Not tested", tone: "outline" },
  for_person: { label: "For a person", tone: "neutral" },
};
const selectClass =
  "h-7 rounded-[var(--radius-md)] border border-border bg-bg px-1.5 text-xs text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-line)]";
const n = (count: number, one: string, many = `${one}s`) => `${count.toLocaleString("en")} ${count === 1 ? one : many}`;

/** A target's design documents: what the application is meant to do, read
 *  into rules a person reviews, and how those rules stood in the scans. */
export function DesignPanel({ target: t }: { target: TargetRow }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const locked = !!useEntitlements().needs("focus");
  const run = can("scans:run") && !locked;
  const base = `/targets/${t.id}/design`;
  const fresh = () => {
    for (const key of ["design", "design-items", "design-rules", "design-compare", "design-catalog"]) {
      void qc.invalidateQueries({ queryKey: [key, t.id] });
    }
  };
  const overview = useQuery({
    queryKey: ["design", t.id],
    queryFn: () => api.get<DesignOverview>(base),
    // A document being read: looked at again until it is read.
    refetchInterval: (q) =>
      (q.state.data?.documents ?? []).some((d) => d.read_state === "queued" || d.read_state === "reading") ? 2000 : false,
  });
  const o = overview.data;
  const reading = (o?.documents ?? []).some((d) => d.read_state === "queued" || d.read_state === "reading");
  const any = Object.keys(o?.counts ?? {}).length > 0;

  const file = useRef<HTMLInputElement>(null);
  const upload = useMutation({
    mutationFn: (f: File) => api.postFile<DesignDocument>(base, f),
    onSuccess: (d) => {
      fresh();
      toast("Design document taken in", { tone: "success", description: `${n(d.sections, "section")} to read.` });
    },
    onError: (e) => toast("Couldn't take the document", { tone: "error", description: (e as ApiError).message }),
  });
  const again = useMutation({
    mutationFn: (id: string) => api.post<DesignDocument>(`/design/${id}/read`),
    onSuccess: fresh,
    onError: (e) => toast("Couldn't read it again", { tone: "error", description: (e as ApiError).message }),
  });

  return (
    <div className="space-y-5">
      <Panel aria-label="Design documents">
        <PanelHeader
          eyebrow="Design"
          title="Design documents"
          info={
            <>
              <p>
                The design document (FSD) of this application: what it is meant to do. It is split into sections and
                read into rules — who may do what, whose an object is, what a field may hold — each with the sentence
                it came from. A rule whose sentence is not in the document is dropped.
              </p>
              <p>
                Nothing here is tested until a person approves it below. A document is the customer&apos;s: it is
                read by a model outside this installation only where the project allows it.
              </p>
            </>
          }
          actions={
            run ? (
              <>
                <input
                  ref={file}
                  type="file"
                  accept=".pdf,.docx,.md,.markdown,.txt"
                  aria-label="Design document file"
                  className="sr-only"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) upload.mutate(f);
                    e.target.value = "";
                  }}
                />
                <Button size="sm" variant="secondary" loading={upload.isPending} onClick={() => file.current?.click()}>
                  <Upload /> Upload a document
                </Button>
              </>
            ) : undefined
          }
        />
        <div className="space-y-2 px-3.5 py-3">
          {locked && <EditionLock feature="focus" name="Design documents" plural />}
          {o && (
            <p className="flex flex-wrap items-center gap-1.5 text-xs text-fg-subtle">
              Read by {o.reader === "model" ? "a model" : "the built-in reader"}
              {o.reader === "model" && o.leaves_installation && " · leaves this installation"}
              <InfoTip label="About who reads">
                {o.reader === "model" ? (
                  <p>
                    The reading seat&apos;s model reads each section. Code keeps a rule only where its sentence stands
                    in the section.
                  </p>
                ) : (
                  <>
                    <p>
                      The built-in reader lists the sentences that hold a rule word — must, only, at most — for a
                      person to turn into rules. It asks no model.
                    </p>
                    {o.reader_note && <p>A model does not read here: {o.reader_note}.</p>}
                  </>
                )}
              </InfoTip>
            </p>
          )}
          {overview.isPending ? (
            <p className="text-xs text-fg-subtle">Loading…</p>
          ) : (o?.documents.length ?? 0) === 0 ? (
            <p className="text-sm text-fg-muted">No design document yet.</p>
          ) : (
            <ul className="divide-y divide-border">
              {o!.documents.map((d) => (
                <li key={d.id} className="flex flex-wrap items-center justify-between gap-2 py-2">
                  <span className="flex min-w-0 items-center gap-2 text-sm text-fg">
                    <FileText className="size-4 shrink-0 text-fg-subtle" aria-hidden />
                    <span className="truncate">{d.filename}</span>
                    <Badge tone={d.read_state === "failed" ? "danger" : d.read_state === "read" ? "accent" : "neutral"}>
                      {READ_STATE[d.read_state]}
                    </Badge>
                  </span>
                  <span className="flex items-center gap-2 text-xs text-fg-muted">
                    {d.sections_read} of {n(d.sections, "section")} · {n(d.items, "item")}
                    {d.dropped > 0 && ` · ${d.dropped} dropped`}
                    {run && d.read_state !== "queued" && d.read_state !== "reading" && (
                      <Button size="sm" variant="ghost" loading={again.isPending} onClick={() => again.mutate(d.id)}>
                        <RotateCw /> Read again
                      </Button>
                    )}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </Panel>

      {any && <RulesPanel target={t} busy={reading} />}
      {any && <ItemsPanel target={t} overview={o!} run={run} onChange={fresh} />}
      {any && <NextPanel target={t} run={run} onChange={fresh} />}
    </div>
  );
}

/** How the approved rules stand after the scans so far: states and counts. */
function RulesPanel({ target: t, busy }: { target: TargetRow; busy: boolean }) {
  const ledger = useQuery({
    queryKey: ["design-rules", t.id],
    queryFn: () => api.get<DesignRuleLedger>(`/targets/${t.id}/design/rules`),
    refetchInterval: busy ? 4000 : false,
  });
  const l = ledger.data;
  const c = l?.counts ?? {};
  return (
    <Panel aria-label="Rules of the design">
      <PanelHeader
        eyebrow="Design"
        title="Rules"
        info={
          <>
            The approved rules, and what the scans showed of each. Held: a scan asked, and the application refused.
            Not held: a finding. Not tested says why — no account for the role, no function known, or a test that
            would change the target. A rule over several steps is left for a person.
          </>
        }
      />
      <div className="space-y-2 px-3.5 py-3">
        <p className="text-sm text-fg">
          {l
            ? `${n(l.total, "rule")} · ${l.tested} tested · ${c.broken ?? 0} not held · ${c.not_tested ?? 0} not tested` +
              ((c.for_person ?? 0) > 0 ? ` · ${c.for_person} for a person` : "")
            : "Loading…"}
        </p>
        {l && l.total === 0 && <p className="text-xs text-fg-muted">Approve what was read to make it a rule.</p>}
        <ul className="divide-y divide-border">
          {(l?.rules ?? []).map((r) => (
            <li key={r.id} className="flex items-start justify-between gap-3 py-2">
              <span className="min-w-0 text-sm text-fg">
                <span className="font-mono text-xs text-fg-subtle">{r.number}</span> {r.statement}
                {r.where && <span className="ml-1.5 font-mono text-xs text-fg-subtle">{r.where}</span>}
              </span>
              <span className="flex shrink-0 items-center gap-1.5">
                <Badge tone={VERDICT[r.verdict].tone}>{VERDICT[r.verdict].label}</Badge>
                <InfoTip label={`About rule ${r.number}`}>
                  {r.quote && (
                    <p>
                      &ldquo;{r.quote}&rdquo;
                      {r.section && ` — ${r.section}`}
                      {r.page > 0 && `, page ${r.page}`}
                    </p>
                  )}
                  {r.why && <p>{r.why}.</p>}
                </InfoTip>
              </span>
            </li>
          ))}
        </ul>
      </div>
    </Panel>
  );
}

/** What was read, for a person to approve, exclude and match to accounts. */
function ItemsPanel({
  target: t,
  overview: o,
  run,
  onChange,
}: {
  target: TargetRow;
  overview: DesignOverview;
  run: boolean;
  onChange: () => void;
}) {
  const [kind, setKind] = useState("");
  // What waits for a decision first; everything, where nothing waits.
  const waiting = Object.values(o.counts).some((by) => (by.pending ?? 0) > 0);
  const [status, setStatus] = useState<DesignItemStatus | "">(waiting ? "pending" : "");
  const query = new URLSearchParams({ ...(kind ? { kind } : {}), ...(status ? { item_status: status } : {}) });
  const items = useQuery({
    queryKey: ["design-items", t.id, kind, status],
    queryFn: () => api.get<DesignItem[]>(`/targets/${t.id}/design/items?${query.toString()}`),
  });
  const failed = (e: unknown) => toast("Couldn't update", { tone: "error", description: (e as ApiError).message });
  const one = useMutation({
    mutationFn: ({ id, body }: { id: string; body: Record<string, unknown> }) =>
      api.patch<DesignItem>(`/design/items/${id}`, body),
    onSuccess: onChange,
    onError: failed,
  });
  const all = useMutation({
    mutationFn: () =>
      api.post<{ changed: number }>(`/targets/${t.id}/design/items/decide`, { status: "approved", ...(kind ? { kind } : {}) }),
    onSuccess: (d) => {
      onChange();
      toast(`${n(d.changed, "item")} approved`, { tone: "success" });
    },
    onError: failed,
  });
  const pending = Object.entries(o.counts)
    .filter(([k]) => !kind || k === kind)
    .reduce((sum, [, by]) => sum + (by.pending ?? 0), 0);

  return (
    <Panel aria-label="What was read">
      <PanelHeader
        eyebrow="Design"
        title="What was read"
        info={
          <>
            <p>
              Each item is something the document says, with its sentence. Approve what is right, exclude what is
              not. Only an approved item steers a scan; one you edit or write counts the same.
            </p>
            <p>
              For a role, say which account of this target stands for it — or that none was given. A rule about a
              role is tested as that account.
            </p>
          </>
        }
        actions={
          run && pending > 0 ? (
            <Button size="sm" loading={all.isPending} onClick={() => all.mutate()}>
              <ListChecks /> Approve {pending} pending
            </Button>
          ) : undefined
        }
      />
      <div className="space-y-2 px-3.5 py-3">
        <div className="flex flex-wrap items-center gap-2">
          <select aria-label="Kind" className={selectClass} value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="">Every kind</option>
            {o.kinds.map((k) => (
              <option key={k} value={k}>
                {KIND[k] ?? k}
              </option>
            ))}
          </select>
          <select
            aria-label="Status"
            className={selectClass}
            value={status}
            onChange={(e) => setStatus(e.target.value as DesignItemStatus | "")}
          >
            <option value="">Every status</option>
            <option value="pending">Pending</option>
            <option value="approved">Approved</option>
            <option value="excluded">Excluded</option>
          </select>
        </div>
        {items.isPending ? (
          <p className="text-xs text-fg-subtle">Loading…</p>
        ) : (items.data?.length ?? 0) === 0 ? (
          <p className="text-sm text-fg-muted">Nothing here.</p>
        ) : (
          <ul className="divide-y divide-border">
            {items.data!.map((i) => (
              <li key={i.id} className="space-y-1 py-2">
                <div className="flex items-start justify-between gap-3">
                  <span className="min-w-0 text-sm text-fg">
                    <span className="font-mono text-xs text-fg-subtle">{i.number}</span>{" "}
                    <Badge tone="outline">{KIND[i.kind] ?? i.kind}</Badge> {i.statement}
                    {i.stale && (
                      <Badge tone="outline" className="ml-1.5">
                        No longer in the document
                      </Badge>
                    )}
                  </span>
                  <span className="flex shrink-0 items-center gap-1.5">
                    <InfoTip label={`About item ${i.number}`}>
                      {i.quote ? (
                        <p>
                          &ldquo;{i.quote}&rdquo;
                          {i.section_title && ` — ${i.section_title}`}
                          {i.page > 0 && `, page ${i.page}`}
                        </p>
                      ) : (
                        <p>Written by a person: no sentence of a document stands behind it.</p>
                      )}
                      <p>
                        {i.source === "model"
                          ? "Read by a model."
                          : i.source === "built-in"
                            ? "Listed by the built-in reader."
                            : "Written by a person."}
                      </p>
                    </InfoTip>
                    {run && i.status !== "approved" && (
                      <Button
                        size="sm"
                        variant="secondary"
                        aria-label={`Approve item ${i.number}`}
                        onClick={() => one.mutate({ id: i.id, body: { status: "approved" } })}
                      >
                        Approve
                      </Button>
                    )}
                    {run && i.status !== "excluded" && (
                      <Button
                        size="sm"
                        variant="ghost"
                        aria-label={`Exclude item ${i.number}`}
                        onClick={() => one.mutate({ id: i.id, body: { status: "excluded" } })}
                      >
                        Exclude
                      </Button>
                    )}
                  </span>
                </div>
                {i.kind === "role" && (
                  <label className="flex flex-wrap items-center gap-2 text-xs text-fg-muted">
                    Account
                    <select
                      aria-label={`Account of ${i.attributes.role ?? i.statement}`}
                      className={selectClass}
                      disabled={!run}
                      value={i.links.account_confirmed ? (i.links.account ?? "") : ""}
                      onChange={(e) => one.mutate({ id: i.id, body: { account: e.target.value } })}
                    >
                      <option value="">Not said</option>
                      {o.accounts.map((a) => (
                        <option key={a.label} value={a.label}>
                          {a.title}
                        </option>
                      ))}
                    </select>
                    {!i.links.account_confirmed && i.links.account && <span>Suggested: {i.links.account}</span>}
                  </label>
                )}
              </li>
            ))}
          </ul>
        )}
      </div>
    </Panel>
  );
}

/** What the approved rules lead to: the catalog filled in, a brief, and the
 *  design set beside what the scans saw. */
function NextPanel({ target: t, run, onChange }: { target: TargetRow; run: boolean; onChange: () => void }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const catalog = useQuery({
    queryKey: ["design-catalog", t.id],
    queryFn: () => api.get<DesignCatalogProposal>(`/targets/${t.id}/design/catalog`),
  });
  const compare = useQuery({
    queryKey: ["design-compare", t.id],
    queryFn: () => api.get<DesignCompare>(`/targets/${t.id}/design/compare`),
  });
  const fill = useMutation({
    mutationFn: () => api.post<DesignCatalogProposal>(`/targets/${t.id}/design/catalog`),
    onSuccess: (d) => {
      onChange();
      void qc.invalidateQueries({ queryKey: ["specs", t.id] });
      toast("Catalog filled in", {
        tone: "success",
        description: `${n(d.functions_changed, "function")} changed, ${d.functions_added} added as pending.`,
      });
    },
    onError: (e) => toast("Couldn't fill in the catalog", { tone: "error", description: (e as ApiError).message }),
  });
  const brief = useMutation({
    mutationFn: () => api.post<AiProposal>("/ai/proposals", { agent: "design_brief", subject_id: t.id }),
    onSuccess: () => {
      for (const key of [["ai-proposals"], ["ai-stats"]]) void qc.invalidateQueries({ queryKey: key });
      toast("Design brief proposed", { tone: "success", description: "It waits in Approvals for a decision." });
    },
    onError: (e) => toast("Couldn't propose a brief", { tone: "error", description: (e as ApiError).message }),
  });
  const c = catalog.data;
  const d = compare.data;
  const toFill = (c?.functions.length ?? 0) + (c?.new.length ?? 0);
  return (
    <Panel aria-label="From the rules">
      <PanelHeader
        eyebrow="Design"
        title="From the rules"
        info={
          <>
            <p>
              The catalog: who a function is for, what its fields may hold, and functions the document names that the
              catalog lacks, added as pending. Nothing the catalog already holds is overwritten.
            </p>
            <p>
              A design brief says, for each rule, what a tester would try first. A person approves it; the round
              designer and the requests a model writes then start from it.
            </p>
          </>
        }
        actions={
          <>
            {run && toFill > 0 && (
              <Button size="sm" variant="secondary" loading={fill.isPending} onClick={() => fill.mutate()}>
                <ListChecks /> Fill in the catalog
              </Button>
            )}
            {can("ai:propose") && (
              <Button size="sm" loading={brief.isPending} onClick={() => brief.mutate()}>
                <Sparkles /> Propose a design brief
              </Button>
            )}
          </>
        }
      />
      <div className="space-y-1.5 px-3.5 py-3 text-sm text-fg">
        <p>
          Catalog: {c ? `${n(c.functions.length, "function")} to fill in · ${c.new.length} to add` : "Loading…"}
        </p>
        {d && (
          <>
            <p>
              Documented, never seen: {d.never_seen.length}
              {d.never_seen.length > 0 && (
                <span className="ml-1.5 font-mono text-xs text-fg-subtle">
                  {d.never_seen
                    .slice(0, 4)
                    .map((e) => e.path)
                    .join("  ")}
                </span>
              )}
            </p>
            <p>
              Seen, not documented: {d.undocumented.length + d.undocumented_left_out}
              {d.undocumented.length > 0 && (
                <span className="ml-1.5 font-mono text-xs text-fg-subtle">
                  {d.undocumented
                    .slice(0, 4)
                    .map((e) => e.path)
                    .join("  ")}
                </span>
              )}
            </p>
            <p>
              Roles with no account: {d.roles_without_account.length}
              {d.roles_without_account.length > 0 && (
                <span className="ml-1.5 text-xs text-fg-subtle">
                  {d.roles_without_account.map((r) => r.role).join(", ")}
                </span>
              )}
            </p>
          </>
        )}
      </div>
    </Panel>
  );
}
