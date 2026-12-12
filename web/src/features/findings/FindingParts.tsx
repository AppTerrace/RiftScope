/* The parts of one finding, as its page and its dialog show them. */
import { useQuery } from "@tanstack/react-query";
import { RotateCw } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link } from "react-router-dom";

import {
  Badge,
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  Field,
  InfoTip,
  Input,
  Panel,
  PanelBody,
  PanelHeader,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Skeleton,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api } from "@/lib/api";
import { cn } from "@/lib/cn";
import { absoluteTime, calendarDate, dateTime, isNetworkFinding } from "@/lib/format";
import { CONFIDENCE, PRIORITY, ROLE_LABEL, SCAN_INTENSITY, SCAN_PROFILE } from "@/lib/labels";
import { scanPath, targetPath } from "@/lib/nav";
import type { Finding, FindingEpss, Priority, RunRef } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import { Cvss4Builder } from "./Cvss4Builder";
import { CweListed } from "./CweListed";
import { FiledUnder } from "./FiledUnder";
import { epssNowSummary, epssSummary } from "./epss";
import {
  catalogueEntry,
  isAutoRetestable,
  isRequestParam,
  runLabel,
  scoreRating,
  shownParam,
  sightings,
} from "./lifecycle";
import { Cvss31Dialog } from "./PersonPanels";
import { ProofCard } from "./ProofCard";
import { remediationQuery } from "./remediation";
import { useAssignees, useFindingProof, type FindingActions } from "./useFindingActions";
import { toolName } from "./work";

const PRIORITIES: Priority[] = ["p1", "p2", "p3", "p4"];

/** One label and its value, in a panel's list. */
function Row({ label, children }: { label: ReactNode; children: ReactNode }) {
  return (
    <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1 py-2">
      <dt className="text-fg-muted">{label}</dt>
      <dd className="min-w-0 text-right text-fg">{children}</dd>
    </div>
  );
}

/** The target's name, linked to its page for those who can open it. */
function TargetName({ finding: f }: { finding: Finding }) {
  const { can } = useAuth();
  const name = f.target_label || f.target_hostname || "Target";
  return can("targets:read") ? (
    <Link to={targetPath(f.project_id, f.target_id)} className="text-accent-text hover:underline">
      {name}
    </Link>
  ) : (
    <>{name}</>
  );
}

/** The method of the request that showed the finding: the traced function's,
 *  or the first kept request's. "" when neither is known. */
function useMethod(f: Finding): string {
  const proof = useFindingProof(f.id);
  const kept = proof.data?.exchanges ?? [];
  return f.trace?.method || (kept.find((x) => x.role === "proof") ?? kept[0])?.method || "";
}

/** "A03:2021 / A05:2025": a finding's category of both editions of the OWASP
 *  Top 10, and of the API list on an API. One filed under another list is
 *  shown as it was filed. */
function owaspCategories(
  f: Pick<Finding, "owasp_category" | "owasp_2021" | "owasp_2025" | "owasp_api">,
): string {
  const shown = [f.owasp_2021, f.owasp_2025, f.owasp_api].filter(Boolean);
  return shown.length ? shown.join(" / ") : f.owasp_category;
}

/** "Shop web · GET /search?q= · parameter q · CWE-89 · A03:2021 / A05:2025":
 *  where the finding is, in one line. */
export function WhereLine({ finding: f }: { finding: Finding }) {
  const method = useMethod(f);
  const param = shownParam(f);
  const parts: ReactNode[] = [<TargetName key="t" finding={f} />];
  if (f.endpoint) {
    parts.push(
      <span key="e" className="font-mono text-xs [overflow-wrap:anywhere]">
        {method && `${method} `}
        {f.endpoint}
      </span>,
    );
  }
  if (param) {
    parts.push(
      isRequestParam(f) ? (
        <span key="p">
          parameter <span className="font-mono text-xs">{param}</span>
        </span>
      ) : (
        <span key="p" className="font-mono text-xs [overflow-wrap:anywhere]">
          {param}
        </span>
      ),
    );
  }
  if (f.cwe) {
    parts.push(
      <span key={f.cwe} className="inline-flex items-center gap-1">
        {f.cwe}
        <CweListed finding={f} />
      </span>,
    );
  }
  for (const id of f.cve ? f.cve.split(", ").filter(Boolean) : []) {
    parts.push(<span key={id}>{id}</span>);
  }
  const owasp = owaspCategories(f);
  if (owasp) {
    parts.push(
      <span key="o" className="inline-flex items-center gap-1">
        OWASP {owasp}
        <FiledUnder finding={f} />
      </span>,
    );
  }
  return (
    <p className="flex flex-wrap items-baseline gap-x-1.5 gap-y-0.5 text-sm text-fg-muted">
      {parts.map((p, i) => (
        <span key={i} className="inline-flex items-baseline gap-x-1.5">
          {i > 0 && <span aria-hidden>·</span>}
          {p}
        </span>
      ))}
    </p>
  );
}

/** The one state a finding is in that its buttons do not say: a retest under
 *  way or waiting for someone, a retest plan waiting for approval, or a
 *  refused automated retest. */
export function FindingState({ a }: { a: FindingActions }) {
  const f = a.finding;
  const auto = isAutoRetestable(f);
  let text: ReactNode = null;
  let tip: ReactNode = null;
  if (f.status === "retest" && auto) {
    text = (
      <>
        <RotateCw className="size-3 animate-spin" aria-hidden /> Retesting: re-running the check.
      </>
    );
    tip = "If no result arrives, retest the fix by hand and record the retest: its outcome closes or reopens the finding.";
  } else if (a.pendingPlanId) {
    text = (
      <>
        Retest plan under way.{" "}
        <Link to={scanPath(a.pendingPlanId)} className="text-accent-text underline-offset-2 hover:underline">
          Open the plan
        </Link>
      </>
    );
    tip = "When the plan's scan has ended, its outcome closes or reopens the finding. A rejected plan decides nothing.";
  } else if (f.status === "retest") {
    text = "Waiting for a manual retest.";
    tip = "Retest the fix by hand and record the retest: its outcome closes or reopens the finding.";
  } else if (a.autoRefused) {
    text = "The automated retest was refused.";
    tip = "The target cannot be scanned now. Retest the fix by hand and record the retest: its outcome closes or reopens the finding.";
  } else if (f.status === "fix_claimed" && auto && !a.canRun) {
    text = "Fix claimed. Waiting for someone who can run scans to retest it.";
  } else if (f.status === "fix_claimed" && a.retestKind === "plan" && !a.canRun && !a.canTriage) {
    text = "Fix claimed. Waiting for someone who can run scans to plan its retest.";
  }
  if (!text) return null;
  return (
    <p role="status" className="flex items-center gap-1.5 text-xs text-fg-muted">
      {text}
      {tip && <InfoTip label="About this state">{tip}</InfoTip>}
    </p>
  );
}

/* ── Details ──────────────────────────────────────────────────────────────── */

/** The note the team wrote when it decided about the finding (confirmed it,
 *  dismissed it with a reason, accepted its risk), or a rule's. */
export function NotePanel({ finding: f }: { finding: Finding }) {
  if (!f.triage_note) return null;
  return (
    <Panel aria-label="Note">
      <PanelHeader title="Note" />
      <PanelBody>
        <p className="text-sm break-words whitespace-pre-line text-fg">{f.triage_note}</p>
      </PanelBody>
    </Panel>
  );
}

/** What showed the finding, first: the redacted evidence, what it means, the
 *  requests kept, and what the last retest saw. */
export function EvidencePanel({ finding: f }: { finding: Finding }) {
  return (
    <Panel aria-label="Evidence" className="overflow-hidden">
      <PanelHeader title="Evidence" actions={<span className="text-xs text-fg-muted">Secrets redacted</span>} />
      {f.evidence && (
        <pre className="max-h-72 overflow-auto border-b border-border bg-bg-subtle px-3.5 py-3 font-mono text-xs/relaxed whitespace-pre-wrap text-fg">
          {f.evidence}
        </pre>
      )}
      {f.description ? (
        <p className="px-3.5 py-3 text-sm text-fg">{f.description}</p>
      ) : (
        !f.evidence && <p className="px-3.5 py-3 text-sm text-fg-muted">No evidence captured.</p>
      )}
      <ProofCard finding={f} />
      {f.retest_evidence && f.status !== "retest" && (
        <details className="border-t border-border px-3.5 py-3">
          <summary className="cursor-pointer text-sm text-fg">What the last retest sent and was answered</summary>
          <pre className="mt-2 max-h-64 overflow-auto rounded-[var(--radius-md)] bg-bg-subtle p-3 font-mono text-xs whitespace-pre-wrap text-fg-muted">
            {f.retest_evidence}
          </pre>
        </details>
      )}
    </Panel>
  );
}

/** The fix in two lines, from the full advice, with the way to all of it. */
export function FixInShort({ finding: f, onOpenFix }: { finding: Finding; onOpenFix: () => void }) {
  const query = useQuery(remediationQuery(f.id));
  if (query.isError) return null;
  const r = query.data;
  const plain = r && !r.short_term && !r.permanent_fix ? r.action || r.summary : "";
  return (
    <Panel aria-label="Fix in short">
      <PanelHeader title="Fix in short" />
      <PanelBody className="space-y-2 text-sm">
        {!r ? (
          <div role="status" aria-label="Loading the fix" className="space-y-2">
            <Skeleton className="w-full" />
            <Skeleton className="w-2/3" />
          </div>
        ) : (
          <>
            {r.short_term && (
              <p>
                <span className="font-medium text-fg">Now: </span>
                <span className="text-fg-muted">{r.short_term}</span>
              </p>
            )}
            {r.permanent_fix && (
              <p>
                <span className="font-medium text-fg">For good: </span>
                <span className="text-fg-muted">{r.permanent_fix}</span>
              </p>
            )}
            {plain && <p className="text-fg-muted">{plain}</p>}
          </>
        )}
        <button
          type="button"
          onClick={onOpenFix}
          className="text-xs font-medium text-accent-text underline-offset-2 hover:underline"
        >
          Full fix guidance
        </button>
      </PanelBody>
    </Panel>
  );
}

/** Whether the request that showed the finding was sent signed in: as the
 *  account that sent it, or — the scan's own session — as the target signs
 *  the scanner in. Null when that is not known. */
function useSignedIn(f: Finding): string | null {
  const { can } = useAuth();
  const proof = useFindingProof(f.id);
  const target = useQuery({
    queryKey: ["target", f.target_id],
    queryFn: () => api.get<TargetRow>(`/targets/${f.target_id}`),
    enabled: can("targets:read"),
    retry: false,
  });
  const kept = proof.data?.exchanges ?? [];
  const shown = kept.find((x) => x.role === "proof") ?? kept[0];
  const auth = target.data?.auth_kind;
  if (shown) {
    if (shown.who === "anonymous") return "No";
    if (shown.who) return `Yes, as ${shown.who}`;
  }
  if (auth === "none") return "No";
  if (shown && auth) return "Yes";
  return null;
}

/** Where the finding is: the target, the request, the parameter. */
export function WherePanel({ finding: f }: { finding: Finding }) {
  const method = useMethod(f);
  const signedIn = useSignedIn(f);
  const param = shownParam(f);
  const network = isNetworkFinding(f);
  return (
    <Panel aria-label="Where">
      <PanelHeader title="Where" />
      <dl className="divide-y divide-border px-3.5 text-sm">
        <Row label="Target">
          <TargetName finding={f} />
          {f.target_label && f.target_hostname && (
            <span className="block font-mono text-xs text-fg-subtle">{f.target_hostname}</span>
          )}
        </Row>
        {f.endpoint && (
          <Row label={network ? "Address" : f.engine === "apk" ? "In the app" : "Request"}>
            <span className="font-mono text-xs [overflow-wrap:anywhere]">
              {method && `${method} `}
              {f.endpoint}
            </span>
          </Row>
        )}
        {f.affected && f.affected.length > 0 && (
          <Row label="Also at">
            <details>
              <summary className="cursor-pointer text-xs text-fg-muted">
                {f.affected.length.toLocaleString()} other address{f.affected.length === 1 ? "" : "es"}
              </summary>
              <ul className="mt-1 space-y-0.5 font-mono text-xs [overflow-wrap:anywhere]">
                {f.affected.map((a) => (
                  <li key={a}>{a}</li>
                ))}
              </ul>
            </details>
          </Row>
        )}
        {param && isRequestParam(f) && (
          <Row label="Parameter">
            <span className="font-mono text-xs">{param}</span>
          </Row>
        )}
        {f.trace && (
          <Row label="Function">
            <span className="font-mono text-xs">
              {f.trace.method} {f.trace.path}
            </span>
            <span className="block text-xs text-fg-subtle">
              {f.trace.source_section ? `${f.trace.source_section} · ` : ""}
              {f.trace.spec_filename}
            </span>
          </Row>
        )}
        {signedIn && <Row label="Seen while signed in">{signedIn}</Row>}
      </dl>
    </Panel>
  );
}

/* ── Side ─────────────────────────────────────────────────────────────────── */

/** "pentest round 2", "a full scan": a run, inside a sentence. */
function runPhrase(run: RunRef): string {
  const label = runLabel(run);
  return run.pentest_id ? label.toLowerCase() : `a ${label.toLowerCase()}`;
}

function runDetail(run: RunRef): string {
  return [
    run.finished_at ? dateTime(run.finished_at) : "",
    SCAN_PROFILE[run.profile]?.label,
    SCAN_INTENSITY[run.intensity]?.label,
  ]
    .filter(Boolean)
    .join(" · ");
}

interface TraceItem {
  key: string;
  tone: "danger" | "accent" | "neutral";
  title: string;
  detail?: string;
  /** The run's own page, for those who can open it. */
  to?: string;
}

/** Which runs reported the finding, how it stands with the latest, and what
 *  the last retest saw. */
export function TracePanel({ finding: f }: { finding: Finding }) {
  const { can } = useAuth();
  // A scan's page is in the Scans section, for those who read targets.
  const runTo = (run: RunRef) => (can("targets:read") ? scanPath(run.scan_id) : undefined);
  const app = f.engine === "apk";
  const latest = app ? "the latest build" : "the latest scan";
  const items: TraceItem[] = [];
  if (f.source_tool) {
    items.push({
      key: "found",
      tone: "danger",
      title: `Imported from ${toolName(f.source_tool)}`,
      detail: [f.imported_by_name, dateTime(f.created_at)].filter(Boolean).join(" · "),
    });
  } else if (f.is_manual) {
    items.push({ key: "found", tone: "danger", title: "Recorded by hand", detail: dateTime(f.created_at) });
  } else if (f.feed_matched_at) {
    // Filed from the feed: no run found it, and it must not read as if one had.
    items.push({
      key: "found",
      tone: "neutral",
      title: "Matched by the CVE feed",
      detail: `${dateTime(f.feed_matched_at)} · ${app ? "a library of the latest build on record" : "a version a scan had recorded"}; not observed since`,
    });
  } else if (f.found_by) {
    items.push({
      key: "found",
      tone: "danger",
      title: `Found by ${runPhrase(f.found_by)}`,
      detail: runDetail(f.found_by),
      to: runTo(f.found_by),
    });
  } else {
    items.push({
      key: "found",
      tone: "danger",
      title: app ? "Found by the app analysis" : "Found by a scan",
      detail: dateTime(f.created_at),
    });
  }
  for (const other of f.also_reported_by ?? []) {
    items.push({
      key: `also-${other.tool}`,
      tone: "neutral",
      title: `Also reported by ${toolName(other.tool)}`,
      detail: other.at ? `Imported ${dateTime(other.at)}` : undefined,
    });
  }
  if (f.lead) {
    items.push({
      key: "lead",
      tone: "neutral",
      title: "Not confirmed yet",
      detail: f.source_tool
        ? `Imported from ${toolName(f.source_tool)}: a lead until a person signs it off`
        : f.is_manual
          ? "Written with nothing on record behind it, or through an API token"
          : "The engine was not sure of it",
    });
  }
  if (f.signed_off_at) {
    items.push({
      key: "signed",
      tone: "accent",
      title: f.signed_off_by_name ? `Signed off by ${f.signed_off_by_name}` : "Signed off",
      detail:
        dateTime(f.signed_off_at) +
        (f.signed_off_origin === "migration" ? " · confirmed before sign-offs were recorded; read from the audit log" : ""),
    });
  } else if (f.awaiting === "sign_off" && !f.lead) {
    items.push({
      key: "signed",
      tone: "neutral",
      title: "Not signed off",
      detail: "A report with it in its body is not released until a person confirms it",
    });
  }
  if (f.awaiting === "evidence") {
    items.push({
      key: "evidence",
      tone: "neutral",
      title: "Nothing on record behind it",
      detail: "Attach a file or write the steps to reproduce it: it is not signed off without",
    });
  }
  if (f.last_seen_by && f.found_by && f.last_seen_by.scan_id !== f.found_by.scan_id) {
    items.push({
      key: "again",
      tone: "danger",
      title: `Seen again by ${runPhrase(f.last_seen_by)}`,
      detail: runDetail(f.last_seen_by),
      to: runTo(f.last_seen_by),
    });
  }
  if (f.latest_run === "not_checked") {
    items.push({ key: "latest", tone: "neutral", title: `Not checked by ${latest}`, detail: "Not taken as fixed" });
  } else if (f.latest_run === "no_longer_observed") {
    items.push({ key: "latest", tone: "accent", title: `No longer seen by ${latest}` });
  }
  if (f.last_retest_at && f.retest_reproduced !== null) {
    items.push({
      key: "retest",
      tone: f.retest_reproduced ? "danger" : "accent",
      // Only a retest that closed it says "fixed": a look again decides nothing.
      title: `Retested: ${f.retest_reproduced ? "still present" : f.status === "closed" ? "not reproduced (fixed)" : "not reproduced"}`,
      detail: dateTime(f.last_retest_at),
    });
  }
  return (
    <Panel aria-label="Trace">
      <PanelHeader title="Trace" />
      <PanelBody className="space-y-3">
        <ol className="space-y-3">
          {items.map((it) => (
            <li key={it.key} className="flex gap-2.5">
              <span
                aria-hidden
                className={cn(
                  "mt-1.5 size-2 shrink-0 rounded-full",
                  it.tone === "danger" ? "bg-danger" : it.tone === "accent" ? "bg-accent-line" : "bg-fg-subtle",
                )}
              />
              <span className="flex min-w-0 flex-col gap-0.5">
                {it.to ? (
                  <Link to={it.to} className="text-sm font-medium text-fg underline-offset-2 hover:underline">
                    {it.title}
                  </Link>
                ) : (
                  <span className="text-sm font-medium text-fg">{it.title}</span>
                )}
                {it.detail && <span className="text-xs text-fg-muted">{it.detail}</span>}
              </span>
            </li>
          ))}
        </ol>
        <p className="text-xs text-fg-muted" title={absoluteTime(f.feed_matched_at ?? f.last_seen_at)}>
          {f.feed_matched_at ? sightings(f, dateTime) : `Seen ${sightings(f, dateTime)}`}
        </p>
      </PanelBody>
    </Panel>
  );
}

/** Who fixes it, how urgent it is, and what was done to fix it. */
export function WhoPanel({ a }: { a: FindingActions }) {
  const f = a.finding;
  const people = useAssignees(a.canTriage, f.project_id);
  const list = people.data ?? [];
  // Whoever has it stays a choice, even when no longer in the list.
  const options = f.assignee && !list.some((u) => u.id === f.assignee?.id) ? [f.assignee, ...list] : list;
  return (
    <Panel aria-label="Who and when">
      <PanelHeader title="Who and when" />
      <PanelBody className="space-y-3">
        {a.canTriage ? (
          <>
            <Field id="finding-assignee" label="Assignee">
              <Select
                value={f.assignee?.id ?? "none"}
                onValueChange={(v) => a.assign(v === "none" ? null : (options.find((u) => u.id === v) ?? null))}
              >
                <SelectTrigger id="finding-assignee">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="none">Unassigned</SelectItem>
                  {options.map((u) => (
                    <SelectItem key={u.id} value={u.id}>
                      {u.name}
                      {u.role ? ` · ${ROLE_LABEL[u.role] ?? u.role}` : ""}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
            <Field id="finding-priority" label="Priority">
              <Select value={f.priority ?? ""} onValueChange={(v) => a.setPriority(v as Priority)}>
                <SelectTrigger id="finding-priority">
                  <SelectValue placeholder="Set priority" />
                </SelectTrigger>
                <SelectContent>
                  {PRIORITIES.map((p) => (
                    <SelectItem key={p} value={p}>
                      {PRIORITY[p].label} · {PRIORITY[p].short}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
          </>
        ) : (
          <dl className="divide-y divide-border text-sm">
            <Row label="Assignee">{f.assignee?.name ?? "Unassigned"}</Row>
            <Row label="Priority">{f.priority ? `${PRIORITY[f.priority].label} · ${PRIORITY[f.priority].short}` : "—"}</Row>
          </dl>
        )}
        {a.noteShown ? (
          <Field id="fix-note" label="Fix note">
            <div className="flex items-center gap-2">
              <Input
                id="fix-note"
                placeholder="What was changed to fix it"
                maxLength={4000}
                value={a.fixNote}
                onChange={(e) => a.setFixNote(e.target.value)}
              />
              {/* Not every step is a button here (an automated retest is its
                  own request), so the note can be saved on its own. */}
              {a.noteChanged && (
                <Button size="sm" loading={a.patch.isPending} onClick={a.saveNote}>
                  Save note
                </Button>
              )}
            </div>
          </Field>
        ) : (
          f.fix_note && (
            <div className="text-sm">
              <div className="text-xs text-fg-muted">Fix note</div>
              <p className="mt-0.5 break-words text-fg">{f.fix_note}</p>
            </div>
          )
        )}
      </PanelBody>
    </Panel>
  );
}

/** The ratings: the engine's CVSS 3.1 score, the CVSS 4.0 a person gives or
 *  confirms, and how sure the engine was. */
export function RatingPanel({ a }: { a: FindingActions }) {
  const f = a.finding;
  const { user } = useAuth();
  // The engine's own score is the team's working detail, not the client's.
  const team = user?.role !== "ClientViewer";
  const [rating, setRating] = useState(false);
  const [rating31, setRating31] = useState(false);
  const own31 = f.person_cvss3_vector ?? "";
  const proposed = f.cvss4_vector || f.cvss4_proposed_vector;
  const scored = !!f.cvss4_vector;
  return (
    <Panel aria-label="Rating">
      <PanelHeader
        title="Rating"
        info={
          team
            ? "The engine scores what it finds with CVSS 3.1. The finding's severity is CVSS 4.0: the engine may propose a vector, and a person rates or confirms it. A tester may also rate it with CVSS 3.1: that score is kept beside the others and printed in reports, and does not change the severity."
            : "The finding's severity is CVSS 4.0. A proposed score has not been confirmed by a tester yet."
        }
      />
      <dl className="divide-y divide-border px-3.5 text-sm">
        {team && (
          <Row label={f.cvss_version ? `Engine score (CVSS ${f.cvss_version})` : "Engine score"}>
            <span title={f.cvss_vector || undefined}>
              {f.cvss_score > 0 ? `${f.cvss_score.toFixed(1)} ${scoreRating(f.cvss_score)}` : "—"}
            </span>
          </Row>
        )}
        <Row label="CVSS 4.0">
          <span className="inline-flex flex-wrap items-center justify-end gap-1.5">
            {scored ? (
              <span className="font-medium tabular-nums" title={f.cvss4_vector}>
                {f.cvss4_score.toFixed(1)} {scoreRating(f.cvss4_score)}
              </span>
            ) : (
              <span className="text-fg-muted">{proposed ? "Proposed, not rated" : "Not rated yet"}</span>
            )}
            {scored && !f.severity_confirmed && <Badge tone="outline">Proposed</Badge>}
            {a.canTriage && proposed && !f.severity_confirmed && (
              <Button size="sm" loading={a.rate.isPending} onClick={() => a.rate.mutate(proposed)}>
                Confirm score
              </Button>
            )}
            {a.canTriage && (
              <Button size="sm" onClick={() => setRating(true)}>
                {scored ? "Change" : "Rate"}
              </Button>
            )}
          </span>
        </Row>
        {(own31 || a.canTriage) && (
          <Row label="CVSS 3.1 by a tester">
            <span className="inline-flex flex-wrap items-center justify-end gap-1.5">
              {own31 ? (
                <span className="font-medium tabular-nums" title={own31}>
                  {(f.person_cvss3_score ?? 0).toFixed(1)} {scoreRating(f.person_cvss3_score ?? 0)}
                </span>
              ) : (
                <span className="text-fg-muted">Not rated</span>
              )}
              {a.canTriage && (
                <Button size="sm" aria-label={own31 ? "Change CVSS 3.1" : "Rate with CVSS 3.1"} onClick={() => setRating31(true)}>
                  {own31 ? "Change" : "Rate"}
                </Button>
              )}
            </span>
          </Row>
        )}
        <Row label="Confidence">{CONFIDENCE[f.confidence]}</Row>
        {f.epss && <EpssRow epss={f.epss} exploited={!!f.known_exploited} catalogue={catalogueEntry(f).trim()} />}
      </dl>
      {rating && <RateDialog a={a} onClose={() => setRating(false)} />}
      {rating31 && <Cvss31Dialog finding={f} onClose={() => setRating31(false)} />}
    </Panel>
  );
}

/** EPSS beside the known-exploited mark, for a finding that names a CVE: the
 *  score the finding keeps and the day it is of, or "Not known" where it keeps
 *  none. What the feed in use says today stands apart, named as today's. */
function EpssRow({ epss, exploited, catalogue }: { epss: FindingEpss; exploited: boolean; catalogue: string }) {
  const scored = epss.known && epss.score !== null;
  const now = epss.now ?? null;
  return (
    <Row
      label={
        <span className="inline-flex items-center gap-1">
          EPSS
          <InfoTip label="About EPSS">
            <p>
              FIRST's Exploit Prediction Scoring System: the probability that the CVE is exploited in the next 30 days,
              and its percentile among all scored CVEs.
            </p>
            <p>
              The score is kept with the finding as it stood when the finding was last stored, with the day it is of
              {epss.model_version ? ` and the model that made it (${epss.model_version})` : ""}. It comes with the CVE
              feed this installation has and is never fetched. A finding that names several CVEs keeps the highest
              score of theirs.
            </p>
            {now && (
              <p>
                Now: what the feed in use says today
                {now.scored_on ? `, scored ${calendarDate(now.scored_on)}` : ""}
                {now.cve ? `, for ${now.cve}` : ""}. The finding takes it over the next time it is stored.
              </p>
            )}
            {exploited && catalogue && <p>Known exploited: {catalogue}</p>}
            <p>It does not change the finding's severity or priority.</p>
          </InfoTip>
        </span>
      }
    >
      <span className="inline-flex flex-wrap items-center justify-end gap-1.5">
        {exploited && (
          <Badge tone="danger" title={catalogue || undefined}>
            Known exploited
          </Badge>
        )}
        {scored ? (
          <>
            <span className="font-medium tabular-nums" title={epss.cve || undefined}>
              {epssSummary(epss)}
            </span>
            {epss.scored_on && <span className="text-fg-muted">· as of {calendarDate(epss.scored_on)}</span>}
            {epss.stale && epss.age_days !== null && <Badge tone="outline">{epss.age_days} days old</Badge>}
          </>
        ) : (
          <span className="text-fg-muted">Not known</span>
        )}
        {now && (
          <span className="text-fg-muted tabular-nums" title={now.cve || undefined}>
            · now {epssNowSummary(now)}
          </span>
        )}
      </span>
    </Row>
  );
}

/** Rate the finding with CVSS 4.0, starting from its vector or the proposed one. */
function RateDialog({ a, onClose }: { a: FindingActions; onClose: () => void }) {
  const f = a.finding;
  const [vector, setVector] = useState(f.cvss4_vector || f.cvss4_proposed_vector || "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N");
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        style={{ maxWidth: "40rem" }}
        title="Rate with CVSS 4.0"
        description={f.title}
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              size="sm"
              variant="primary"
              loading={a.rate.isPending}
              onClick={() => a.rate.mutate(vector, { onSuccess: onClose })}
            >
              Save rating
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Cvss4Builder vector={vector} onChange={setVector} />
          <p className="font-mono text-2xs break-all text-fg-subtle">{vector}</p>
          <p className="text-xs text-fg-muted">
            Saving sets the finding's severity from this score and proposes its priority again.
          </p>
        </div>
      </DialogContent>
    </Dialog>
  );
}
