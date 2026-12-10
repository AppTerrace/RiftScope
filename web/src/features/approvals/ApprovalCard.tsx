import { useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { Check, CircleCheck, Crosshair, Play, Sparkles, X } from "lucide-react";
import { useId, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";

import { Button, InfoTip, Skeleton } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { capitalize, plural, scanName, shortDate, when } from "@/features/home/format";
import { RoundPlanDialog } from "@/features/pentests/PentestPanel";
import { planFacts } from "@/features/scans/planFacts";
import { api } from "@/lib/api";
import { cn } from "@/lib/cn";
import { absoluteTime } from "@/lib/format";
import { targetPath } from "@/lib/nav";
import { toast } from "@/lib/toast";
import type { Finding, Scan, ScanRow, Target, TargetType } from "@/lib/types";
import type { AiProposal, RoundPlanPreview, RoundStartResult } from "@/lib/types_ext";
import { useNow } from "@/lib/useNow";
import {
  AGENT_NAME,
  cardFacts,
  failure,
  FINDING_AGENTS,
  planShape,
  PROPOSAL_KIND,
  proposalFacts,
  proposalText,
  ratingWords,
  sameRating,
  scheduleSends,
  whereItGoes,
  type Fact,
  type ProposalText,
} from "./items";
import { RejectDialog } from "./RejectDialog";
import { hostPort, projectChips, windowState, type ChipSpec, type ProjectRef } from "./where";
import { RunConfirmDialog } from "./RunConfirmDialog";
import { runsWords } from "./schedule";
import type { LetterReview, ScheduleRow } from "./types";

/** A decision changes scans, findings, targets and the pentest it is part of. */
function refresh(qc: QueryClient, targetId?: string) {
  for (const key of [
    ["scans"],
    ["scan"],
    ["ai-proposals"],
    ["ai-proposal-plan"],
    ["findings"],
    ["finding"],
    ["pentests"],
    ["audit"],
    ["project-targets"],
    ["targets"],
    ["letters"],
    ["schedules"],
  ]) {
    void qc.invalidateQueries({ queryKey: key });
  }
  if (targetId) void qc.invalidateQueries({ queryKey: ["target", targetId] });
}

const chipClass =
  "inline-flex h-6 max-w-full items-center gap-1.5 rounded-[var(--radius-sm)] border border-border px-2 text-xs text-fg-muted [&_svg]:size-3.5 [&_svg]:shrink-0";

function Chips({ chips }: { chips: ChipSpec[] }) {
  if (chips.length === 0) return null;
  return (
    <ul aria-label="Where it belongs" className="flex flex-wrap gap-1.5">
      {chips.map((c) => {
        const Icon = c.icon;
        const body = (
          <>
            <Icon aria-hidden />
            <span className="sr-only">{c.title}:</span> <span className="truncate">{c.label}</span>
          </>
        );
        return (
          <li key={`${c.title}:${c.label}`} className="min-w-0">
            {c.to ? (
              <Link
                to={c.to}
                aria-label={`${c.title}: ${c.label}`}
                className={cn(chipClass, "hover:border-border-strong hover:text-fg")}
              >
                {body}
              </Link>
            ) : (
              <span className={cn(chipClass, c.danger && "border-[color-mix(in_srgb,var(--danger)_40%,var(--border))] text-danger")}>
                {body}
              </span>
            )}
          </li>
        );
      })}
    </ul>
  );
}

const FACT_TONE = {
  safe: "bg-accent-weak",
  danger: "bg-danger-weak",
  none: "bg-bg-subtle",
} as const;

/** What a plan sends, what it changes on the target and its limits: one box each. */
export function Facts({ facts }: { facts: Fact[] }) {
  if (facts.length === 0) return null;
  return (
    <ul aria-label="What it does" className="grid gap-2 sm:grid-cols-[repeat(auto-fit,minmax(11rem,1fr))]">
      {facts.map((f) => (
        <li
          key={f.label}
          className={cn("min-w-0 space-y-0.5 rounded-[var(--radius-md)] px-2.5 py-2", FACT_TONE[f.tone ?? "none"])}
        >
          <span className="label-mono block">{f.label}</span>
          <span
            className={cn(
              "block text-sm font-medium [overflow-wrap:anywhere]",
              f.tone === "danger" ? "text-danger" : "text-fg",
            )}
          >
            {f.value}
          </span>
        </li>
      ))}
    </ul>
  );
}

function FactsSkeleton() {
  return (
    <div role="status" aria-label="Loading the plan" className="grid gap-2 sm:grid-cols-3">
      {[0, 1, 2].map((i) => (
        <Skeleton key={i} className="h-12 rounded-[var(--radius-md)]" />
      ))}
    </div>
  );
}

const reviewClass = "text-xs font-medium text-accent-text underline-offset-2 hover:text-fg hover:underline";

/** One decision: what kind, what it is about and where it belongs, who
 *  asked and when, the facts that decide it, and the actions. `waiting` says
 *  why it waits for someone else, in place of the actions it cannot take. */
function Card({
  kind,
  title,
  why,
  who,
  at,
  chips = [],
  children,
  review,
  actions,
  waiting,
}: {
  kind: string;
  title: string;
  /** Why it was proposed, behind an ⓘ. */
  why?: string;
  who: string;
  at: string;
  chips?: ChipSpec[];
  children?: ReactNode;
  review?: ReactNode;
  actions: ReactNode;
  waiting?: string;
}) {
  const id = useId();
  const now = useNow(true, 60_000);
  return (
    <article
      aria-labelledby={id}
      className="space-y-2.5 rounded-[var(--radius-lg)] border border-border bg-surface px-4 py-3.5"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <div className="min-w-0 space-y-0.5">
          <p className="label-mono">{kind}</p>
          <h2 id={id} className="inline text-base font-semibold text-fg [overflow-wrap:anywhere]">
            {title}
          </h2>
          {why && (
            <InfoTip label="Why it was proposed" className="ml-1.5">
              {why}
            </InfoTip>
          )}
        </div>
        <p className="text-xs text-fg-muted">
          {who} ·{" "}
          <time dateTime={at} title={absoluteTime(at)}>
            {when(at, now)}
          </time>
        </p>
      </div>
      <Chips chips={chips} />
      {children}
      <div className="flex flex-wrap items-center justify-end gap-2">
        <div className="mr-auto">{review}</div>
        {waiting && <p className="text-xs text-fg-muted">{waiting}</p>}
        {actions}
      </div>
    </article>
  );
}

/** What it is about, besides the project: a target, an agent. */
const targetChip = (name: string, to?: string): ChipSpec => ({ icon: Crosshair, label: name, to, title: "Target" });
const agentChip = (p: Pick<AiProposal, "agent">): ChipSpec => ({
  icon: Sparkles,
  label: AGENT_NAME[p.agent] ?? "AI agent",
  title: "Proposed by",
});

/** What happened, said by the toast: running, or waiting its turn. */
function ranToast(s: Pick<Scan, "status" | "queue_position">, what: string): { title: string; description: string } {
  if (s.status === "queued") {
    return {
      title: `${what} is approved and queued`,
      description: s.queue_position
        ? `Number ${s.queue_position} in line: it starts when a slot is free.`
        : "It starts when a slot is free.",
    };
  }
  return { title: `${what} is approved and running`, description: "Stop it from its page or with the kill switch." };
}

/** "127.0.0.1:8101 · Patient Portal Assessment · window open until 29 Nov". */
function whereItRuns(address: string, project: ProjectRef | undefined, now: number): string {
  if (!project) return address;
  const w = windowState(project, now);
  const window = w.open ? `window open until ${shortDate(project.window_end, now)}` : w.label.toLowerCase();
  return [address, project.name, window].join(" · ");
}

/* ── A scan plan (a planned pentest round too) ─────────────────────────── */

export function ScanPlanCard({
  scan,
  target,
  project,
  askedBy,
  onReview,
  waiting,
}: {
  scan: ScanRow;
  /** The target, where it is known: named, with its host and port. */
  target?: Pick<Target, "id" | "label" | "hostname" | "base_url" | "project_id"> & { type?: TargetType };
  project?: ProjectRef;
  /** Who asked for it, when known: "you", a name, a schedule. */
  askedBy: string | null;
  onReview: () => void;
  /** Why it waits for someone else, when it does. */
  waiting?: string;
}) {
  const qc = useQueryClient();
  const now = useNow(true, 60_000);
  const [rejecting, setRejecting] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const name = target ? target.label || target.hostname : scan.target_hostname;
  const round = scan.pentest_id ? scan.round : null;
  // "Round 3 of Patient portal", "Full scan of Depot gateway".
  const what = round ? `Round ${round} of ${name}` : `${capitalize(scanName(scan))} of ${name}`;
  const facts = planFacts(scan.plan, scan.destructive);
  const changes = facts.changes;
  const approve = useMutation({
    mutationFn: () => api.post<Scan>(`/scans/${scan.id}/approve`, {}),
    onSuccess: (s) => {
      setConfirming(false);
      refresh(qc, scan.target_id);
      const { title, description } = ranToast(s, what);
      toast(title, { tone: "success", description });
    },
    onError: (e) => toast("Couldn't approve", { tone: "error", description: failure(e) }),
  });
  const reject = useMutation({
    mutationFn: (note: string) => api.post<Scan>(`/scans/${scan.id}/reject`, { note }),
    onSuccess: () => {
      setRejecting(false);
      refresh(qc, scan.target_id);
      toast(`${what} is rejected`, { description: "Nothing was sent." });
    },
    onError: (e) => toast("Couldn't reject", { tone: "error", description: failure(e) }),
  });
  const asks = changes.length > 0;
  return (
    <Card
      kind={`${round ? `Pentest round ${round}` : "Scan plan"} · ${planShape(scan)}`}
      title={name}
      who={askedBy ? `Asked by ${askedBy}` : "Asked"}
      at={scan.created_at}
      chips={projectChips(project, now)}
      waiting={waiting}
      review={
        <button type="button" onClick={onReview} className={reviewClass}>
          Review the plan
        </button>
      }
      actions={
        <>
          <Button size="sm" variant="danger" loading={reject.isPending} onClick={() => setRejecting(true)}>
            <X /> Reject…
          </Button>
          <Button
            size="sm"
            variant="primary"
            loading={approve.isPending}
            disabled={!!waiting}
            title={waiting}
            onClick={() => (asks ? setConfirming(true) : approve.mutate())}
          >
            <Play /> {asks ? "Approve and run…" : "Approve and run"}
          </Button>
        </>
      }
    >
      <Facts facts={cardFacts(scan.plan, scan.destructive)} />
      <RejectDialog
        open={rejecting}
        onOpenChange={setRejecting}
        title={round ? `Reject round ${round}` : "Reject this scan plan"}
        consequence="Nothing is sent. The plan stays on record as rejected, with your reason."
        loading={reject.isPending}
        onReject={(note) => reject.mutate(note)}
      />
      {asks && (
        <RunConfirmDialog
          open={confirming}
          onOpenChange={setConfirming}
          title={`Run ${round ? `round ${round}` : `the ${scanName(scan)}`} on ${name} now?`}
          changes={changes}
          where={whereItRuns(target ? hostPort(target) : scan.target_hostname, project, now)}
          limits={facts.limits.join(" + ") || "Its plan's limits"}
          loading={approve.isPending}
          onRun={() => approve.mutate()}
        />
      )}
    </Card>
  );
}

/* ── AI proposals ─────────────────────────────────────────────────────── */

const askedBy = (p: AiProposal) => (p.created_by_name ? `Asked by ${p.created_by_name}` : "Asked");

function useReject(p: AiProposal, done: () => void, { dismissed = false } = {}) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (note: string) => api.post<AiProposal>(`/ai/proposals/${p.id}/reject`, { note }),
    onSuccess: () => {
      done();
      refresh(qc);
      toast(dismissed ? "Proposal dismissed" : "Proposal rejected", { description: "Nothing changed." });
    },
    onError: (e) => toast(dismissed ? "Couldn't dismiss" : "Couldn't reject", { tone: "error", description: failure(e) }),
  });
}

/** The round designer's proposal for a pentest's next round. Its facts are
 *  the plan approving it would make, as things stand now; "Approve and run"
 *  approves exactly that plan (by its digest), or nothing. */
export function RoundProposalCard({
  proposal: p,
  target,
  project,
}: {
  proposal: AiProposal;
  target?: Pick<Target, "id" | "label" | "hostname" | "base_url" | "project_id"> & { type?: TargetType };
  project?: ProjectRef;
}) {
  const qc = useQueryClient();
  const { can } = useAuth();
  const now = useNow(true, 60_000);
  const [rejecting, setRejecting] = useState(false);
  const [confirming, setConfirming] = useState(false);
  // The full plan opens here, in the round plan dialog the pentest panel uses.
  const [reviewing, setReviewing] = useState(false);
  const preview = useQuery({
    queryKey: ["ai-proposal-plan", p.id],
    queryFn: () => api.get<RoundPlanPreview>(`/ai/proposals/${p.id}/plan`),
  });
  const plan = preview.data;
  const both = can("ai:approve") && can("scans:run");
  const name = target ? target.label || target.hostname : null;
  const roundNo = plan?.round ?? (typeof p.proposed.round === "number" ? p.proposed.round : null);
  const what = [roundNo ? `Round ${roundNo}` : "The round", name ? `of ${name}` : null].filter(Boolean).join(" ");
  const start = useMutation({
    mutationFn: () =>
      api.post<RoundStartResult>(`/ai/proposals/${p.id}/approve-and-start`, { plan_digest: plan?.digest ?? "" }),
    onSuccess: (r) => {
      setConfirming(false);
      refresh(qc);
      toast(r.started ? `${what} is approved and running` : `${what} is planned: it waits for approval`, {
        tone: r.started ? "success" : "default",
        description: r.detail || undefined,
      });
    },
    onError: (e) => {
      toast("Couldn't start the round", { tone: "error", description: failure(e) });
      void preview.refetch();
    },
  });
  const planOnly = useMutation({
    mutationFn: () => api.post<AiProposal>(`/ai/proposals/${p.id}/approve`),
    onSuccess: () => {
      refresh(qc);
      toast(`${what} is planned`, { tone: "success", description: "Its plan waits for a second person's approval." });
    },
    onError: (e) => toast("Couldn't approve the proposal", { tone: "error", description: failure(e) }),
  });
  const reject = useReject(p, () => setRejecting(false));
  const second = !!plan?.second_person;
  const facts = plan ? planFacts(plan.plan, plan.destructive) : null;
  const changes = facts?.changes ?? [];
  const asks = changes.length > 0;
  const title = [name, p.title.replace(/ — /, " · ")].filter(Boolean).join(" · ");
  return (
    <Card
      kind={PROPOSAL_KIND.round_designer}
      title={title}
      why={p.rationale || undefined}
      who={askedBy(p)}
      at={p.created_at}
      chips={[...projectChips(project, now), agentChip(p)]}
      review={
        <button type="button" className={reviewClass} onClick={() => setReviewing(true)}>
          Review the plan
        </button>
      }
      actions={
        <>
          <Button size="sm" variant="danger" loading={reject.isPending} onClick={() => setRejecting(true)}>
            <X /> Reject…
          </Button>
          {both && !second ? (
            <Button
              size="sm"
              variant="primary"
              disabled={!plan}
              loading={start.isPending}
              onClick={() => (asks ? setConfirming(true) : start.mutate())}
            >
              <Play /> {asks ? "Approve and run…" : "Approve and run"}
            </Button>
          ) : (
            <Button
              size="sm"
              variant="primary"
              disabled={!plan}
              loading={planOnly.isPending}
              title={second ? "The approval policy needs a second person: the round is planned and waits for their approval" : undefined}
              onClick={() => planOnly.mutate()}
            >
              <Check /> Approve
            </Button>
          )}
        </>
      }
    >
      {preview.isPending ? (
        <FactsSkeleton />
      ) : preview.isError ? (
        <p role="note" className="border-l-2 border-danger bg-danger-weak px-2.5 py-1.5 text-sm text-fg">
          Can't be planned now: {failure(preview.error)}
        </p>
      ) : (
        <Facts facts={cardFacts(preview.data.plan, preview.data.destructive)} />
      )}
      {second && <p className="text-xs text-fg-muted">Approving plans the round; a second person approves it before it runs.</p>}
      <RejectDialog
        open={rejecting}
        onOpenChange={setRejecting}
        title="Reject this round"
        consequence="Nothing is planned or sent. The proposal stays on record as rejected."
        loading={reject.isPending}
        onReject={(note) => reject.mutate(note)}
      />
      {asks && plan && (
        <RunConfirmDialog
          open={confirming}
          onOpenChange={setConfirming}
          title={`Run ${roundNo ? `round ${roundNo}` : "this round"}${name ? ` on ${name}` : ""} now?`}
          changes={changes}
          where={whereItRuns(target ? hostPort(target) : (name ?? ""), project, now)}
          limits={facts?.limits.join(" + ") || "Its plan's limits"}
          loading={start.isPending}
          onRun={() => start.mutate()}
        />
      )}
      {reviewing && (
        <RoundPlanDialog
          proposalId={p.id}
          title={title}
          onClose={() => setReviewing(false)}
          onDone={() => {
            setReviewing(false);
            refresh(qc);
          }}
        />
      )}
    </Card>
  );
}

/** Long enough to fold: the rest opens in place. */
const FOLD = 280;

/** What a proposal says, in place: the first lines, and the rest a click away. */
function ProposalWords({ words }: { words: ProposalText }) {
  const [all, setAll] = useState(false);
  const id = useId();
  const length = [...words.paragraphs, ...words.lists.flatMap((l) => l.items)].join(" ").length;
  if (length === 0) return null;
  const folds = length > FOLD || words.paragraphs.length > 1 || words.lists.length > 0;
  const shown = all || !folds ? words.paragraphs : words.paragraphs.slice(0, 1);
  return (
    <div className="space-y-1.5 rounded-[var(--radius-md)] border-l-2 border-border-strong bg-bg-subtle px-3 py-2 text-sm text-fg">
      <div id={id} className={cn("space-y-1.5", !all && folds && "line-clamp-3")}>
        {shown.map((para, i) => (
          <p key={i} className="[overflow-wrap:anywhere]">
            {para}
          </p>
        ))}
        {(all || !folds) &&
          words.lists.map((l) => (
            <div key={l.title}>
              <p className="font-medium">{l.title}</p>
              <ul className="list-disc pl-4">
                {l.items.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </div>
          ))}
      </div>
      {folds && (
        <button
          type="button"
          aria-expanded={all}
          aria-controls={id}
          onClick={() => setAll(!all)}
          className="text-xs font-medium text-fg-muted underline underline-offset-2 hover:text-fg"
        >
          {all ? "Show less" : words.paragraphs.length > 1 ? `Read all ${words.paragraphs.length} paragraphs` : "Read all"}
        </button>
      )}
    </div>
  );
}

/** What an AI proposal is about, and where to read it. */
export interface ProposalSubject {
  name: string | null;
  to: string;
  review: string;
  chips: ChipSpec[];
  /** The chip of the finding's target, once the finding is read. */
  targetChipOf?: (targetId: string) => ChipSpec | undefined;
}

/** Any other proposal: a rating, fix guidance, a mapping, a plan… Approving
 *  applies it the way a person's own change would be. One that would change
 *  nothing says so, and is dismissed. */
export function ProposalCard({ proposal: p, subject }: { proposal: AiProposal; subject: ProposalSubject }) {
  const qc = useQueryClient();
  const [rejecting, setRejecting] = useState(false);
  const aboutFinding = FINDING_AGENTS.has(p.agent);
  const finding = useQuery({
    queryKey: ["finding", p.subject_id],
    queryFn: () => api.get<Finding>(`/findings/${p.subject_id}`),
    enabled: aboutFinding,
  });
  const f = finding.data;
  const approve = useMutation({
    mutationFn: () => api.post<AiProposal>(`/ai/proposals/${p.id}/approve`),
    onSuccess: () => {
      refresh(qc);
      toast("Proposal approved", { tone: "success", description: whereItGoes(p).replace(/^Approved, /, "") });
    },
    onError: (e) => toast("Couldn't approve", { tone: "error", description: failure(e) }),
  });
  const reject = useReject(p, () => setRejecting(false));
  const dismiss = useReject(p, () => undefined, { dismissed: true });
  const name = aboutFinding ? (f?.title ?? null) : subject.name;
  const same = sameRating(p, f);
  // A rating a person confirmed is not replaced by a proposal (the API refuses it).
  const kept = p.agent === "triage" && !p.proposed.false_positive && !!f?.severity_confirmed && !same;
  const facts = proposalFacts(p, aboutFinding ? f : undefined);
  const where = f ? subject.targetChipOf?.(f.target_id) : undefined;
  return (
    <Card
      kind={`AI proposal · ${PROPOSAL_KIND[p.agent] ?? p.agent}`}
      title={name ?? p.title}
      why={p.rationale || undefined}
      who={askedBy(p)}
      at={p.created_at}
      chips={[...(where ? [where] : []), ...subject.chips, agentChip(p)]}
      review={
        <Link to={subject.to} className={reviewClass}>
          {subject.review}
        </Link>
      }
      actions={
        same ? (
          <Button size="sm" loading={dismiss.isPending} onClick={() => dismiss.mutate("No change")}>
            Dismiss
          </Button>
        ) : (
          <>
            <Button size="sm" variant="danger" loading={reject.isPending} onClick={() => setRejecting(true)}>
              <X /> Reject…
            </Button>
            {!kept && (
              <Button size="sm" variant="primary" loading={approve.isPending} onClick={() => approve.mutate()}>
                <Check /> Approve
              </Button>
            )}
          </>
        )
      }
    >
      {same && f ? (
        <p className="flex items-start gap-1.5 text-sm text-fg-muted">
          <CircleCheck className="mt-0.5 size-4 shrink-0 text-accent-text" aria-hidden />
          <span>
            Agrees with the current rating: {ratingWords(f)}. Nothing would change.
          </span>
        </p>
      ) : (
        <>
          <Facts facts={facts} />
          <ProposalWords words={proposalText(p)} />
          <p className="text-xs text-fg-muted">
            {kept ? "A person confirmed this finding's rating: a proposal does not replace it." : whereItGoes(p)}
          </p>
        </>
      )}
      <RejectDialog
        open={rejecting}
        onOpenChange={setRejecting}
        title="Reject this proposal"
        consequence="Nothing changes. The proposal stays on record as rejected."
        loading={reject.isPending}
        onReject={(note) => reject.mutate(note)}
      />
    </Card>
  );
}

/* ── An authorization letter ──────────────────────────────────────────── */

/** A signed letter waiting for a second reviewer: who uploaded it, the
 *  targets it covers, and "Approve letter" for a reviewer the API accepts. */
export function LetterCard({ letter, waiting }: { letter: LetterReview; waiting?: string }) {
  const qc = useQueryClient();
  const now = useNow(true, 60_000);
  const covered = letter.targets;
  const first = covered[0];
  const name = first ? first.label || first.hostname : letter.filename;
  const more = covered.length - 1;
  const approve = useMutation({
    mutationFn: () => api.post<Target[]>(`/projects/${letter.project_id}/verify/letter/${letter.document_id}/approve`),
    onSuccess: (verified) => {
      refresh(qc);
      // Approving marks them ready too; one that stayed in draft (a retired
      // target, an approver who may not mark ready) is not called ready.
      const ready = verified.every((t) => t.status === "ready");
      toast("Letter approved", {
        tone: "success",
        description: `${plural(verified.length, "target")} verified${ready ? " and ready to scan" : ""}: ${verified.map((t) => t.label || t.hostname).join(", ")}.`,
      });
    },
    onError: (e) => toast("Couldn't approve the letter", { tone: "error", description: failure(e) }),
  });
  const addresses = covered.map(hostPort);
  const added = [...new Set(covered.map((t) => t.registered_by_name).filter(Boolean))];
  return (
    <Card
      kind="Authorization letter"
      title={more > 0 ? `${name} and ${plural(more, "more target")}` : name}
      who={`Uploaded by ${letter.uploaded_by_name || "someone"}`}
      at={letter.uploaded_at}
      chips={[
        ...projectChips(
          { id: letter.project_id, name: letter.project_name, organization_name: letter.organization_name, window_end: letter.window_end },
          now,
        ),
        ...(more === 0 && first ? [targetChip(name, targetPath(letter.project_id, first.id))] : []),
      ]}
      waiting={waiting}
      review={
        <a href={`/api/documents/${letter.document_id}`} target="_blank" rel="noreferrer" className={reviewClass}>
          Open the letter
        </a>
      }
      actions={
        <Button
          size="sm"
          variant="primary"
          loading={approve.isPending}
          disabled={!!waiting}
          title={waiting}
          onClick={() => approve.mutate()}
        >
          <Check /> Approve letter
        </Button>
      }
    >
      <Facts
        facts={[
          { label: "Letter", value: letter.filename },
          {
            label: covered.length === 1 ? "Covers" : `Covers ${covered.length}`,
            value: addresses.length <= 3 ? addresses.join(", ") : `${addresses.slice(0, 3).join(", ")} and ${addresses.length - 3} more`,
          },
          ...(added.length > 0 ? [{ label: covered.length === 1 ? "Added by" : "Targets added by", value: added.join(", ") }] : []),
        ]}
      />
    </Card>
  );
}

/* ── A schedule ───────────────────────────────────────────────────────── */

/** A schedule waiting for its standing approval: it lets a scan repeat
 *  unattended, so it is decided like a plan, with when and how often. */
export function ScheduleCard({
  schedule: s,
  type,
  project,
  asker,
  waiting,
}: {
  schedule: ScheduleRow;
  /** The target's type, where it is known: a range's runs send TCP connections only. */
  type?: TargetType;
  project?: ProjectRef;
  /** Who last changed it: "you", or their name. */
  asker: string;
  waiting?: string;
}) {
  const qc = useQueryClient();
  const now = useNow(true, 60_000);
  const [rejecting, setRejecting] = useState(false);
  const name = s.target_label || s.target_hostname;
  const ref: ProjectRef = project ?? {
    id: s.project_id,
    name: s.project_name,
    organization_name: s.organization_name,
    window_end: "",
  };
  const runs = runsWords(s, ref.window_end || null, now);
  const approve = useMutation({
    mutationFn: () => api.post<ScheduleRow>(`/schedules/${s.id}/approve`),
    onSuccess: () => {
      refresh(qc, s.target_id);
      toast(`“${s.name}” on ${name} is approved`, { tone: "success", description: runs });
    },
    onError: (e) => toast("Couldn't approve the schedule", { tone: "error", description: failure(e) }),
  });
  const off = useMutation({
    mutationFn: () => api.post<ScheduleRow>(`/schedules/${s.id}/disable`),
    onSuccess: () => {
      setRejecting(false);
      refresh(qc, s.target_id);
      toast(`“${s.name}” on ${name} is switched off`, { description: "Nothing runs." });
    },
    onError: (e) => toast("Couldn't reject the schedule", { tone: "error", description: failure(e) }),
  });
  return (
    <Card
      kind={`Schedule · ${planShape(s)}`}
      title={name}
      who={`Asked by ${asker}`}
      at={s.updated_at}
      chips={projectChips(ref, now)}
      waiting={waiting}
      review={
        <Link to={`${targetPath(s.project_id, s.target_id)}?tab=runs`} className={reviewClass}>
          Review the schedule
        </Link>
      }
      actions={
        <>
          <Button size="sm" variant="danger" loading={off.isPending} onClick={() => setRejecting(true)}>
            <X /> Reject…
          </Button>
          <Button
            size="sm"
            variant="primary"
            loading={approve.isPending}
            disabled={!!waiting}
            title={waiting}
            onClick={() => approve.mutate()}
          >
            <Check /> Approve the schedule
          </Button>
        </>
      }
    >
      <Facts
        facts={[
          { label: "Sends", value: scheduleSends(s, type) },
          { label: "Changes to the target", value: "None", tone: "safe" },
          { label: "Runs", value: runs },
        ]}
      />
      <RejectDialog
        open={rejecting}
        onOpenChange={setRejecting}
        title={`Reject “${s.name}”`}
        consequence="It is switched off and nothing runs. Whoever made it can change it and switch it on again."
        loading={off.isPending}
        onReject={() => off.mutate()}
        withReason={false}
      />
    </Card>
  );
}

