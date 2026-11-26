import { useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { Check, Play, X } from "lucide-react";
import { useId, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";

import { Button, InfoTip, Skeleton } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { when } from "@/features/home/format";
import { RoundPlanDialog } from "@/features/pentests/PentestPanel";
import { approvedToast } from "@/features/scans/queue";
import { api } from "@/lib/api";
import { cn } from "@/lib/cn";
import { absoluteTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { Finding, Scan, ScanRow } from "@/lib/types";
import type { AiProposal, RoundPlanPreview, RoundStartResult } from "@/lib/types_ext";
import { useNow } from "@/lib/useNow";
import { AGENT_NAME, failure, FINDING_AGENTS, planFacts, planShape, PROPOSAL_KIND, proposalFacts, type Fact } from "./items";
import { RejectDialog } from "./RejectDialog";

/** A decision changes scans, findings and the pentest it is part of. */
function refresh(qc: QueryClient, targetId?: string) {
  for (const key of [["scans"], ["scan"], ["ai-proposals"], ["ai-proposal-plan"], ["findings"], ["finding"], ["pentests"], ["audit"], ["project-targets"]]) {
    void qc.invalidateQueries({ queryKey: key });
  }
  if (targetId) void qc.invalidateQueries({ queryKey: ["target", targetId] });
}

/* ── Pieces ───────────────────────────────────────────────────────────── */

const FACT_TONE = {
  safe: "bg-accent-weak",
  danger: "bg-danger-weak",
  none: "bg-bg-subtle",
} as const;

/** What a plan sends, what it changes on the target and its limits. */
export function Facts({ facts }: { facts: Fact[] }) {
  return (
    <ul aria-label="What it does" className="flex flex-wrap gap-2">
      {facts.map((f) => (
        <li
          key={f.label}
          className={cn(
            "inline-flex max-w-full items-baseline gap-1.5 rounded-[var(--radius-md)] px-2.5 py-1.5",
            FACT_TONE[f.tone ?? "none"],
          )}
        >
          <span className="shrink-0 text-xs text-fg-muted">{f.label}</span>
          <span className="line-clamp-2 min-w-0 text-sm font-medium text-fg [overflow-wrap:anywhere]">{f.value}</span>
        </li>
      ))}
    </ul>
  );
}

function FactsSkeleton() {
  return (
    <div role="status" aria-label="Loading the plan" className="flex flex-wrap gap-2">
      {[0, 1, 2].map((i) => (
        <Skeleton key={i} className="h-8 w-44 rounded-[var(--radius-md)]" />
      ))}
    </div>
  );
}

const reviewClass = "text-xs font-medium text-accent-text hover:text-fg hover:underline";

/** One decision: what kind, what it is about, who asked and when, the facts
 *  that decide it, and the actions. */
function Card({
  kind,
  title,
  why,
  who,
  at,
  children,
  review,
  actions,
}: {
  kind: string;
  title: string;
  /** Why it was proposed, behind an ⓘ. */
  why?: string;
  who: string;
  at: string;
  children: ReactNode;
  review: ReactNode;
  actions: ReactNode;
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
      {children}
      <div className="flex flex-wrap items-center justify-end gap-2">
        <div className="mr-auto">{review}</div>
        {actions}
      </div>
    </article>
  );
}

/* ── A scan plan (a planned pentest round too) ─────────────────────────── */

export function ScanPlanCard({
  scan,
  target,
  askedBy,
  onReview,
}: {
  scan: ScanRow;
  /** The target's name. */
  target: string;
  /** Who asked for it, when known: "you", a name, a schedule. */
  askedBy: string | null;
  onReview: () => void;
}) {
  const qc = useQueryClient();
  const { user } = useAuth();
  const [rejecting, setRejecting] = useState(false);
  // Four eyes: when the approval policy asks for it, whoever asked cannot approve.
  const needsOther = !!scan.plan.second_approver_required && scan.requested_by === user?.id;
  const approve = useMutation({
    mutationFn: () => api.post<Scan>(`/scans/${scan.id}/approve`, {}),
    onSuccess: (s) => {
      refresh(qc, scan.target_id);
      const { title, description } = approvedToast(s);
      toast(title, { tone: "success", description });
    },
    onError: (e) => toast("Couldn't approve", { tone: "error", description: failure(e) }),
  });
  const reject = useMutation({
    mutationFn: (note: string) => api.post<Scan>(`/scans/${scan.id}/reject`, { note }),
    onSuccess: () => {
      setRejecting(false);
      refresh(qc, scan.target_id);
      toast("Plan rejected", { description: "Nothing was sent." });
    },
    onError: (e) => toast("Couldn't reject", { tone: "error", description: failure(e) }),
  });
  const round = scan.pentest_id ? scan.round : null;
  return (
    <Card
      kind={round ? "Pentest round" : "Scan plan"}
      title={[target, round ? `Round ${round}` : null, planShape(scan)].filter(Boolean).join(" · ")}
      who={askedBy ? `Asked by ${askedBy}` : "Asked"}
      at={scan.created_at}
      review={
        <button type="button" onClick={onReview} className={reviewClass}>
          Review the plan
        </button>
      }
      actions={
        <>
          <Button size="sm" variant="danger" loading={reject.isPending} onClick={() => setRejecting(true)}>
            <X /> Reject
          </Button>
          <Button
            size="sm"
            variant="primary"
            loading={approve.isPending}
            disabled={needsOther}
            title={needsOther ? "You asked for this plan: the approval policy needs someone else to approve it" : undefined}
            onClick={() => approve.mutate()}
          >
            <Check /> {needsOther ? "Needs a second approver" : "Approve"}
          </Button>
        </>
      }
    >
      <Facts facts={planFacts(scan.plan, scan.destructive)} />
      <RejectDialog
        open={rejecting}
        onOpenChange={setRejecting}
        title={round ? `Reject round ${round}` : "Reject this scan plan"}
        consequence="Nothing is sent. The plan stays on record as rejected."
        loading={reject.isPending}
        onReject={(note) => reject.mutate(note)}
      />
    </Card>
  );
}

/* ── AI proposals ─────────────────────────────────────────────────────── */

const askedFor = (p: AiProposal) =>
  `${AGENT_NAME[p.agent] ?? "AI"}${p.created_by_name ? `, asked by ${p.created_by_name}` : ""}`;

function useReject(p: AiProposal, done: () => void) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (note: string) => api.post<AiProposal>(`/ai/proposals/${p.id}/reject`, { note }),
    onSuccess: () => {
      done();
      refresh(qc);
      toast("Proposal rejected", { description: "Nothing changed." });
    },
    onError: (e) => toast("Couldn't reject", { tone: "error", description: failure(e) }),
  });
}

/** The round designer's proposal for a pentest's next round. Its facts are
 *  the plan approving it would make, as things stand now; "Approve and start"
 *  approves exactly that plan (by its digest), or nothing. */
export function RoundProposalCard({
  proposal: p,
  target,
}: {
  proposal: AiProposal;
  target: string | null;
}) {
  const qc = useQueryClient();
  const { can } = useAuth();
  const [rejecting, setRejecting] = useState(false);
  // The full plan opens here, in the round plan dialog the pentest panel uses.
  const [reviewing, setReviewing] = useState(false);
  const preview = useQuery({
    queryKey: ["ai-proposal-plan", p.id],
    queryFn: () => api.get<RoundPlanPreview>(`/ai/proposals/${p.id}/plan`),
  });
  const plan = preview.data;
  const both = can("ai:approve") && can("scans:run");
  const start = useMutation({
    mutationFn: () =>
      api.post<RoundStartResult>(`/ai/proposals/${p.id}/approve-and-start`, { plan_digest: plan?.digest ?? "" }),
    onSuccess: (r) => {
      refresh(qc);
      toast(r.started ? "Round approved and started" : "Round planned: it waits for approval", {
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
      toast("Round planned", { tone: "success", description: "Its plan waits for a second person's approval." });
    },
    onError: (e) => toast("Couldn't approve the proposal", { tone: "error", description: failure(e) }),
  });
  const reject = useReject(p, () => setRejecting(false));
  const second = !!plan?.second_person;
  return (
    <Card
      kind={PROPOSAL_KIND.round_designer}
      title={[target, p.title.replace(/ — /, " · ")].filter(Boolean).join(" · ")}
      why={p.rationale || undefined}
      who={askedFor(p)}
      at={p.created_at}
      review={
        <button type="button" className={reviewClass} onClick={() => setReviewing(true)}>
          Review the plan
        </button>
      }
      actions={
        <>
          <Button size="sm" variant="danger" loading={reject.isPending} onClick={() => setRejecting(true)}>
            <X /> Reject
          </Button>
          {both && !second ? (
            <Button size="sm" variant="primary" disabled={!plan} loading={start.isPending} onClick={() => start.mutate()}>
              <Play /> Approve and start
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
        <Facts facts={planFacts(preview.data.plan, preview.data.destructive)} />
      )}
      {second && (
        <p className="text-xs text-fg-muted">Approving plans the round; a second person approves it before it runs.</p>
      )}
      <RejectDialog
        open={rejecting}
        onOpenChange={setRejecting}
        title="Reject this round"
        consequence="Nothing is planned or sent. The proposal stays on record as rejected."
        loading={reject.isPending}
        onReject={(note) => reject.mutate(note)}
      />
      {reviewing && (
        <RoundPlanDialog
          proposalId={p.id}
          title={[target, p.title.replace(/ — /, " · ")].filter(Boolean).join(" · ")}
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

/** Any other proposal: a rating, fix guidance, a mapping, a plan… Accepting
 *  applies it the way a person's own change would be. */
export function ProposalCard({
  proposal: p,
  subject,
}: {
  proposal: AiProposal;
  /** What it is about, when known, and where to read it. */
  subject: { name: string | null; to: string; review: string };
}) {
  const qc = useQueryClient();
  const [rejecting, setRejecting] = useState(false);
  const aboutFinding = FINDING_AGENTS.has(p.agent);
  const finding = useQuery({
    queryKey: ["finding", p.subject_id],
    queryFn: () => api.get<Finding>(`/findings/${p.subject_id}`),
    enabled: aboutFinding,
  });
  const accept = useMutation({
    mutationFn: () => api.post<AiProposal>(`/ai/proposals/${p.id}/approve`),
    onSuccess: () => {
      refresh(qc);
      toast("Proposal accepted", { tone: "success", description: finding.data?.title ?? p.title });
    },
    onError: (e) => toast("Couldn't accept", { tone: "error", description: failure(e) }),
  });
  const reject = useReject(p, () => setRejecting(false));
  const name = aboutFinding ? (finding.data?.title ?? null) : subject.name;
  return (
    <Card
      kind={`AI proposal · ${PROPOSAL_KIND[p.agent] ?? p.agent}`}
      title={name ?? p.title}
      why={p.rationale || undefined}
      who={askedFor(p)}
      at={p.created_at}
      review={
        <Link to={subject.to} className={reviewClass}>
          {subject.review}
        </Link>
      }
      actions={
        <>
          <Button size="sm" variant="danger" loading={reject.isPending} onClick={() => setRejecting(true)}>
            <X /> Reject
          </Button>
          <Button size="sm" variant="primary" loading={accept.isPending} onClick={() => accept.mutate()}>
            <Check /> Accept
          </Button>
        </>
      }
    >
      <Facts facts={proposalFacts(p, aboutFinding ? finding.data : undefined)} />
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
