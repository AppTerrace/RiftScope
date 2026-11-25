import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, CircleSlash, Clock, Swords, TriangleAlert } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";

import {
  Badge,
  Button,
  InfoTip,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Spinner,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { EditionBadge } from "@/features/licensing/EditionBadge";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { api, ApiError } from "@/lib/api";
import { APK_STAGE } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { Target } from "@/lib/types";
import type {
  ApkAnalysisDetail,
  ApkEndpointHost,
  ApkEndpointPath,
  ApkStage,
  ApkStageStatus,
} from "@/lib/types_apk";
import { deepAnalysisActive } from "./version";

function StageBadge({ status }: { status: ApkStageStatus }) {
  switch (status) {
    case "running":
      return (
        <Badge tone="accent">
          <Spinner /> running
        </Badge>
      );
    case "queued":
      return (
        <Badge tone="outline">
          <Clock /> waiting
        </Badge>
      );
    case "done":
      return (
        <Badge tone="outline">
          <Check /> done
        </Badge>
      );
    case "failed":
      return (
        <Badge tone="danger">
          <TriangleAlert /> failed
        </Badge>
      );
    case "skipped":
      return (
        <Badge tone="outline">
          <CircleSlash /> not run
        </Badge>
      );
    default:
      return <Badge tone="outline">not set up</Badge>;
  }
}

/** The review that did not run by itself — a hosted model is not sent an app's
 *  code unasked — requested by a person, for this build. Like every proposal
 *  it then waits in the AI Console for approval. */
function RequestReview({ analysisId }: { analysisId: string }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const request = useMutation({
    mutationFn: () => api.post<{ id: string }>("/ai/proposals", { agent: "apk_review", subject_id: analysisId }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["ai-proposals"] });
      toast("Review requested", {
        tone: "success",
        description: "What it proposes waits for approval in the AI Console.",
      });
    },
    onError: (e) => toast("Couldn't request the review", { tone: "error", description: (e as ApiError).message }),
  });
  if (!can("ai:propose")) return null;
  if (request.isSuccess) {
    return (
      <Link to="/system/ai" className="mt-1 inline-block text-fg underline">
        Review the proposal in the AI Console
      </Link>
    );
  }
  return (
    <div className="mt-1.5">
      <Button size="sm" loading={request.isPending} onClick={() => request.mutate()}>
        Request the review
      </Button>
    </div>
  );
}

/** The stages that follow the built-in checks — MobSF, decompiling, the AI
 *  review — each with where it is and what came of it. */
export function ApkStages({ analysis: a }: { analysis: ApkAnalysisDetail }) {
  const stages = a.stages ?? {};
  if (Object.keys(stages).length === 0) return null; // analysed before there were stages
  const active = deepAnalysisActive(a);
  return (
    <section aria-label="Deep analysis" className="rounded-[var(--radius-md)] border border-border">
      <header className="flex items-baseline justify-between gap-2 border-b border-border px-3 py-2">
        <span className="label-mono">Deep analysis</span>
        <span className="text-xs text-fg-muted">
          {active
            ? "Running in the background — this page follows it"
            : a.job_status === "done"
              ? "Finished"
              : "Nothing to run on this installation"}
        </span>
      </header>
      <ul className="divide-y divide-border text-xs">
        {APK_STAGE.map(({ id, label, hint }) => {
          const stage: ApkStage = stages[id] ?? { status: "unavailable", detail: "" };
          const score = id === "mobsf" ? stage.info?.security_score : undefined;
          return (
            <li key={id} className="flex items-start justify-between gap-3 px-3 py-2">
              <div className="min-w-0">
                <div className="text-sm text-fg">{label}</div>
                <div className="text-fg-subtle">{hint}</div>
                {stage.detail && <div className="mt-1 text-fg-muted">{stage.detail}</div>}
                {typeof score === "number" && (
                  <div className="mt-1 text-fg-muted">
                    MobSF security score <span className="font-mono text-fg">{score}/100</span>
                  </div>
                )}
                {id === "ai_review" && stage.info?.proposal_id && (
                  <Link to="/system/ai" className="mt-1 inline-block text-fg underline">
                    Review the proposal in the AI Console
                  </Link>
                )}
                {id === "ai_review" &&
                  !stage.info?.proposal_id &&
                  (stage.status === "skipped" || stage.status === "failed") &&
                  stages.decompile?.status === "done" && <RequestReview analysisId={a.id} />}
              </div>
              <div className="flex shrink-0 items-center gap-1.5">
                {typeof stage.seconds === "number" && stage.status === "done" && (
                  <span className="font-mono tabular-nums text-fg-subtle">{Math.round(stage.seconds)} s</span>
                )}
                <StageBadge status={stage.status} />
              </div>
            </li>
          );
        })}
      </ul>
    </section>
  );
}

function PathList({ paths }: { paths: ApkEndpointPath[] }) {
  return (
    <ul className="max-h-56 divide-y divide-border overflow-auto border-t border-border bg-bg-subtle">
      {paths.map((p) => (
        <li key={p.path} className="flex items-baseline gap-2 px-3 py-1 font-mono text-xs" title={p.sources.join(", ")}>
          <span className="w-14 shrink-0 text-fg-subtle">{p.methods.join(" ") || "—"}</span>
          <span className="[overflow-wrap:anywhere] text-fg">
            {p.path}
            {p.params.length > 0 && <span className="text-fg-subtle">?{p.params.join("&")}</span>}
          </span>
        </li>
      ))}
    </ul>
  );
}

/** The URLs and API paths the app names, by host — and the way from there to
 *  the scans of its backend: a host's paths are sent to the Function Catalog
 *  of one of the project's own targets, to be approved before anything tests
 *  them. */
export function ApkEndpoints({ analysis: a }: { analysis: ApkAnalysisDetail }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const found = a.endpoints;
  // A build analysed before endpoints were kept has an empty object here, not
  // nothing at all.
  const named = !!found?.hosts && found.path_count > 0;
  const relative = found?.relative ?? [];
  const [open, setOpen] = useState<string | null>(null);
  const canImport = can("scans:run");
  // A function catalog is a Focus feature: without it the paths are only listed.
  const focus = useEntitlements({ enabled: canImport && named }).has("focus");
  const targets = useQuery({
    queryKey: ["project-targets", a.project_id],
    queryFn: () => api.get<Target[]>(`/projects/${a.project_id}/targets`),
    enabled: canImport && named,
  });
  // A function catalog belongs to an application: not another app, not a network range.
  const backends = (targets.data ?? []).filter((t) => t.type !== "mobile_app" && t.type !== "network_range");

  const send = useMutation({
    mutationFn: (v: { target: Target; host?: string; relative?: boolean }) =>
      api.post<{ functions: unknown[] }>(`/apk/${a.id}/endpoints/import`, {
        target_id: v.target.id,
        host: v.host,
        include_host: !v.relative,
        include_relative: !!v.relative,
      }),
    onSuccess: (spec, v) => {
      qc.invalidateQueries({ queryKey: ["target", v.target.id] });
      const n = spec.functions.length;
      toast(`${n} path${n === 1 ? "" : "s"} sent to ${v.target.hostname}'s catalog`, {
        tone: "success",
        description:
          "They wait there for approval, under the target's Function catalog. Approved paths scope a Focus scan and go to Nuclei with it.",
      });
    },
    onError: (e) => toast("Couldn't send the paths", { tone: "error", description: (e as ApiError).message }),
  });

  if (!found || !named) return null;

  const chooser = (label: string, onPick: (t: Target) => void) =>
    backends.length > 0 && (
      <div className="w-56 shrink-0">
        <Select
          value=""
          onValueChange={(id) => onPick(backends.find((t) => t.id === id)!)}
          disabled={send.isPending || !focus}
        >
          <SelectTrigger aria-label={label}>
            <SelectValue placeholder="Send to a target's catalog…" />
          </SelectTrigger>
          <SelectContent>
            {backends.map((t) => (
              <SelectItem key={t.id} value={t.id}>
                {t.hostname}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
    );

  const row = (h: ApkEndpointHost) => {
    const own = backends.find((t) => t.id === h.target_id);
    const sendable = canImport && h.paths.some((p) => p.path !== "/");
    const isOpen = open === h.host;
    return (
      <li key={h.host}>
        <div className="flex items-center justify-between gap-3 px-3 py-1.5">
          <button
            type="button"
            className="min-w-0 text-left"
            aria-expanded={isOpen}
            onClick={() => setOpen(isOpen ? null : h.host)}
          >
            <span className="font-mono [overflow-wrap:anywhere] text-fg">{h.host}</span>
            <span className="ml-2 font-mono tabular-nums text-fg-subtle">
              {h.paths.length} path{h.paths.length === 1 ? "" : "s"}
            </span>
          </button>
          <div className="flex shrink-0 items-center gap-1.5">
            {h.target_id && <Badge tone="accent">target of this project</Badge>}
            {sendable && own && (
              <Button
                size="sm"
                variant="secondary"
                loading={send.isPending && send.variables?.host === h.host}
                disabled={!focus}
                onClick={() => send.mutate({ target: own, host: h.host })}
              >
                Send to its catalog
              </Button>
            )}
            {canImport && own && (
              // Opens the target's scan dialog on a Focus scan of its approved
              // functions with the destructive checks asked for. A plan is
              // still made, read and approved there before anything is sent.
              <Button size="sm" variant="secondary" asChild>
                <Link
                  to={`/projects/${a.project_id}/targets/${own.id}?scan=attack`}
                  title="Plan a Focus scan of this backend with the destructive checks: its approved functions are attacked as an API's"
                >
                  <Swords /> Attack scan
                </Link>
              </Button>
            )}
          </div>
        </div>
        {isOpen && (
          <>
            {/* Not one of the project's targets: a person says where its paths are tested. */}
            {sendable && !own && (
              <div className="flex items-center justify-between gap-3 border-t border-border bg-bg-subtle px-3 py-1.5">
                <span className="text-fg-muted">
                  Not a target of this project. Its paths can be tested on one that is:
                </span>
                {chooser(`Test the paths of ${h.host} on`, (t) => send.mutate({ target: t, host: h.host }))}
              </div>
            )}
            <PathList paths={h.paths} />
          </>
        )}
      </li>
    );
  };

  const ours = found.hosts.filter((h) => h.target_id);
  const others = found.hosts.filter((h) => !h.target_id);

  return (
    <section aria-label="Endpoints the app names" className="rounded-[var(--radius-md)] border border-border">
      <header className="border-b border-border px-3 py-2">
        <div className="flex items-baseline justify-between gap-2">
          <span className="flex items-center gap-2">
            <span className="label-mono">Endpoints the app names</span>
            <InfoTip label="About Endpoints the app names">
              Send a host&apos;s paths to the Function Catalog of one of this project&apos;s targets; approved there,
              they scope a Focus scan of that target and are handed to Nuclei and ZAP. An attack scan of that target
              — where the project&apos;s Rules of Engagement authorize destructive testing — attacks the approved
              paths as an API&apos;s functions.
            </InfoTip>
            {canImport && <EditionBadge feature="focus" />}
          </span>
          <span className="font-mono text-xs tabular-nums text-fg-muted">
            {found.path_count} paths · {found.host_count} hosts
          </span>
        </div>
        <p className="mt-1 text-xs text-fg-subtle">Nothing here is scanned.</p>
      </header>
      <ul className="divide-y divide-border text-xs">
        {ours.map(row)}
        {relative.length > 0 && (
          <li>
            <div className="flex items-center justify-between gap-3 px-3 py-1.5">
              <button
                type="button"
                className="min-w-0 text-left"
                aria-expanded={open === ""}
                onClick={() => setOpen(open === "" ? null : "")}
              >
                <span className="text-fg">API client paths</span>
                <span className="ml-2 font-mono tabular-nums text-fg-subtle">{relative.length}</span>
                <span className="ml-2 text-fg-subtle">— the code does not say which host they are under</span>
              </button>
              {canImport && chooser("Test the API client paths on", (t) => send.mutate({ target: t, relative: true }))}
            </div>
            {open === "" && <PathList paths={relative} />}
          </li>
        )}
        {others.length > 0 && (
          <li>
            <details open={ours.length === 0 && relative.length === 0}>
              <summary className="cursor-pointer px-3 py-1.5 text-fg-muted marker:text-fg-subtle">
                {others.length} other host{others.length === 1 ? "" : "s"} the app names — not targets of this
                project
              </summary>
              <ul className="max-h-72 divide-y divide-border overflow-auto border-t border-border">
                {others.map(row)}
              </ul>
            </details>
          </li>
        )}
      </ul>
    </section>
  );
}
