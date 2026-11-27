/* "Propose with AI": ask an agent for a proposal about one finding, project
   or target — or for every eligible finding of a project — and see first
   what a model would receive. Nothing it makes is applied: each proposal
   waits under Waiting for a person's decision. */
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Sparkles } from "lucide-react";
import { useState } from "react";

import {
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  Field,
  SearchInput,
  Segmented,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import { useDebounced } from "@/lib/useDebounced";
import type { FindingRow, Project } from "@/lib/types";
import type { AgentKind, AiAgent, AiBatchResult, AiProposal, TargetRow } from "@/lib/types_ext";

import { PromptPreview } from "./PromptPreview";

/** How many findings the proposal dialog offers at once. */
const FINDING_CHOICES = 50;

function computeOptions(
  selected: AiAgent | undefined,
  findings: FindingRow[] | undefined,
  projects: Project[] | undefined,
  targets: TargetRow[] | undefined,
): { id: string; label: string }[] {
  if (!selected) return [];
  if (selected.subject_type === "finding") {
    const list =
      selected.kind === "remediation" ? (findings ?? []).filter((f) => f.cwe) : findings ?? [];
    return list.map((f) => ({
      id: f.id,
      label: `[${f.severity}] ${f.title}${f.cwe ? ` · ${f.cwe}` : ""}`,
    }));
  }
  if (selected.subject_type === "project")
    return (projects ?? []).map((e) => ({ id: e.id, label: e.name }));
  // A mobile app is not scanned, and a network range's plan is fixed (its
  // hosts, then their services): there is no scan to propose for either.
  return (targets ?? [])
    .filter((t) => t.type !== "mobile_app" && t.type !== "network_range")
    .map((t) => ({ id: t.id, label: t.label || t.hostname }));
}

/** How many findings one whole-project request proposes for. */
const BATCH_SIZE = 25;

function batchOutcome(r: AiBatchResult): { title: string; description: string; tone: "success" | "error" | "default" } {
  const n = r.created.length;
  const notes: string[] = [];
  const [firstFailure] = r.failed;
  if (firstFailure) {
    notes.push(
      `${r.failed.length} could not be proposed for (${firstFailure.error}${r.failed.length > 1 ? ", …" : ""}).`,
    );
  }
  if (r.stopped) notes.push(`Stopped early: ${r.stopped}.`);
  if (r.remaining > 0) notes.push(`${r.remaining} more ${r.remaining === 1 ? "finding is" : "findings are"} eligible: run it again for the rest.`);
  if (n > 0) notes.unshift("Each one waits under Waiting for its own decision.");
  return {
    title: n === 0 ? "No proposals were generated" : `${n} proposal${n === 1 ? "" : "s"} generated`,
    description: notes.join(" "),
    tone: n > 0 ? "success" : r.failed.length || r.stopped ? "error" : "default",
  };
}

export function NewProposalButton({ agents, enabled }: { agents: AiAgent[]; enabled: boolean }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [agent, setAgent] = useState<AgentKind | "">("");
  const [subjectId, setSubjectId] = useState("");
  // One subject, or every eligible finding of a project (agents that can).
  const [scope, setScope] = useState<"one" | "project">("one");
  const [projectId, setProjectId] = useState("");

  const dialogAgents = agents.filter((a) => ["finding", "project", "target"].includes(a.subject_type));
  const selected = dialogAgents.find((a) => a.kind === agent);
  const whole = scope === "project" && !!selected?.batchable;

  // A finding is picked from a search the server runs: the most urgent matches,
  // not every finding there is.
  const [findingSearch, setFindingSearch] = useState("");
  const findingQuery = useDebounced(findingSearch.trim());
  const findingsQ = useQuery({
    queryKey: ["findings", "search", findingQuery, FINDING_CHOICES],
    queryFn: () =>
      api.getPage<FindingRow>(`/findings?q=${encodeURIComponent(findingQuery)}&limit=${FINDING_CHOICES}`),
    enabled: open && !whole && selected?.subject_type === "finding",
    placeholderData: keepPreviousData,
  });
  const projectsQ = useQuery({ queryKey: ["projects"], queryFn: () => api.get<Project[]>("/projects"), enabled: open });
  const targetsQ = useQuery({ queryKey: ["targets"], queryFn: () => api.get<TargetRow[]>("/targets"), enabled: open });
  const eligibleQ = useQuery({
    queryKey: ["ai-batch", agent, projectId],
    queryFn: () => api.get<{ eligible: number }>(`/ai/batch?agent=${agent}&project_id=${projectId}`),
    enabled: open && whole && !!projectId,
    staleTime: 0,
  });
  const count = eligibleQ.data?.eligible ?? 0;

  const options = computeOptions(selected, findingsQ.data?.items, projectsQ.data, targetsQ.data);

  const reset = () => {
    setAgent("");
    setSubjectId("");
    setScope("one");
    setProjectId("");
    setFindingSearch("");
  };
  const refresh = () => {
    for (const key of [["ai-proposals"], ["ai-stats"], ["ai-batch"]]) qc.invalidateQueries({ queryKey: key });
  };

  const create = useMutation({
    mutationFn: () => api.post<AiProposal>("/ai/proposals", { agent, subject_id: subjectId }),
    onSuccess: () => {
      refresh();
      setOpen(false);
      reset();
      toast("Proposal generated", { tone: "success", description: "It waits under Waiting for a decision." });
    },
    onError: (e) => toast("Couldn't generate proposal", { tone: "error", description: (e as ApiError).message }),
  });
  const batch = useMutation({
    mutationFn: () =>
      api.post<AiBatchResult>("/ai/batch", { agent, project_id: projectId, limit: BATCH_SIZE }),
    onSuccess: (result) => {
      refresh();
      setOpen(false);
      reset();
      const { title, description, tone } = batchOutcome(result);
      toast(title, { tone, description });
    },
    onError: (e) => toast("Couldn't generate proposals", { tone: "error", description: (e as ApiError).message }),
  });
  const failure = (whole ? batch.error : create.error) as ApiError | null;

  if (!can("ai:propose")) return null;

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        setOpen(o);
        if (!o) { reset(); create.reset(); batch.reset(); }
      }}
    >
      <Button variant="primary" disabled={!enabled} onClick={() => setOpen(true)}>
        <Sparkles /> Propose with AI
      </Button>
      <DialogContent
        className="max-w-[560px]"
        title="Propose with AI"
        description="Pick an agent and a subject. The AI drafts a suggestion; you approve or reject it."
        footer={
          <>
            <DialogClose asChild><Button size="sm">Cancel</Button></DialogClose>
            {whole ? (
              <Button size="sm" variant="primary" loading={batch.isPending} disabled={!projectId || count === 0} onClick={() => batch.mutate()}>
                {count ? `Propose for ${Math.min(count, BATCH_SIZE)} finding${Math.min(count, BATCH_SIZE) === 1 ? "" : "s"}` : "Generate proposals"}
              </Button>
            ) : (
              <Button size="sm" variant="primary" loading={create.isPending} disabled={!agent || !subjectId} onClick={() => create.mutate()}>
                Generate proposal
              </Button>
            )}
          </>
        }
      >
        <div className="space-y-4">
          <Field id="ai-agent" label="Agent">
            <Select value={agent} onValueChange={(v) => { setAgent(v as AgentKind); setSubjectId(""); setScope("one"); setProjectId(""); }}>
              <SelectTrigger id="ai-agent"><SelectValue placeholder="Choose an agent" /></SelectTrigger>
              <SelectContent>
                {dialogAgents.map((a) => (
                  <SelectItem key={a.kind} value={a.kind} hint={a.description}>{a.title}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>
          {selected?.batchable && (
            <Segmented<"one" | "project">
              label="Propose for"
              value={scope}
              onChange={(v) => { setScope(v); setSubjectId(""); setProjectId(""); }}
              options={[
                { value: "one", label: "One finding" },
                { value: "project", label: "A whole project" },
              ]}
            />
          )}
          {whole ? (
            <>
              <Field id="ai-batch-project" label="Project">
                <Select value={projectId} onValueChange={setProjectId}>
                  <SelectTrigger id="ai-batch-project"><SelectValue placeholder="Choose a project" /></SelectTrigger>
                  <SelectContent className="max-h-72">
                    {(projectsQ.data ?? []).length === 0 ? (
                      <div className="px-2 py-3 text-center text-xs text-fg-subtle">Nothing available</div>
                    ) : (
                      (projectsQ.data ?? []).map((e) => <SelectItem key={e.id} value={e.id}>{e.name}</SelectItem>)
                    )}
                  </SelectContent>
                </Select>
              </Field>
              {projectId && (
                <p role="status" className="text-sm text-fg-muted">
                  {eligibleQ.isPending
                    ? "Counting the findings…"
                    : eligibleQ.isError
                      ? (eligibleQ.error as ApiError).message
                      : count === 0
                        ? "No finding in this project needs one: each is decided, already has what this agent proposes, or has a proposal waiting."
                        : `${count} open finding${count === 1 ? "" : "s"} would get a proposal${
                            count > BATCH_SIZE ? `; the ${BATCH_SIZE} most severe go first` : ""
                          }. Each proposal waits for its own decision: nothing is approved for you.`}
                </p>
              )}
            </>
          ) : (
            <>
              {selected?.subject_type === "finding" && (
                <SearchInput
                  label="Search findings"
                  placeholder="Search title, CWE, CVE, endpoint, target"
                  value={findingSearch}
                  onChange={(q) => {
                    setFindingSearch(q);
                    setSubjectId("");
                  }}
                />
              )}
              {selected && (
                <Field id="ai-subject" label={selected.subject_type === "finding" ? "Finding" : selected.subject_type === "project" ? "Project" : "Target"}>
                  <Select value={subjectId} onValueChange={setSubjectId}>
                    <SelectTrigger id="ai-subject"><SelectValue placeholder={`Choose a ${selected.subject_type}`} /></SelectTrigger>
                    <SelectContent className="max-h-72">
                      {options.length === 0 ? (
                        <div className="px-2 py-3 text-center text-xs text-fg-subtle">Nothing available</div>
                      ) : (
                        options.map((o) => <SelectItem key={o.id} value={o.id}>{o.label}</SelectItem>)
                      )}
                    </SelectContent>
                  </Select>
                </Field>
              )}
              {agent && subjectId && <PromptPreview key={`${agent}:${subjectId}`} agent={agent} subjectId={subjectId} />}
            </>
          )}
          {failure && (
            <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
              {failure.message}
            </p>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
