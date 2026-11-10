import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Ban, Check, ListChecks, Radar, ShieldAlert, ShieldCheck, Swords, X } from "lucide-react";
import { useState } from "react";

import {
  Badge,
  Button,
  Checkbox,
  Dialog,
  DialogClose,
  DialogContent,
  Input,
  Label,
  Segmented,
  Switch,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError, errorReasons } from "@/lib/api";
import { DATA_SENSITIVITY, SCAN_INTENSITY, SCAN_PROFILE } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type {
  CatalogFunction,
  Project,
  Scan,
  ScanIntensity,
  ScanProfile,
  SystemState,
  Target,
} from "@/lib/types";

type Phase = "configure" | "review";

export function RunScanDialog({ target, trigger }: { target: Target; trigger: React.ReactNode }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [phase, setPhase] = useState<Phase>("configure");
  const [profile, setProfile] = useState<ScanProfile>("full");
  const [intensity, setIntensity] = useState<ScanIntensity>("active");
  const [scan, setScan] = useState<Scan | null>(null);
  const [note, setNote] = useState("");
  const [functionIds, setFunctionIds] = useState<string[]>([]);
  const [destructive, setDestructive] = useState(false);

  const halted = useQuery({
    queryKey: ["scan-state"],
    queryFn: () => api.get<SystemState>("/system/scan-state"),
    enabled: open,
  });

  const project = useQuery({
    queryKey: ["project", target.project_id],
    queryFn: () => api.get<Project>(`/projects/${target.project_id}`),
    enabled: open,
  });
  const destructiveAuthorized = project.data?.allow_destructive ?? false;

  const engines = useQuery({
    queryKey: ["scan-engines"],
    queryFn: () => api.get<{ nuclei: { available: boolean; templates: boolean } }>("/system/scan-engines"),
    enabled: open,
  });
  const nucleiAvailable = engines.data?.nuclei.available ?? false;
  const [useNuclei, setUseNuclei] = useState(false);

  const catalog = useQuery({
    queryKey: ["target-catalog", target.id],
    queryFn: () => api.get<CatalogFunction[]>(`/targets/${target.id}/catalog`),
    enabled: open && profile === "focus",
  });

  // Default the Focus scope to the whole approved pool; re-sync when it changes
  // (render-time state adjustment — the documented alternative to an effect).
  const poolKey = profile === "focus" ? (catalog.data?.map((f) => f.id).join(",") ?? "") : "";
  const [syncedPool, setSyncedPool] = useState("");
  if (poolKey !== syncedPool) {
    setSyncedPool(poolKey);
    setFunctionIds(profile === "focus" && catalog.data ? catalog.data.map((f) => f.id) : []);
  }

  const plan = useMutation({
    mutationFn: () =>
      api.post<Scan>(`/targets/${target.id}/scans`, {
        profile,
        intensity,
        function_ids: profile === "focus" ? functionIds : [],
        destructive: destructive && destructiveAuthorized,
        use_nuclei: useNuclei && nucleiAvailable,
      }),
    onSuccess: (s) => {
      setScan(s);
      setPhase("review");
      invalidate();
    },
    onError: (e) => {
      if (!(e instanceof ApiError && e.status === 409 && errorReasons(e).length)) {
        toast("Couldn't plan scan", { tone: "error", description: (e as ApiError).message });
      }
    },
  });

  const approve = useMutation({
    mutationFn: () => api.post<Scan>(`/scans/${scan!.id}/approve`, { note }),
    onSuccess: () => {
      invalidate();
      setOpen(false);
      toast("Scan approved — running", {
        tone: "success",
        description: "Track it on the Scans dashboard.",
      });
    },
    onError: (e) => toast("Couldn't approve", { tone: "error", description: (e as ApiError).message }),
  });

  const reject = useMutation({
    mutationFn: () => api.post<Scan>(`/scans/${scan!.id}/reject`, { note }),
    onSuccess: () => {
      invalidate();
      setOpen(false);
      toast("Plan rejected", { tone: "default" });
    },
  });

  function invalidate() {
    qc.invalidateQueries({ queryKey: ["scans"] });
    qc.invalidateQueries({ queryKey: ["target", target.id, "scans"] });
    qc.invalidateQueries({ queryKey: ["project-targets"] });
  }

  function reset() {
    setPhase("configure");
    setScan(null);
    setNote("");
    setProfile("full");
    setIntensity("active");
    setFunctionIds([]);
    setDestructive(false);
    setSyncedPool("");
    plan.reset();
  }

  function toggleFn(id: string) {
    setFunctionIds((ids) => (ids.includes(id) ? ids.filter((x) => x !== id) : [...ids, id]));
  }

  const focusEmpty = profile === "focus" && (catalog.data?.length ?? 0) === 0;
  const focusUnselected = profile === "focus" && functionIds.length === 0;

  const blocked = plan.error instanceof ApiError && plan.error.status === 409;
  const blockReasons = blocked ? errorReasons(plan.error) : [];
  const canApprove = can("scans:run");

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        setOpen(o);
        if (!o) reset();
      }}
    >
      {trigger}
      <DialogContent
        className="max-w-md"
        title={phase === "review" ? "Review plan" : "Plan a scan"}
        description={<span className="font-mono text-xs">{target.hostname}</span>}
        footer={
          phase === "review" && scan ? (
            <>
              <Button size="sm" variant="danger" loading={reject.isPending} onClick={() => reject.mutate()}>
                <X /> Reject
              </Button>
              <Button
                size="sm"
                variant="primary"
                loading={approve.isPending}
                disabled={!canApprove}
                onClick={() => approve.mutate()}
              >
                <Check /> Approve & run
              </Button>
            </>
          ) : (
            <>
              <DialogClose asChild>
                <Button size="sm">Cancel</Button>
              </DialogClose>
              <Button
                size="sm"
                variant="primary"
                loading={plan.isPending}
                disabled={halted.data?.scanning_halted || focusUnselected}
                onClick={() => plan.mutate()}
              >
                <Radar /> Build plan
              </Button>
            </>
          )
        }
      >
        {halted.data?.scanning_halted && phase === "configure" ? (
          <div className="flex items-start gap-2.5 rounded-[var(--radius-md)] border border-[color-mix(in_srgb,var(--danger)_40%,var(--border))] bg-danger-weak p-3">
            <ShieldAlert className="mt-0.5 size-4 shrink-0 text-danger" />
            <div className="text-sm text-fg">
              Scanning is halted by the kill switch. Resume from the Scans dashboard before planning.
            </div>
          </div>
        ) : phase === "review" && scan ? (
          <PlanReview scan={scan} note={note} setNote={setNote} canApprove={canApprove} />
        ) : (
          <div className="space-y-4">
            <div>
              <Label className="mb-2 block">Profile</Label>
              <Segmented<ScanProfile>
                label="Scan profile"
                value={profile}
                onChange={setProfile}
                options={(["quick", "full", "focus"] as ScanProfile[]).map((p) => ({
                  value: p,
                  label: SCAN_PROFILE[p].label,
                }))}
              />
              <p className="mt-1.5 text-xs text-fg-subtle">{SCAN_PROFILE[profile].hint}</p>
            </div>
            <div>
              <Label className="mb-2 block">Intensity</Label>
              <Segmented<ScanIntensity>
                label="Scan intensity"
                value={intensity}
                onChange={setIntensity}
                options={(["passive", "active", "thorough"] as ScanIntensity[]).map((i) => ({
                  value: i,
                  label: SCAN_INTENSITY[i].label,
                }))}
              />
              <p className="mt-1.5 text-xs text-fg-subtle">{SCAN_INTENSITY[intensity].hint}</p>
            </div>

            {profile === "focus" && (
              <div>
                <Label className="mb-2 block">Scope — approved functions</Label>
                {focusEmpty ? (
                  <div className="flex items-start gap-2.5 rounded-[var(--radius-md)] border border-dashed border-border-strong/60 bg-bg-subtle p-3">
                    <ListChecks className="mt-0.5 size-4 shrink-0 text-fg-subtle" />
                    <div className="text-xs text-fg-muted">
                      No approved functions for this target yet. Build and approve a Function
                      Catalog from the target's panel first.
                    </div>
                  </div>
                ) : (
                  <div className="max-h-44 space-y-1 overflow-y-auto rounded-[var(--radius-md)] border border-border p-1.5">
                    {catalog.data?.map((fn) => (
                      <label
                        key={fn.id}
                        className="flex cursor-pointer items-center gap-2 rounded-[var(--radius-sm)] px-1.5 py-1 hover:bg-surface-hover"
                      >
                        <Checkbox
                          checked={functionIds.includes(fn.id)}
                          onCheckedChange={() => toggleFn(fn.id)}
                          aria-label={`Scope ${fn.path}`}
                        />
                        <Badge tone="outline" mono>{fn.method}</Badge>
                        <span className="min-w-0 flex-1 truncate font-mono text-xs text-fg">{fn.path}</span>
                        <span className="text-2xs text-fg-subtle">{DATA_SENSITIVITY[fn.data_sensitivity].label}</span>
                      </label>
                    ))}
                  </div>
                )}
                {!focusEmpty && (
                  <p className="mt-1.5 text-xs text-fg-subtle">
                    {functionIds.length} of {catalog.data?.length ?? 0} functions in scope.
                    Findings trace back to their function and spec section.
                  </p>
                )}
              </div>
            )}

            {nucleiAvailable && (
              <div className="rounded-[var(--radius-md)] border border-border p-3">
                <div className="flex items-start gap-2.5">
                  <Switch
                    checked={useNuclei}
                    onCheckedChange={setUseNuclei}
                    disabled={!canApprove}
                    aria-label="Include Nuclei templates"
                    className="mt-0.5"
                  />
                  <span>
                    <span className="flex items-center gap-1.5 text-sm font-medium text-fg">
                      <Radar className="size-3.5 text-fg-muted" /> Include Nuclei templates (CVE)
                    </span>
                    <span className="mt-1 block text-xs text-fg-muted">
                      Runs the imported Nuclei template library on top of the baseline — thousands of
                      non-destructive CVE and misconfiguration checks. All traffic goes through the
                      same scope-enforced egress proxy.
                    </span>
                  </span>
                </div>
              </div>
            )}

            <DestructiveOptIn
              authorized={destructiveAuthorized}
              value={destructive}
              onChange={setDestructive}
              canRun={canApprove}
            />

            {blocked && (
              <div className="rounded-[var(--radius-md)] border border-[color-mix(in_srgb,var(--danger)_40%,var(--border))] bg-danger-weak p-3">
                <div className="text-sm font-medium text-fg">The gate refused this scan</div>
                <ul className="mt-1.5 space-y-1">
                  {blockReasons.map((r) => (
                    <li key={r} className="flex items-start gap-1.5 text-xs text-fg-muted">
                      <X className="mt-0.5 size-3 shrink-0 text-danger" />
                      {r}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            <p className="border-t border-border pt-3 font-mono text-2xs text-fg-subtle uppercase">
              {destructive && destructiveAuthorized
                ? "Destructive · state-changing · scope-enforced · awaits your approval"
                : "Non-destructive · read-only requests · scope-enforced · awaits your approval"}
            </p>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}

function PlanReview({
  scan,
  note,
  setNote,
  canApprove,
}: {
  scan: Scan;
  note: string;
  setNote: (v: string) => void;
  canApprove: boolean;
}) {
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone="accent">
          <ShieldCheck /> Gate cleared
        </Badge>
        <Badge tone="outline" mono>awaiting approval</Badge>
        {scan.destructive && (
          <Badge tone="danger">
            <Swords /> Destructive · {scan.plan.destructive_classes.length} class
            {scan.plan.destructive_classes.length === 1 ? "" : "es"}
          </Badge>
        )}
      </div>

      <div className="grid grid-cols-2 gap-px overflow-hidden rounded-[var(--radius-md)] border border-border bg-border">
        <Stat label="Profile" value={SCAN_PROFILE[scan.profile].label} />
        <Stat label="Intensity" value={SCAN_INTENSITY[scan.intensity].label} />
        <Stat label="Checks" value={String(scan.plan.test_classes.length)} />
        <Stat label="Est. requests" value={String(scan.plan.estimated_requests)} />
      </div>

      <ul className="space-y-1 rounded-[var(--radius-md)] border border-border p-2.5">
        {scan.plan.notes.map((n) => (
          <li key={n} className="flex items-start gap-1.5 text-xs text-fg-muted">
            <Check className="mt-0.5 size-3 shrink-0 text-accent-text" />
            {n}
          </li>
        ))}
      </ul>

      {canApprove ? (
        <div>
          <Label htmlFor="approve-note" className="mb-1.5 block">
            Decision note
          </Label>
          <Input
            id="approve-note"
            placeholder="Optional — why you're approving or rejecting"
            value={note}
            onChange={(e) => setNote(e.target.value)}
          />
        </div>
      ) : (
        <p className="text-xs text-fg-subtle">
          You don't have permission to approve. A reviewer must approve this plan.
        </p>
      )}
    </div>
  );
}

function DestructiveOptIn({
  authorized,
  value,
  onChange,
  canRun,
}: {
  authorized: boolean;
  value: boolean;
  onChange: (v: boolean) => void;
  canRun: boolean;
}) {
  // Not authorized at the project level: show the gate, no toggle.
  if (!authorized) {
    return (
      <div className="rounded-[var(--radius-md)] border border-dashed border-border-strong/60 bg-bg-subtle p-3 opacity-80">
        <div className="flex items-center gap-2">
          <Ban className="size-3.5 text-fg-subtle" />
          <span className="text-sm font-medium text-fg-muted">Destructive tests</span>
          <Badge tone="outline" mono>not authorized</Badge>
        </div>
        <p className="mt-1.5 text-xs text-fg-subtle">
          Active SQL injection, brute force and similar require a second authorization. A manager
          must enable destructive testing on the project (after the RoE authorizes it) first.
        </p>
      </div>
    );
  }

  return (
    <div className="rounded-[var(--radius-md)] border border-[color-mix(in_srgb,var(--danger)_40%,var(--border))] bg-danger-weak p-3">
      <div className="flex items-start gap-2.5">
        <Switch
          checked={value}
          onCheckedChange={onChange}
          disabled={!canRun}
          aria-label="Include destructive checks"
          className="mt-0.5 data-[state=checked]:border-danger data-[state=checked]:bg-danger"
        />
        <span>
          <span className="flex items-center gap-1.5 text-sm font-medium text-fg">
            <Swords className="size-3.5 text-danger" /> Include destructive checks
          </span>
          <span className="mt-1 block text-xs text-fg-muted">
            State-changing techniques (injection, brute force, upload abuse) run on top of the
            baseline. Still scope-, window- and kill-switch-enforced, and a reviewer must approve
            the plan.
          </span>
        </span>
      </div>
    </div>
  );
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="bg-surface px-3 py-2">
      <div className="text-sm font-medium text-fg">{value}</div>
      <div className="label-mono mt-0.5">{label}</div>
    </div>
  );
}
