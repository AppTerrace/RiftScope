import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Radar, ShieldAlert, X } from "lucide-react";
import { useState } from "react";

import {
  Badge,
  Button,
  Checkbox,
  Dialog,
  DialogClose,
  DialogContent,
  Label,
  Segmented,
  Spinner,
} from "@/components/ui";
import { api, ApiError, errorReasons } from "@/lib/api";
import { SCAN_INTENSITY, TEST_CLASS } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { Scan, ScanIntensity, Target, TestClass } from "@/lib/types";

const BASELINE: TestClass[] = [
  "security_headers",
  "banner_disclosure",
  "verbose_errors",
  "directory_listing",
  "input_reflection",
];
const ENGINES: TestClass[] = ["nuclei", "zap"];

export function RunScanDialog({ target, trigger }: { target: Target; trigger: React.ReactNode }) {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [intensity, setIntensity] = useState<ScanIntensity>("safe");
  const [selected, setSelected] = useState<Set<TestClass>>(new Set(BASELINE));
  const [result, setResult] = useState<Scan | null>(null);

  const run = useMutation({
    mutationFn: () =>
      api.post<Scan>(`/targets/${target.id}/scans`, {
        test_classes: [...selected],
        intensity,
      }),
    onSuccess: (scan) => {
      setResult(scan);
      qc.invalidateQueries({ queryKey: ["target", target.id] });
      qc.invalidateQueries({ queryKey: ["engagement-scans"] });
      qc.invalidateQueries({ queryKey: ["findings"] });
      qc.invalidateQueries({ queryKey: ["engagement-findings"] });
      toast(`Scan complete — ${scan.findings_total} findings`, {
        tone: "success",
        description: `${scan.requests_made} requests · ${scan.findings_new} new`,
      });
    },
    onError: (e) => {
      // A gate block is a structured 409 we render inline, not a toast failure.
      if (!(e instanceof ApiError && e.status === 409)) {
        toast("Scan failed", { tone: "error", description: (e as ApiError).message });
      }
    },
  });

  function toggle(tc: TestClass) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(tc)) next.delete(tc);
      else next.add(tc);
      return next;
    });
  }

  function reset() {
    setResult(null);
    run.reset();
    setSelected(new Set(BASELINE));
    setIntensity("safe");
  }

  const blocked = run.error instanceof ApiError && run.error.status === 409;
  const blockReasons = blocked ? errorReasons(run.error) : [];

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
        title={result ? "Scan complete" : "Run scan"}
        description={
          result ? undefined : (
            <span className="font-mono text-xs">{target.hostname}</span>
          )
        }
        footer={
          result ? (
            <DialogClose asChild>
              <Button size="sm" variant="primary">
                Done
              </Button>
            </DialogClose>
          ) : (
            <>
              <DialogClose asChild>
                <Button size="sm">Cancel</Button>
              </DialogClose>
              <Button
                size="sm"
                variant="primary"
                loading={run.isPending}
                disabled={selected.size === 0}
                onClick={() => run.mutate()}
              >
                <Radar /> Run scan
              </Button>
            </>
          )
        }
      >
        {result ? (
          <ScanResult scan={result} />
        ) : run.isPending ? (
          <div className="flex flex-col items-center gap-3 py-8">
            <Spinner className="size-6" />
            <p className="text-sm text-fg-muted">Scanning {target.hostname}…</p>
            <p className="font-mono text-2xs text-fg-subtle">
              All traffic is bounded by the egress policy.
            </p>
          </div>
        ) : blocked ? (
          <div className="space-y-3">
            <div className="flex items-start gap-2.5 rounded-[var(--radius-md)] border border-[color-mix(in_srgb,var(--danger)_40%,var(--border))] bg-danger-weak p-3">
              <ShieldAlert className="mt-0.5 size-4 shrink-0 text-danger" />
              <div>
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
            </div>
            <p className="text-xs text-fg-subtle">
              The engine never acts on a target that isn't verified, ready and inside its window.
            </p>
          </div>
        ) : (
          <div className="space-y-4">
            <div>
              <Label className="mb-2 block">Checks</Label>
              <div className="space-y-1.5">
                {BASELINE.map((tc) => (
                  <TestClassRow key={tc} tc={tc} checked={selected.has(tc)} onToggle={() => toggle(tc)} />
                ))}
              </div>
            </div>
            <div>
              <Label className="mb-2 block">External engines</Label>
              <div className="space-y-1.5">
                {ENGINES.map((tc) => (
                  <TestClassRow key={tc} tc={tc} checked={selected.has(tc)} onToggle={() => toggle(tc)} engine />
                ))}
              </div>
            </div>
            <div>
              <Label className="mb-2 block">Intensity</Label>
              <Segmented<ScanIntensity>
                label="Scan intensity"
                value={intensity}
                onChange={setIntensity}
                options={(["passive", "safe", "thorough"] as ScanIntensity[]).map((i) => ({
                  value: i,
                  label: SCAN_INTENSITY[i].label,
                }))}
              />
              <p className="mt-1.5 text-xs text-fg-subtle">{SCAN_INTENSITY[intensity].hint}</p>
            </div>
            <p className="border-t border-border pt-3 font-mono text-2xs text-fg-subtle uppercase">
              Non-destructive · GET only · scope-enforced
            </p>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}

function TestClassRow({
  tc,
  checked,
  onToggle,
  engine,
}: {
  tc: TestClass;
  checked: boolean;
  onToggle: () => void;
  engine?: boolean;
}) {
  const meta = TEST_CLASS[tc];
  const id = `tc-${tc}`;
  return (
    <label
      htmlFor={id}
      className="flex cursor-pointer items-start gap-2.5 rounded-[var(--radius-md)] px-1 py-1 hover:bg-surface-hover"
    >
      <Checkbox id={id} checked={checked} onCheckedChange={onToggle} className="mt-0.5" />
      <span className="min-w-0 flex-1">
        <span className="flex items-center gap-1.5 text-sm text-fg">
          {meta.label}
          {engine && <Badge tone="outline" mono>external</Badge>}
        </span>
        <span className="block text-xs text-fg-subtle">{meta.hint}</span>
      </span>
    </label>
  );
}

function ScanResult({ scan }: { scan: Scan }) {
  return (
    <div className="space-y-3">
      <div className="grid grid-cols-3 gap-px overflow-hidden rounded-[var(--radius-md)] border border-border bg-border">
        <Stat label="Findings" value={scan.findings_total} />
        <Stat label="New" value={scan.findings_new} />
        <Stat label="Requests" value={scan.requests_made} />
      </div>
      {Object.entries(scan.engines).length > 0 && (
        <div className="space-y-1">
          <div className="label-mono">External engines</div>
          {Object.entries(scan.engines).map(([name, info]) => (
            <div key={name} className="flex items-center justify-between text-xs">
              <span className="text-fg-muted capitalize">{name}</span>
              <span className={info.available ? "text-fg" : "text-fg-subtle"}>
                {info.available ? `${info.findings} findings` : info.detail}
              </span>
            </div>
          ))}
        </div>
      )}
      <p className="text-xs text-fg-muted">
        See the findings below the target, or on the Findings page.
      </p>
    </div>
  );
}

function Stat({ label, value }: { label: string; value: number }) {
  return (
    <div className="bg-surface px-3 py-2.5">
      <div className="text-xl font-medium text-fg tabular-nums">{value}</div>
      <div className="label-mono mt-0.5">{label}</div>
    </div>
  );
}
