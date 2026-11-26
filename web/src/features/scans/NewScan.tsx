import { useQuery } from "@tanstack/react-query";
import { Crosshair, Radar, Search } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";

import { Button, Dialog, DialogContent, EmptyState, ErrorState, Input, Skeleton } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { isAppTarget, targetState } from "@/lib/targetState";
import type { TargetRow } from "@/lib/types_ext";
import { RunScanDialog } from "./RunScanDialog";
import { fetchTargets, TARGETS_KEY } from "./targets";

/** "New scan" where no target is at hand (the Scans page): pick a target
 *  that is ready to scan, then plan the scan as on its own page. Offered to
 *  those who run scans. */
export function NewScanButton({ size }: { size?: "sm" | "md" }) {
  const { can } = useAuth();
  const [picking, setPicking] = useState(false);
  const [target, setTarget] = useState<TargetRow | null>(null);
  if (!can("scans:run")) return null;
  return (
    <>
      <Button variant="primary" size={size} onClick={() => setPicking(true)}>
        <Radar /> New scan
      </Button>
      <TargetPicker
        open={picking}
        onOpenChange={setPicking}
        onPick={(t) => {
          setPicking(false);
          setTarget(t);
        }}
      />
      {target && (
        <RunScanDialog key={target.id} target={target} open onOpenChange={(o) => !o && setTarget(null)} />
      )}
    </>
  );
}

/** The targets that can be scanned now, to search and pick one from. */
function TargetPicker({
  open,
  onOpenChange,
  onPick,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onPick: (t: TargetRow) => void;
}) {
  const [search, setSearch] = useState("");
  const targets = useQuery({ queryKey: TARGETS_KEY, queryFn: fetchTargets, enabled: open });
  const all = useMemo(() => targets.data ?? [], [targets.data]);
  // An app is analysed, not scanned: it is neither ready nor waiting.
  const scannable = useMemo(() => all.filter((t) => !isAppTarget(t)), [all]);
  const ready = useMemo(
    () =>
      scannable
        .filter((t) => targetState(t).key === "ready")
        .sort((a, b) => (a.label || a.hostname).localeCompare(b.label || b.hostname)),
    [scannable],
  );
  const q = search.trim().toLowerCase();
  const shown = q
    ? ready.filter((t) => [t.label, t.hostname, t.project_name].some((v) => (v ?? "").toLowerCase().includes(q)))
    : ready;
  const notReady = scannable.length - ready.length;

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        onOpenChange(o);
        if (!o) setSearch("");
      }}
    >
      <DialogContent className="max-w-md" title="New scan" description="Pick a target that is ready to scan.">
        {targets.isPending ? (
          <div className="space-y-2" role="status" aria-label="Loading targets">
            <Skeleton className="h-8 w-full" />
            <Skeleton className="h-10 w-full" />
            <Skeleton className="h-10 w-full" />
          </div>
        ) : targets.isError ? (
          <ErrorState
            title="Couldn't load the targets"
            message={(targets.error as Error).message}
            onRetry={() => void targets.refetch()}
          />
        ) : ready.length === 0 ? (
          <EmptyState
            icon={Crosshair}
            title="No target is ready to scan"
            description="A target can be scanned once it is verified, marked ready and inside its window."
            action={
              <Button size="sm" asChild>
                <Link to="/targets">Open Targets</Link>
              </Button>
            }
          />
        ) : (
          <div className="space-y-2.5">
            <Input
              // The picker is opened to search it.
              // eslint-disable-next-line jsx-a11y/no-autofocus
              autoFocus
              type="search"
              aria-label="Search targets"
              placeholder="Name, address or project"
              leading={<Search />}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            {shown.length === 0 ? (
              <p className="px-1 py-3 text-sm text-fg-muted">No ready target matches “{search.trim()}”.</p>
            ) : (
              <ul
                aria-label="Targets ready to scan"
                className="max-h-[min(20rem,50dvh)] divide-y divide-border overflow-y-auto rounded-[var(--radius-md)] border border-border"
              >
                {shown.map((t) => (
                  <li key={t.id}>
                    <button
                      type="button"
                      onClick={() => onPick(t)}
                      className="flex w-full items-center justify-between gap-3 px-3 py-2 text-left hover:bg-surface-hover focus-visible:bg-surface-hover focus-visible:outline-none"
                    >
                      <span className="min-w-0">
                        <span className="block truncate text-sm text-fg">{t.label || t.hostname}</span>
                        {t.label && (
                          <span className="block truncate font-mono text-xs text-fg-subtle">{t.hostname}</span>
                        )}
                      </span>
                      <span className="max-w-[40%] shrink-0 truncate text-xs text-fg-subtle">{t.project_name}</span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
        {notReady > 0 && ready.length > 0 && (
          <p className="mt-2.5 text-xs text-fg-subtle">
            {notReady.toLocaleString()} more {notReady === 1 ? "target is" : "targets are"} not ready to scan.{" "}
            <Link to="/targets" className="text-fg-muted underline underline-offset-2 hover:text-fg">
              Targets
            </Link>
          </p>
        )}
      </DialogContent>
    </Dialog>
  );
}
