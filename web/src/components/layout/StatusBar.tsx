import { useQuery } from "@tanstack/react-query";

import { Kbd, Tooltip } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { editionSummary, notActivated } from "@/features/licensing/notice";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { cn } from "@/lib/cn";
import { modKey } from "@/lib/useHotkeys";

async function probe(): Promise<number> {
  const t0 = performance.now();
  const res = await fetch("/api/health", { cache: "no-store" });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return Math.round(performance.now() - t0);
}

/** Instrument-style footer: live API health, environment, edition, role, key hints. */
export function StatusBar() {
  const { user } = useAuth();
  const health = useQuery({ queryKey: ["health"], queryFn: probe, refetchInterval: 15_000, retry: 0 });
  const ok = health.isSuccess;
  const edition = useEntitlements().data;

  return (
    <footer className="flex h-[var(--statusbar-h)] shrink-0 items-center gap-4 border-t border-border bg-bg-subtle px-3 font-mono text-2xs text-fg-subtle">
      <Tooltip content={ok ? "API reachable — round-trip latency" : "API unreachable"}>
        <span className="flex items-center gap-1.5" role="status">
          <span
            aria-hidden
            className={cn(
              "size-1.5 rounded-full",
              health.isPending ? "bg-fg-subtle" : ok ? "bg-accent-line" : "bg-danger",
            )}
          />
          <span className="uppercase">api</span>
          <span className="text-fg-muted tabular-nums">
            {health.isPending ? "…" : ok ? `${health.data}ms` : "down"}
          </span>
        </span>
      </Tooltip>
      <span className="hidden uppercase md:inline">
        scope <span className="text-fg-muted">authorized targets only</span>
      </span>
      <span className="ml-auto hidden items-center gap-1.5 sm:flex">
        <Kbd>{modKey}</Kbd>
        <Kbd>K</Kbd>
        <span>commands</span>
      </span>
      <span className="hidden items-center gap-1.5 sm:flex">
        <Kbd>?</Kbd>
        <span>shortcuts</span>
      </span>
      {edition && (
        <Tooltip content={editionSummary(edition)}>
          <span className="uppercase">
            edition{" "}
            <span className="text-fg-muted">
              {edition.edition_label}
              {edition.term === "trial" && edition.licensed ? " trial" : ""}
              {notActivated(edition) ? " · not activated" : ""}
            </span>
          </span>
        </Tooltip>
      )}
      <span className="uppercase">
        role <span className="text-fg-muted">{user?.role}</span>
      </span>
    </footer>
  );
}
