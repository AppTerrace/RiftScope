import { useQuery } from "@tanstack/react-query";
import { Copy } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import { Button, ErrorState, Panel, PanelHeader, Skeleton, StatusDot } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { api } from "@/lib/api";
import { toast } from "@/lib/toast";
import { dayDate } from "@/lib/format";
import type { AboutInfo, InstalledStandards } from "@/lib/types";
import { supportText } from "./support";

/** About this installation, for everyone: its version and build, which
 *  engines it can run, and a copy of all that for support. The design
 *  system's page is for whoever administers the installation. */
export function AboutPage() {
  const { can } = useAuth();
  const about = useQuery({ queryKey: ["about"], queryFn: () => api.get<AboutInfo>("/system/about") });
  const standards = useQuery({
    queryKey: ["standards"],
    queryFn: () => api.get<InstalledStandards>("/system/standards"),
  });
  const edition = useEntitlements().data?.edition_label ?? null;

  const copy = async () => {
    if (!about.data) return;
    try {
      await navigator.clipboard.writeText(supportText(about.data, edition));
      toast("Copied for support", { tone: "success", description: "Paste it into your message." });
    } catch {
      toast("Couldn't copy", { tone: "error", description: "The browser did not allow it." });
    }
  };

  const a = about.data;
  return (
    <>
      <PageHeader
        title="About RiftScope"
        description={a ? `Version ${a.version}${a.build ? ` · build ${a.build}` : ""}` : undefined}
        actions={
          <Button onClick={() => void copy()} disabled={!a}>
            <Copy /> Copy for support
          </Button>
        }
      />
      <PageBody className="space-y-4">
        {about.isError ? (
          <ErrorState message={(about.error as Error).message} onRetry={() => void about.refetch()} />
        ) : (
          <>
            <Panel className="max-w-xl">
              <dl aria-label="This installation" className="divide-y divide-border text-sm">
                <Fact label="Version">{a ? <span className="font-mono">{a.version}</span> : <Skeleton className="w-16" />}</Fact>
                <Fact label="Build">
                  {a ? (
                    a.build ? <span className="font-mono">{a.build}</span> : <span className="text-fg-subtle">Not recorded</span>
                  ) : (
                    <Skeleton className="w-24" />
                  )}
                </Fact>
                {edition && <Fact label="Edition">{edition}</Fact>}
                {can("system:manage") && (
                  <Fact label="Design system">
                    <Link to="/gallery" className="font-medium text-accent-text hover:underline">
                      Tokens and base components
                    </Link>
                  </Fact>
                )}
              </dl>
            </Panel>
            <Panel className="max-w-xl">
              <PanelHeader
                title="Engines"
                info="What can run on this installation. Built-in checks always can; the others need their program, or their settings, on the server."
              />
              {a ? (
                <ul aria-label="Engines" className="divide-y divide-border text-sm">
                  {a.engines.map((e) => (
                    <li key={e.key} className="flex items-center justify-between gap-4 px-4 py-2.5">
                      <span className="text-fg">{e.name}</span>
                      <StatusDot tone={e.available ? "accent" : "neutral"} label={e.available ? "Available" : "Not available"} />
                    </li>
                  ))}
                </ul>
              ) : (
                <div className="space-y-2 p-4">
                  <Skeleton className="w-40" />
                  <Skeleton className="w-32" />
                </div>
              )}
            </Panel>
            <Panel className="max-w-3xl">
              <PanelHeader
                title="Standards"
                info="The standards files this installation reads: findings are filed and mapped by these, in these versions. A report's list of standards prints the same file names and digests, so a reader can hold a report to the files it was made with. A table marked as this product's own is not a publisher's list."
              />
              {standards.isError ? (
                <ErrorState message={(standards.error as Error).message} onRetry={() => void standards.refetch()} />
              ) : standards.data ? (
                <ul aria-label="Standards" className="divide-y divide-border text-sm">
                  {standards.data.standards.map((s) => (
                    <li key={`${s.id} ${s.version}`} className="px-4 py-2.5">
                      <div className="flex items-baseline justify-between gap-4">
                        <span className="min-w-0 text-fg">{s.title}</span>
                        <span className="shrink-0 font-mono text-xs text-fg-muted">{s.version}</span>
                      </div>
                      <div className="mt-0.5 flex flex-wrap gap-x-3 text-xs text-fg-subtle">
                        <span>Read {dayDate(s.retrieved)}</span>
                        <span className="font-mono" title={`SHA-256 ${s.sha256}`}>
                          {s.file.replace(/^.*\//, "")} · {s.sha256.slice(0, 12)}
                        </span>
                      </div>
                    </li>
                  ))}
                </ul>
              ) : (
                <div className="space-y-2 p-4">
                  <Skeleton className="w-56" />
                  <Skeleton className="w-40" />
                </div>
              )}
            </Panel>
          </>
        )}
      </PageBody>
    </>
  );
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-4 px-4 py-3">
      <dt className="text-fg-muted">{label}</dt>
      <dd className="text-fg">{children}</dd>
    </div>
  );
}
