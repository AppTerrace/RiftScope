import type { LucideIcon } from "lucide-react";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import { Badge, Panel, PanelHeader } from "@/components/ui";

export function PlaceholderPage({
  group,
  title,
  description,
  icon: Icon,
  phase,
  planned,
}: {
  group: string;
  title: string;
  description: string;
  icon: LucideIcon;
  phase: string;
  planned: string[];
}) {
  return (
    <div>
      <PageHeader eyebrow={group} title={title} description={description} actions={<Badge tone="outline" mono>{phase}</Badge>} />
      <PageBody>
        <Panel className="grid overflow-hidden md:grid-cols-[minmax(0,1fr)_minmax(0,1.2fr)]">
          <div className="dot-grid flex flex-col items-center justify-center border-b border-border bg-bg-subtle px-6 py-14 text-center md:border-r md:border-b-0">
            <div className="reticle grid size-12 place-items-center border border-dashed border-border-strong/60 bg-surface text-fg-subtle">
              <Icon className="size-5" aria-hidden />
            </div>
            <p className="mt-4 text-sm font-medium text-fg">Not built yet</p>
            <p className="mt-1 max-w-xs text-sm text-fg-muted">
              Routing, permissions and navigation are in place. The module itself lands in {phase}.
            </p>
          </div>
          <div>
            <PanelHeader eyebrow={phase} title="What this will do" />
            <ol className="divide-y divide-border">
              {planned.map((p, i) => (
                <li key={p} className="flex gap-3 px-3.5 py-2.5 text-sm">
                  <span className="font-mono text-2xs leading-5 text-fg-subtle tabular-nums">
                    {String(i + 1).padStart(2, "0")}
                  </span>
                  <span className="text-fg-muted">{p}</span>
                </li>
              ))}
            </ol>
          </div>
        </Panel>
      </PageBody>
    </div>
  );
}
