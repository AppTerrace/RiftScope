import { Download, MoreHorizontal, Pencil, Search, Trash2 } from "lucide-react";
import { useState, type ReactNode } from "react";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Avatar,
  Badge,
  Button,
  CopyField,
  Dialog,
  DialogClose,
  DialogContent,
  DialogTrigger,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
  EditionMarker,
  EmptyState,
  ErrorState,
  Field,
  InfoTip,
  Input,
  Kbd,
  LoadingState,
  Panel,
  PanelHeader,
  Segmented,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  SeverityBadge,
  SeverityMeter,
  Skeleton,
  StatusDot,
  Switch,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  Tooltip,
  Tr,
  UsageMeter,
} from "@/components/ui";
import type { Severity } from "@/components/ui";
import { toast } from "@/lib/toast";

const SECTIONS = [
  ["color", "Color"],
  ["type", "Type"],
  ["spacing", "Spacing & radius"],
  ["actions", "Actions"],
  ["status", "Status & severity"],
  ["inputs", "Inputs"],
  ["overlays", "Overlays"],
  ["data", "Data table"],
  ["states", "States"],
] as const;

function Section({ id, title, note, children }: { id: string; title: string; note?: string; children: ReactNode }) {
  return (
    <section id={id} className="scroll-mt-6">
      <div className="mb-2.5 flex items-baseline justify-between gap-4">
        <h2 className="text-base font-medium text-fg">{title}</h2>
        {note && <p className="text-xs text-fg-subtle">{note}</p>}
      </div>
      {children}
    </section>
  );
}

function Swatch({ token, note }: { token: string; note?: string }) {
  return (
    <div className="flex items-center gap-2.5 bg-surface p-2.5">
      <span className="size-8 shrink-0 rounded-[var(--radius-sm)] border border-border" style={{ background: `var(--${token})` }} />
      <div className="min-w-0">
        <div className="truncate font-mono text-xs text-fg">--{token}</div>
        {note && <div className="truncate text-xs text-fg-subtle">{note}</div>}
      </div>
    </div>
  );
}

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export function GalleryPage() {
  const [seg, setSeg] = useState("all");
  const [on, setOn] = useState(true);

  return (
    <div>
      <PageHeader
        eyebrow="System"
        title="Design system"
        description="Tokens first, components second. Every screen in RiftScope is assembled from what's on this page."
      />
      <PageBody className="grid grid-cols-[minmax(0,1fr)] gap-10 lg:grid-cols-[160px_minmax(0,1fr)]">
        <nav aria-label="Sections" className="hidden lg:block">
          <ul className="sticky top-6 space-y-px border-l border-border">
            {SECTIONS.map(([id, label]) => (
              <li key={id}>
                <a href={`#${id}`} className="-ml-px block border-l border-transparent py-1 pl-3 text-sm text-fg-muted hover:border-fg-subtle hover:text-fg">
                  {label}
                </a>
              </li>
            ))}
          </ul>
        </nav>

        <div className="min-w-0 space-y-10">
          <Section id="color" title="Color" note="Neutral ink and paper · one signal accent · hue reserved for severity">
            <div className="grid grid-cols-1 gap-px overflow-hidden rounded-[var(--radius-lg)] border border-border bg-border sm:grid-cols-2 xl:grid-cols-4">
              <Swatch token="bg" note="App canvas" />
              <Swatch token="surface" note="Panels, tables" />
              <Swatch token="surface-active" note="Selected rows" />
              <Swatch token="border" note="Hairlines" />
              <Swatch token="border-strong" note="Control edges ≥ 3:1" />
              <Swatch token="fg" note="Primary text" />
              <Swatch token="fg-muted" note="Secondary text" />
              <Swatch token="fg-subtle" note="Metadata" />
              <Swatch token="accent" note="Primary action · focus" />
              <Swatch token="accent-line" note="Active markers" />
              <Swatch token="danger" note="Destructive · errors" />
              <Swatch token="inverse" note="Tooltips, ink tags" />
            </div>
          </Section>

          <Section id="type" title="Type" note="Geist Sans for prose, Geist Mono for labels and machine values">
            <Panel>
              <dl className="divide-y divide-border">
                {[
                  ["3xl · 36", "text-3xl font-medium tracking-[-0.03em] tabular-nums", "1,284 findings"],
                  ["2xl · 26", "text-2xl font-semibold tracking-[-0.02em]", "Sign in to RiftScope"],
                  ["xl · 20", "text-xl font-semibold tracking-[-0.015em]", "Project overview"],
                  ["base · 14", "text-base", "Readable body for longer descriptions."],
                  ["sm · 13", "text-sm", "Default interface text — tables, forms, menus."],
                  ["xs · 12", "text-xs text-fg-muted", "Hints, secondary metadata, footnotes."],
                  ["mono · 11", "label-mono", "Section eyebrow · column head"],
                  ["mono · 12", "font-mono text-xs", "api.example.com  ·  10.0.4.12  ·  CVE-2024-3094"],
                ].map(([k, cls, sample]) => (
                  <div key={k} className="grid grid-cols-[96px_1fr] items-baseline gap-4 px-3.5 py-2.5">
                    <dt className="font-mono text-2xs text-fg-subtle">{k}</dt>
                    <dd className={`${cls} text-fg`}>{sample}</dd>
                  </div>
                ))}
              </dl>
            </Panel>
          </Section>

          <Section id="spacing" title="Spacing & radius" note="8px grid with 4px half-steps · tight radii">
            <Panel className="flex flex-wrap items-end gap-6 p-4">
              {[1, 2, 3, 4, 5, 6, 8].map((n) => (
                <div key={n} className="flex flex-col items-center gap-1.5">
                  <span className="block bg-accent" style={{ width: `var(--space-${n})`, height: `var(--space-${n})` }} />
                  <span className="font-mono text-2xs text-fg-subtle">{n}</span>
                </div>
              ))}
              <span className="mx-2 h-10 w-px bg-border" />
              {["sm", "md", "lg"].map((r) => (
                <div key={r} className="flex flex-col items-center gap-1.5">
                  <span className="block size-10 border border-border-strong bg-bg-subtle" style={{ borderRadius: `var(--radius-${r})` }} />
                  <span className="font-mono text-2xs text-fg-subtle">{r}</span>
                </div>
              ))}
            </Panel>
          </Section>

          <Section id="actions" title="Actions" note="One primary per view. Destructive actions confirm.">
            <Panel className="space-y-4 p-4">
              <div className="flex flex-wrap items-center gap-2">
                <Button variant="primary">Start project</Button>
                <Button>Export</Button>
                <Button variant="ghost">Cancel</Button>
                <Button variant="danger">
                  <Trash2 /> Revoke
                </Button>
                <Button loading>Saving</Button>
                <Button disabled>Disabled</Button>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button size="sm" variant="primary">
                  <Download /> Small
                </Button>
                <Button size="sm">Small</Button>
                <Tooltip content="Edit">
                  <Button size="icon-sm" variant="ghost" aria-label="Edit">
                    <Pencil />
                  </Button>
                </Tooltip>
                <Segmented
                  label="Example segmented control"
                  value={seg}
                  onChange={setSeg}
                  options={[
                    { value: "all", label: "All", count: 42 },
                    { value: "open", label: "Open", count: 17 },
                    { value: "fixed", label: "Fixed", count: 25 },
                  ]}
                />
                <span className="ml-auto flex items-center gap-1">
                  <Kbd>⌘</Kbd>
                  <Kbd>K</Kbd>
                </span>
              </div>
            </Panel>
            <Panel className="mt-3 px-4 pt-1">
              <Tabs defaultValue="engine">
                <div className="border-b border-border">
                  <TabsList aria-label="Example tabs">
                    <TabsTrigger value="engine">Engine</TabsTrigger>
                    <TabsTrigger value="rules" count={8}>
                      Rules
                    </TabsTrigger>
                    <TabsTrigger value="history">History</TabsTrigger>
                  </TabsList>
                </div>
                <TabsContent value="engine" className="py-3 text-sm text-fg-muted">
                  Tabs split one page into parts, one shown at a time. Arrow keys move between them.
                </TabsContent>
                <TabsContent value="rules" className="py-3 text-sm text-fg-muted">
                  A tab can carry a count.
                </TabsContent>
                <TabsContent value="history" className="py-3 text-sm text-fg-muted">
                  Only the open tab's content is mounted.
                </TabsContent>
              </Tabs>
            </Panel>
          </Section>

          <Section id="status" title="Status & severity" note="Severity reads by bar count as well as hue · editions by name">
            <Panel className="space-y-4 p-4">
              <div className="flex flex-wrap items-center gap-2">
                {SEVERITIES.map((s) => (
                  <SeverityBadge key={s} severity={s} />
                ))}
                <span className="mx-1 h-5 w-px bg-border" />
                {SEVERITIES.map((s) => (
                  <SeverityMeter key={s} severity={s} />
                ))}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Badge>Neutral</Badge>
                <Badge tone="accent">Verified</Badge>
                <Badge tone="outline" mono>
                  phase 1
                </Badge>
                <Badge tone="inverse" mono>
                  lead
                </Badge>
                <Badge tone="danger">Blocked</Badge>
                <span className="mx-1 h-5 w-px bg-border" />
                <StatusDot tone="accent" label="Active" />
                <StatusDot tone="pending" label="Awaiting verification" />
                <StatusDot tone="neutral" label="Paused" />
                <StatusDot tone="accent" label="Running" pulse />
                <StatusDot tone="danger" label="Out of window" />
              </div>
              <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
                <span className="flex items-center gap-2 text-sm text-fg">
                  Include Nuclei templates
                  <EditionMarker label="Standard" reason="The Nuclei engine needs Standard or above. This install runs Community." />
                </span>
                <UsageMeter inline label="Tester seats" used={1} max={2} />
                <UsageMeter inline label="Organizations" used={1} max={1} />
                <UsageMeter inline label="Active targets" used={12} max={0} />
              </div>
              <div className="grid grid-cols-1 gap-x-6 gap-y-3 sm:grid-cols-3">
                <UsageMeter label="Tester seats" used={4} max={10} />
                <UsageMeter label="Active targets" used={250} max={250} />
                <UsageMeter label="Organizations" used={3} max={0} />
              </div>
            </Panel>
          </Section>

          <Section id="inputs" title="Inputs">
            <Panel className="grid gap-4 p-4 sm:grid-cols-2">
              <Field id="g-search" label="Search">
                <Input id="g-search" leading={<Search />} placeholder="Filter targets" trailing={<Kbd className="mr-1.5">/</Kbd>} />
              </Field>
              <Field
                id="g-select"
                label="Criticality"
                tip="Drives how intensely a target is tested. A hint under a field is a few words; the explanation is here, a click away."
              >
                <Select defaultValue="high">
                  <SelectTrigger id="g-select">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="low" hint="Internal tooling">Low</SelectItem>
                    <SelectItem value="high" hint="Customer-facing production">High</SelectItem>
                    <SelectItem value="critical" hint="Revenue or safety critical">Critical</SelectItem>
                  </SelectContent>
                </Select>
              </Field>
              <Field id="g-url" label="Base URL" error="Must be https:// and inside the project scope.">
                <Input id="g-url" aria-invalid defaultValue="http://staging.example.com" aria-describedby="g-url-error" className="font-mono" />
              </Field>
              <CopyField label="Installation ID" value="rsi_4b1f0c9e2d8a47e6b3c5a1f9e0d7c2b8" />
              <Field id="g-switch" label="Testing mode" hint="Destructive tests need a separate, signed opt-in.">
                <div className="flex h-8 items-center gap-2.5">
                  <Switch id="g-switch" checked={on} onCheckedChange={setOn} aria-describedby="g-switch-hint" />
                  <span className="text-sm text-fg">{on ? "Non-destructive only" : "Opt-in required"}</span>
                </div>
              </Field>
            </Panel>
          </Section>

          <Section id="overlays" title="Overlays" note="Focus-trapped, Escape to close, focus restored">
            <Panel className="flex flex-wrap items-center gap-2 p-4">
              <Dialog>
                <DialogTrigger asChild>
                  <Button>Open dialog</Button>
                </DialogTrigger>
                <DialogContent
                  title="Revoke verification?"
                  description="The target drops out of scope immediately and running jobs are stopped."
                  footer={
                    <>
                      <DialogClose asChild>
                        <Button size="sm">Cancel</Button>
                      </DialogClose>
                      <DialogClose asChild>
                        <Button size="sm" variant="danger">Revoke</Button>
                      </DialogClose>
                    </>
                  }
                >
                  <p className="font-mono text-xs text-fg-muted">api.example.com · verified Nov 9, 2026, 10:12 via DNS TXT</p>
                </DialogContent>
              </Dialog>
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button>
                    Menu <MoreHorizontal />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="start">
                  <DropdownMenuItem shortcut={<Kbd>E</Kbd>}>
                    <Pencil /> Edit
                  </DropdownMenuItem>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem destructive>
                    <Trash2 /> Delete
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
              <Tooltip content="Tooltips use the inverse surface">
                <Button>Hover me</Button>
              </Tooltip>
              <span className="inline-flex items-center gap-1.5 px-1 text-sm text-fg">
                Info tip
                <InfoTip label="About info tips">
                  A label, a panel title or a page title keeps its name on screen; how the thing works opens
                  here on a click, and closes on a click outside or Escape.
                </InfoTip>
              </span>
              <Button onClick={() => toast("Project saved", { tone: "success", description: "Window opens Mon 09:00 UTC." })}>
                Success toast
              </Button>
              <Button onClick={() => toast("Verification failed", { tone: "error", description: "TXT record not found for _riftscope.example.com" })}>
                Error toast
              </Button>
            </Panel>
          </Section>

          <Section id="data" title="Data table" note="32px head · 44px rows · mono for machine values">
            <Table>
              <Thead>
                <Tr>
                  <Th>Target</Th>
                  <Th>Owner</Th>
                  <Th>Verification</Th>
                  <Th>Top finding</Th>
                  <Th className="text-right">Findings</Th>
                </Tr>
              </Thead>
              <Tbody>
                {[
                  { t: "api.example.com", o: "Dana Reyes", v: "accent" as const, vl: "DNS TXT", s: "critical" as const, n: 14 },
                  { t: "app.example.com", o: "Sam Okafor", v: "accent" as const, vl: "Well-known", s: "medium" as const, n: 6 },
                  { t: "legacy.example.net", o: "—", v: "pending" as const, vl: "Awaiting letter", s: "info" as const, n: 0 },
                ].map((r) => (
                  <Tr key={r.t}>
                    <Td className="font-mono text-xs">{r.t}</Td>
                    <Td>
                      <span className="flex items-center gap-2">
                        {r.o !== "—" && <Avatar name={r.o} size="sm" />}
                        {r.o}
                      </span>
                    </Td>
                    <Td>
                      <StatusDot tone={r.v} label={r.vl} />
                    </Td>
                    <Td>
                      <SeverityBadge severity={r.s} />
                    </Td>
                    <Td className="text-right font-mono text-xs tabular-nums">{r.n}</Td>
                  </Tr>
                ))}
              </Tbody>
            </Table>
          </Section>

          <Section id="states" title="States" note="Every view designs loading, empty, error and in-progress">
            <div className="grid grid-cols-[minmax(0,1fr)] gap-3 md:grid-cols-2">
              <Panel>
                <PanelHeader eyebrow="State" title="Loading (skeleton)" />
                <TableSkeleton rows={3} cols={3} />
              </Panel>
              <Panel>
                <PanelHeader eyebrow="State" title="In progress" />
                <LoadingState label="Verifying ownership" />
              </Panel>
              <Panel>
                <PanelHeader eyebrow="State" title="Empty" />
                <EmptyState title="No targets yet" description="Add a target, then verify you own it." action={<Button size="sm" variant="primary">Add target</Button>} />
              </Panel>
              <Panel>
                <PanelHeader eyebrow="State" title="Error" />
                <ErrorState message="GET /api/targets → 503 Service Unavailable" onRetry={() => {}} />
              </Panel>
            </div>
            <div className="mt-3 flex items-center gap-3">
              <Skeleton className="w-24" />
              <Skeleton className="w-40" />
              <Skeleton className="w-16" />
            </div>
          </Section>
        </div>
      </PageBody>
    </div>
  );
}
