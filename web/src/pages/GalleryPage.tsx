import { Download, Search } from "lucide-react";
import type { ReactNode } from "react";

import { PageHeader } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  CardTitle,
  Dialog,
  DialogClose,
  DialogContent,
  DialogTrigger,
  EmptyState,
  ErrorState,
  Input,
  Label,
  LoadingState,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  SeverityBadge,
  Switch,
  Table,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import type { Severity } from "@/components/ui";

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="space-y-3">
      <h2 className="text-xs font-medium tracking-wide text-fg-subtle uppercase">{title}</h2>
      <Card>
        <CardBody className="flex flex-wrap items-center gap-3">{children}</CardBody>
      </Card>
    </section>
  );
}

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
const SWATCHES = [
  ["bg", "Background"],
  ["surface", "Surface"],
  ["surface-active", "Active"],
  ["border", "Border"],
  ["accent", "Accent"],
  ["fg", "Foreground"],
  ["fg-muted", "Muted"],
  ["ok", "OK"],
  ["warn", "Warn"],
  ["danger", "Danger"],
] as const;

export function GalleryPage() {
  return (
    <div>
      <PageHeader
        title="Design system"
        description="Tokens and base components. Everything else in RiftScope is built from these."
      />
      <div className="max-w-4xl space-y-8 p-6">
        <Section title="Color tokens">
          <div className="grid w-full grid-cols-2 gap-2 sm:grid-cols-5">
            {SWATCHES.map(([token, label]) => (
              <div key={token} className="flex items-center gap-2">
                <span
                  className="size-7 shrink-0 rounded-[var(--radius-md)] border border-border"
                  style={{ background: `var(--${token})` }}
                />
                <span className="text-xs text-fg-muted">{label}</span>
              </div>
            ))}
          </div>
        </Section>

        <Section title="Type scale">
          <div className="w-full space-y-1">
            <p className="text-2xl font-semibold text-fg">Heading 2xl · tabular 1234567890</p>
            <p className="text-xl font-semibold text-fg">Heading xl</p>
            <p className="text-lg font-medium text-fg">Heading lg</p>
            <p className="text-base text-fg">Body base — the default reading size.</p>
            <p className="text-sm text-fg-muted">Small — secondary text.</p>
            <p className="text-xs text-fg-subtle">Extra small — metadata, labels.</p>
          </div>
        </Section>

        <Section title="Buttons">
          <Button>Primary</Button>
          <Button variant="secondary">Secondary</Button>
          <Button variant="ghost">Ghost</Button>
          <Button variant="danger">Danger</Button>
          <Button size="sm">
            <Download className="size-4" />
            Small
          </Button>
          <Button disabled>Disabled</Button>
        </Section>

        <Section title="Badges & severity">
          <Badge>Neutral</Badge>
          <Badge tone="accent">Accent</Badge>
          <Badge tone="ok">Verified</Badge>
          <Badge tone="warn">Pending</Badge>
          <Badge tone="danger">Blocked</Badge>
          <span className="mx-2 h-5 w-px bg-border" />
          {SEVERITIES.map((s) => (
            <SeverityBadge key={s} severity={s} />
          ))}
        </Section>

        <Section title="Form controls">
          <div className="grid w-full gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="g-input">Text input</Label>
              <div className="relative">
                <Search className="absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-fg-subtle" />
                <Input id="g-input" className="pl-8" placeholder="Search targets…" />
              </div>
            </div>
            <div className="space-y-1.5">
              <Label>Select</Label>
              <Select defaultValue="lead">
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="admin">Admin</SelectItem>
                  <SelectItem value="lead">Lead</SelectItem>
                  <SelectItem value="tester">Tester</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex items-center gap-2">
              <Switch defaultChecked id="g-switch" />
              <Label htmlFor="g-switch">Non-destructive only</Label>
            </div>
          </div>
        </Section>

        <Section title="Dialog">
          <Dialog>
            <DialogTrigger asChild>
              <Button variant="secondary">Open dialog</Button>
            </DialogTrigger>
            <DialogContent title="Confirm action" description="Dialogs are built on Radix.">
              <p className="text-sm text-fg-muted">
                All overlays trap focus, close on escape, and restore focus on dismiss.
              </p>
              <div className="mt-4 flex justify-end gap-2">
                <DialogClose asChild>
                  <Button variant="secondary" size="sm">
                    Cancel
                  </Button>
                </DialogClose>
                <DialogClose asChild>
                  <Button size="sm">Confirm</Button>
                </DialogClose>
              </div>
            </DialogContent>
          </Dialog>
        </Section>

        <section className="space-y-3">
          <h2 className="text-xs font-medium tracking-wide text-fg-subtle uppercase">Data table</h2>
          <Table>
            <Thead>
              <Tr>
                <Th>Target</Th>
                <Th>Severity</Th>
                <Th>Status</Th>
              </Tr>
            </Thead>
            <Tbody>
              <Tr>
                <Td className="font-mono text-xs">api.example.com</Td>
                <Td>
                  <SeverityBadge severity="high" />
                </Td>
                <Td>
                  <Badge tone="ok">Verified</Badge>
                </Td>
              </Tr>
              <Tr>
                <Td className="font-mono text-xs">app.example.com</Td>
                <Td>
                  <SeverityBadge severity="medium" />
                </Td>
                <Td>
                  <Badge tone="warn">Pending</Badge>
                </Td>
              </Tr>
            </Tbody>
          </Table>
        </section>

        <section className="space-y-3">
          <h2 className="text-xs font-medium tracking-wide text-fg-subtle uppercase">
            Loading / empty / error states
          </h2>
          <div className="grid gap-3 lg:grid-cols-3">
            <Card>
              <CardHeader>
                <CardTitle>Loading</CardTitle>
              </CardHeader>
              <LoadingState />
            </Card>
            <Card>
              <CardHeader>
                <CardTitle>Empty</CardTitle>
              </CardHeader>
              <EmptyState title="No findings" description="Nothing to show yet." />
            </Card>
            <Card>
              <CardHeader>
                <CardTitle>Error</CardTitle>
              </CardHeader>
              <ErrorState message="Could not load data." onRetry={() => {}} />
            </Card>
          </div>
        </section>
      </div>
    </div>
  );
}
