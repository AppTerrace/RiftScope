import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowLeft,
  CircleCheck,
  Crosshair,
  FileText,
  Play,
  Plus,
  ShieldCheck,
  SquarePen,
  Swords,
  Upload,
} from "lucide-react";
import { useRef, useState, type FormEvent } from "react";
import { Link, useParams } from "react-router-dom";

import { PageBody } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  EmptyState,
  ErrorState,
  Field,
  Input,
  LoadingState,
  Panel,
  PanelBody,
  PanelHeader,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  SeverityBadge,
  StatusDot,
  Switch,
  Table,
  TableSkeleton,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import { EngagementFindingsPanel } from "@/features/findings/EngagementFindingsPanel";
import { ReportsPanel } from "@/features/reports/ReportsPanel";
import { ScansPanel } from "@/features/scans/ScansPanel";
import { TargetVerifyDialog } from "@/features/targets/TargetVerifyDialog";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { absoluteTime } from "@/lib/format";
import {
  CRITICALITY,
  ENGAGEMENT_STATUS,
  TARGET_TYPE,
  VERIFICATION_STATUS,
} from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { Engagement, Target, TargetType } from "@/lib/types";

function fmtBytes(n: number): string {
  return n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(0)} KB` : `${(n / 1048576).toFixed(1)} MB`;
}

export function EngagementDetailPage() {
  const { id = "" } = useParams();
  const { can } = useAuth();
  const canManage = can("engagements:manage");

  const eng = useQuery({
    queryKey: ["engagement", id],
    queryFn: () => api.get<Engagement>(`/engagements/${id}`),
  });

  if (eng.isPending) {
    return (
      <PageBody>
        <LoadingState label="Loading engagement" />
      </PageBody>
    );
  }
  if (eng.isError) {
    return (
      <PageBody>
        <ErrorState
          title="Engagement not found"
          message={(eng.error as ApiError).message}
          onRetry={() => void eng.refetch()}
        />
        <div className="mt-4 text-center">
          <Button asChild variant="secondary" size="sm">
            <Link to="/engagements">Back to engagements</Link>
          </Button>
        </div>
      </PageBody>
    );
  }

  const e = eng.data;
  const st = ENGAGEMENT_STATUS[e.status];

  return (
    <div>
      {/* Header */}
      <div className="border-b border-border bg-surface px-4 pt-4 sm:px-6">
        <Link
          to="/engagements"
          className="inline-flex items-center gap-1.5 text-xs text-fg-muted hover:text-fg"
        >
          <ArrowLeft className="size-3.5" /> Engagements
        </Link>
        <div className="mt-2 flex flex-wrap items-start justify-between gap-4 pb-4">
          <div className="min-w-0">
            <div className="flex items-center gap-2.5">
              <h1 className="text-xl font-semibold tracking-[-0.015em] text-fg">{e.name}</h1>
              <StatusDot tone={st.tone} label={st.label} pulse={e.status === "active" && e.window_open} />
            </div>
            <p className="mt-1 text-sm text-fg-muted">{e.organization_name}</p>
          </div>
          {canManage && (
            <div className="flex items-center gap-2">
              {e.status === "draft" && <ActivateButton engagement={e} />}
              {e.status !== "closed" && <CloseButton engagement={e} />}
            </div>
          )}
        </div>
      </div>

      <PageBody className="grid grid-cols-[minmax(0,1fr)] gap-5 lg:grid-cols-[minmax(0,1fr)_360px] xl:grid-cols-[minmax(0,1fr)_380px]">
        {/* The work: what's in scope, what the scans found, and the runs themselves. */}
        <div className="space-y-5">
          <TargetsPanel engagement={e} />
          {can("findings:read") && <EngagementFindingsPanel engagementId={e.id} />}
          {can("targets:read") && <ScansPanel engagementId={e.id} />}
        </div>

        {/* Side column: deliverables first, then the engagement facts and RoE. */}
        <div className="space-y-5">
          {can("reports:read") && <ReportsPanel engagementId={e.id} />}
          <Panel>
            <PanelHeader eyebrow="Scope" title="Details" />
            <dl className="divide-y divide-border text-sm">
              <Row label="Criticality">
                <SeverityBadge severity={CRITICALITY[e.criticality].severity} />
              </Row>
              <Row label="Window opens">
                <span className="font-mono text-xs text-fg tabular-nums">{absoluteTime(e.window_start)}</span>
              </Row>
              <Row label="Window closes">
                <span className="font-mono text-xs text-fg tabular-nums">{absoluteTime(e.window_end)}</span>
              </Row>
              <Row label="Window state">
                {e.window_open ? (
                  <Badge tone="accent">Open now</Badge>
                ) : new Date(e.window_start) > new Date() ? (
                  <Badge tone="outline">Not yet open</Badge>
                ) : (
                  <Badge tone="outline">Closed</Badge>
                )}
              </Row>
            </dl>
          </Panel>

          <RoePanel engagement={e} />
          <DestructiveAuthPanel engagement={e} />
        </div>
      </PageBody>
    </div>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
      <dt className="text-fg-muted">{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

/* ── Rules of Engagement ─────────────────────────────────────────────────── */

function RoePanel({ engagement: e }: { engagement: Engagement }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const canManage = can("engagements:manage");
  const editable = canManage && e.status !== "closed";
  const fileRef = useRef<HTMLInputElement>(null);
  const [signer, setSigner] = useState(e.roe_signed_by);
  const [signedOn, setSignedOn] = useState(e.roe_signed_on ?? "");

  const invalidate = () => qc.invalidateQueries({ queryKey: ["engagement", e.id] });

  const upload = useMutation({
    mutationFn: (file: File) => api.put(`/engagements/${e.id}/roe`, file),
    onSuccess: () => {
      invalidate();
      toast("RoE uploaded", { tone: "success" });
    },
    onError: (err) => toast("Upload failed", { tone: "error", description: (err as ApiError).message }),
  });
  const saveSigner = useMutation({
    mutationFn: () =>
      api.patch(`/engagements/${e.id}`, { roe_signed_by: signer, roe_signed_on: signedOn || null }),
    onSuccess: () => {
      invalidate();
      toast("Signer details saved", { tone: "success" });
    },
    onError: (err) => toast("Couldn't save", { tone: "error", description: (err as ApiError).message }),
  });

  return (
    <Panel>
      <PanelHeader
        eyebrow="Authorization"
        title="Rules of Engagement"
        actions={
          e.roe_document ? (
            <Badge tone="accent" mono>
              <CircleCheck /> on file
            </Badge>
          ) : (
            <Badge tone="outline" mono>
              required
            </Badge>
          )
        }
      />
      <PanelBody className="space-y-3">
        {e.roe_document ? (
          <a
            href={`/api/documents/${e.roe_document.id}`}
            className="flex items-center gap-2.5 rounded-[var(--radius-md)] border border-border bg-bg-subtle px-3 py-2 hover:border-border-strong"
          >
            <FileText className="size-4 shrink-0 text-fg-muted" />
            <div className="min-w-0 flex-1">
              <div className="truncate text-sm text-fg">{e.roe_document.filename}</div>
              <div className="font-mono text-2xs text-fg-subtle">
                {fmtBytes(e.roe_document.size)} · sha256 {e.roe_document.sha256.slice(0, 12)}…
              </div>
            </div>
          </a>
        ) : (
          <p className="text-sm text-fg-muted">
            Upload the signed Rules of Engagement. An engagement can't be activated without it.
          </p>
        )}

        {editable && (
          <>
            <input
              ref={fileRef}
              type="file"
              accept=".pdf,.png,.jpg,.jpeg,.txt"
              className="hidden"
              onChange={(ev) => {
                const f = ev.target.files?.[0];
                if (f) upload.mutate(f);
              }}
            />
            <Button
              variant="secondary"
              size="sm"
              className="w-full"
              loading={upload.isPending}
              onClick={() => fileRef.current?.click()}
            >
              <Upload /> {e.roe_document ? "Replace document" : "Upload document"}
            </Button>

            <div className="space-y-2 border-t border-border pt-3">
              <Field id="roe-signer" label="Signed by">
                <Input
                  id="roe-signer"
                  placeholder="Name, title"
                  value={signer}
                  onChange={(ev) => setSigner(ev.target.value)}
                />
              </Field>
              <Field id="roe-date" label="Signed on">
                <Input
                  id="roe-date"
                  type="date"
                  value={signedOn}
                  onChange={(ev) => setSignedOn(ev.target.value)}
                />
              </Field>
              <Button
                size="sm"
                variant="secondary"
                className="w-full"
                loading={saveSigner.isPending}
                disabled={signer === e.roe_signed_by && signedOn === (e.roe_signed_on ?? "")}
                onClick={() => saveSigner.mutate()}
              >
                <SquarePen /> Save signer details
              </Button>
            </div>
          </>
        )}
        {!editable && e.roe_signed_by && (
          <p className="text-xs text-fg-muted">
            Signed by <span className="text-fg">{e.roe_signed_by}</span>
            {e.roe_signed_on && ` on ${e.roe_signed_on}`}.
          </p>
        )}
      </PanelBody>
    </Panel>
  );
}

function DestructiveAuthPanel({ engagement: e }: { engagement: Engagement }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const canManage = can("engagements:manage");
  const roeComplete = !!e.roe_document && !!e.roe_signed_by && !!e.roe_signed_on;
  const editable = canManage && e.status !== "closed" && roeComplete;

  const toggle = useMutation({
    mutationFn: (on: boolean) =>
      on
        ? api.post<Engagement>(`/engagements/${e.id}/destructive-authorization`)
        : api.del<Engagement>(`/engagements/${e.id}/destructive-authorization`),
    onSuccess: (_data, on) => {
      qc.invalidateQueries({ queryKey: ["engagement", e.id] });
      qc.invalidateQueries({ queryKey: ["engagements"] });
      toast(on ? "Destructive testing authorized" : "Destructive authorization revoked", {
        tone: on ? "success" : "default",
      });
    },
    onError: (err) => toast("Couldn't update", { tone: "error", description: (err as ApiError).message }),
  });

  return (
    <Panel>
      <PanelHeader
        eyebrow="Authorization"
        title="Destructive testing"
        actions={
          e.allow_destructive ? (
            <Badge tone="danger" mono>
              <Swords /> enabled
            </Badge>
          ) : (
            <Badge tone="outline" mono>
              off
            </Badge>
          )
        }
      />
      <PanelBody className="space-y-3">
        <p className="text-sm text-fg-muted">
          State-changing checks (active injection, brute force, upload abuse) are off by default.
          Enable only when the signed RoE authorizes destructive testing — each scan still opts in
          and a reviewer approves the plan.
        </p>
        {editable ? (
          <div className="flex items-center justify-between gap-3 rounded-[var(--radius-md)] border border-border bg-bg-subtle px-3 py-2.5">
            <span className="text-sm text-fg">Allow destructive scans</span>
            <Switch
              checked={e.allow_destructive}
              onCheckedChange={(on) => toggle.mutate(on)}
              disabled={toggle.isPending}
              aria-label="Allow destructive scans"
              className="data-[state=checked]:border-danger data-[state=checked]:bg-danger"
            />
          </div>
        ) : !roeComplete ? (
          <p className="text-xs text-fg-subtle">Complete the signed Rules of Engagement first.</p>
        ) : !canManage ? (
          <p className="text-xs text-fg-subtle">Only a manager can authorize destructive testing.</p>
        ) : (
          <p className="text-xs text-fg-subtle">A closed engagement can't be changed.</p>
        )}
        {e.allow_destructive && e.destructive_authorized_at && (
          <p className="text-xs text-fg-muted">
            Authorized on <span className="text-fg">{absoluteTime(e.destructive_authorized_at)}</span>.
          </p>
        )}
      </PanelBody>
    </Panel>
  );
}

function ActivateButton({ engagement: e }: { engagement: Engagement }) {
  const qc = useQueryClient();
  const ready = !!e.roe_document && !!e.roe_signed_by && !!e.roe_signed_on;
  const activate = useMutation({
    mutationFn: () => api.post<Engagement>(`/engagements/${e.id}/activate`),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["engagement", e.id] });
      qc.invalidateQueries({ queryKey: ["engagements"] });
      toast("Engagement activated", { tone: "success", description: "Targets can now be acted on once verified and in-window." });
    },
    onError: (err) => toast("Can't activate", { tone: "error", description: (err as ApiError).message }),
  });
  const [open, setOpen] = useState(false);

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <Button variant="primary" onClick={() => setOpen(true)}>
        <Play /> Activate
      </Button>
      <DialogContent
        title="Activate engagement?"
        description="Testing is only ever possible inside an active engagement's window, and only for verified targets."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              size="sm"
              variant="primary"
              disabled={!ready}
              loading={activate.isPending}
              onClick={() => {
                activate.mutate();
                setOpen(false);
              }}
            >
              Activate
            </Button>
          </>
        }
      >
        <ul className="space-y-1.5 text-sm">
          <Precondition met={!!e.roe_document} label="Signed RoE uploaded" />
          <Precondition met={!!e.roe_signed_by} label="Signer recorded" />
          <Precondition met={!!e.roe_signed_on} label="Signing date recorded" />
        </ul>
        {!ready && (
          <p className="mt-3 text-xs text-fg-muted">Complete the Rules of Engagement first.</p>
        )}
      </DialogContent>
    </Dialog>
  );
}

function Precondition({ met, label }: { met: boolean; label: string }) {
  return (
    <li className="flex items-center gap-2">
      <span
        className={met ? "grid size-4 place-items-center rounded-full bg-accent text-accent-fg" : "size-4 rounded-full border border-dashed border-border-strong"}
      >
        {met && <CircleCheck className="size-3" />}
      </span>
      <span className={met ? "text-fg" : "text-fg-muted"}>{label}</span>
    </li>
  );
}

function CloseButton({ engagement: e }: { engagement: Engagement }) {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const close = useMutation({
    mutationFn: () => api.post<Engagement>(`/engagements/${e.id}/close`),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["engagement", e.id] });
      qc.invalidateQueries({ queryKey: ["engagements"] });
      toast("Engagement closed", { tone: "success" });
    },
  });
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <Button onClick={() => setOpen(true)}>Close</Button>
      <DialogContent
        title="Close engagement?"
        description="No further testing will be possible. This can't be reopened."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button
              size="sm"
              variant="danger"
              loading={close.isPending}
              onClick={() => {
                close.mutate();
                setOpen(false);
              }}
            >
              Close engagement
            </Button>
          </>
        }
      >
        <p className="text-sm text-fg-muted">All targets drop out of scope immediately.</p>
      </DialogContent>
    </Dialog>
  );
}

/* ── Targets ─────────────────────────────────────────────────────────────── */

function TargetsPanel({ engagement: e }: { engagement: Engagement }) {
  const { can } = useAuth();
  const canManage = can("targets:manage");
  const [selected, setSelected] = useState<Target | null>(null);

  const targets = useQuery({
    queryKey: ["engagement-targets", e.id],
    queryFn: () => api.get<Target[]>(`/engagements/${e.id}/targets`),
  });

  // Keep the open dialog's target fresh after mutations.
  const current = selected && targets.data?.find((t) => t.id === selected.id);

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Assets"
        title="Targets"
        actions={
          canManage && e.status !== "closed" ? (
            <AddTargetDialog engagement={e} />
          ) : undefined
        }
      />
      {targets.isPending ? (
        <TableSkeleton rows={3} cols={4} />
      ) : targets.isError ? (
        <ErrorState message={(targets.error as Error).message} onRetry={() => void targets.refetch()} />
      ) : targets.data && targets.data.length > 0 ? (
        <Table className="@max-2xl:[&_tr>*:nth-child(2)]:hidden @max-xl:[&_tr>*:nth-child(4)]:hidden @max-lg:[&_tr>*:nth-child(3)]:hidden" framed={false}>
          <Thead>
            <Tr>
              <Th>Target</Th>
              <Th>Type</Th>
              <Th>Verification</Th>
              <Th>Status</Th>
              <Th className="text-right">Gate</Th>
            </Tr>
          </Thead>
          <Tbody>
            {targets.data.map((t) => {
              const vs = VERIFICATION_STATUS[t.verification_status];
              return (
                <Tr key={t.id} className="cursor-pointer" onClick={() => setSelected(t)}>
                  <Td>
                    <div className="font-mono text-xs text-fg">{t.hostname}</div>
                    {t.label && <div className="text-xs text-fg-subtle">{t.label}</div>}
                  </Td>
                  <Td className="text-fg-muted">{TARGET_TYPE[t.type]}</Td>
                  <Td>
                    <StatusDot tone={vs.tone} label={vs.label} />
                  </Td>
                  <Td>
                    <Badge tone={t.status === "ready" ? "accent" : "outline"} mono>
                      {t.status}
                    </Badge>
                  </Td>
                  <Td className="text-right">
                    {t.status === "ready" && t.verification_status === "verified" && e.window_open ? (
                      <Badge tone="accent">
                        <ShieldCheck /> actionable
                      </Badge>
                    ) : (
                      <Badge tone="outline">locked</Badge>
                    )}
                  </Td>
                </Tr>
              );
            })}
          </Tbody>
        </Table>
      ) : (
        <EmptyState
          icon={Crosshair}
          title="No targets yet"
          description="Register an asset, then prove you're authorized to test it."
          action={canManage && e.status !== "closed" ? <AddTargetDialog engagement={e} /> : undefined}
        />
      )}
      {current && (
        <TargetVerifyDialog
          target={current}
          open={!!selected}
          onOpenChange={(o) => !o && setSelected(null)}
        />
      )}
    </Panel>
  );
}

function AddTargetDialog({ engagement: e }: { engagement: Engagement }) {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({ type: "web_app" as TargetType, label: "", base_url: "" });
  const create = useMutation({
    mutationFn: () => api.post<Target>(`/engagements/${e.id}/targets`, form),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["engagement-targets", e.id] });
      setOpen(false);
      setForm({ type: "web_app", label: "", base_url: "" });
      toast("Target registered", { tone: "success", description: "Verify ownership before marking it ready." });
    },
  });

  function onSubmit(ev: FormEvent) {
    ev.preventDefault();
    create.mutate();
  }

  return (
    <Dialog open={open} onOpenChange={(o) => { setOpen(o); if (!o) create.reset(); }}>
      <Button variant="primary" size="sm" onClick={() => setOpen(true)}>
        <Plus /> Add target
      </Button>
      <DialogContent
        title="Add target"
        description="Register an asset in scope. It starts unverified — nothing can act on it until you prove ownership."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button type="submit" form="add-target" size="sm" variant="primary" loading={create.isPending}>
              Add target
            </Button>
          </>
        }
      >
        <form id="add-target" className="space-y-4" onSubmit={onSubmit}>
          <Field id="t-type" label="Type">
            <Select value={form.type} onValueChange={(v) => setForm({ ...form, type: v as TargetType })}>
              <SelectTrigger id="t-type">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {(Object.keys(TARGET_TYPE) as TargetType[]).map((t) => (
                  <SelectItem key={t} value={t}>
                    {TARGET_TYPE[t]}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>
          <Field id="t-url" label="Base URL" hint="https:// origin. Query strings and fragments are dropped.">
            <Input
              id="t-url"
              required
              className="font-mono"
              placeholder="https://api.example.com"
              value={form.base_url}
              onChange={(ev) => setForm({ ...form, base_url: ev.target.value })}
            />
          </Field>
          <Field id="t-label" label="Label" aside={<span className="text-xs text-fg-subtle">Optional</span>}>
            <Input
              id="t-label"
              placeholder="Customer API"
              value={form.label}
              onChange={(ev) => setForm({ ...form, label: ev.target.value })}
            />
          </Field>
          {create.isError && (
            <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
              {(create.error as ApiError).message}
            </p>
          )}
        </form>
      </DialogContent>
    </Dialog>
  );
}
