import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CircleCheck, FileText, Swords } from "lucide-react";
import { useEffect, useState } from "react";

import { PageBody } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  Checkbox,
  Dialog,
  DialogClose,
  DialogContent,
  InfoTip,
  Panel,
  PanelBody,
  PanelHeader,
  Segmented,
  Switch,
} from "@/components/ui";
import { AI_LEVELS, aiLevelLabel, aiLevelsUpTo, modelAnswers } from "@/features/ai/levels";
import { useAuth } from "@/features/auth/useAuth";
import { EditionLock } from "@/features/licensing/EditionLock";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { api, ApiError } from "@/lib/api";
import { dayDate, dayTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { ComplianceFramework, InstalledStandards, Project } from "@/lib/types";
import type { AiLevel, AiStatus } from "@/lib/types_ext";
import { permits, techniqueOf, type Technique } from "./authorization";
import { AmendProvider, useAmend } from "./amend";
import { AmendDialog, AuthorizationPanel } from "./AuthorizationPanel";
import { ProjectAccessPanel } from "./ProjectAccessPanel";
import { invalidateProject } from "./queries";
import { inWords, NETWORK_GRANT, NETWORK_GRANTS, roeMissingWords, roeParts, type NetworkGrant } from "./readiness";
import { RoeForm } from "./RoeForm";
import { TrackerPanel } from "./TrackerPanel";

function useFrameworks() {
  return useQuery({
    queryKey: ["compliance-frameworks"],
    queryFn: () => api.get<ComplianceFramework[]>("/system/compliance-frameworks"),
    staleTime: Infinity,
  });
}

/** How the project is set up: its Rules of Engagement, what a scan may do,
 *  what it keeps, what its findings are mapped to, where they are sent. A Lead
 *  or Admin changes it; everyone else reads a summary. `record`: grants the
 *  Overview asked to record, confirmed here first. */
export function ProjectSettingsTab({
  project: e,
  record,
  onRecordDone,
}: {
  project: Project;
  record: NetworkGrant[];
  onRecordDone: () => void;
}) {
  const { can } = useAuth();
  const editable = can("projects:manage") && e.status !== "closed";
  // The amendment of the authorization, open with these techniques ticked.
  const [amending, setAmending] = useState<Technique[] | null>(null);
  // An active project's authorization is on record: it is read here and
  // changed by amendment. A draft's is still the form it is made from.
  const inForce = e.status !== "draft" ? (e.authorization ?? null) : null;
  if (!editable) {
    return (
      <PageBody className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 lg:grid-cols-2">
        <div className="space-y-5">
          {inForce && <AuthorizationPanel project={e} record={inForce} />}
          <SettingsSummary project={e} />
        </div>
        <TrackerPanel projectId={e.id} />
      </PageBody>
    );
  }
  return (
    <AmendProvider value={setAmending}>
      <PageBody className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 lg:grid-cols-2">
        <div className="space-y-5">
          {inForce ? (
            <AuthorizationPanel project={e} record={inForce} onAmend={() => setAmending([])} />
          ) : (
            <RoePanel project={e} />
          )}
          <DestructiveAuthPanel project={e} />
          <NetworkAuthPanel project={e} record={record} onRecordDone={onRecordDone} />
          <AttackDepthPanel project={e} />
          <EvidencePanel project={e} />
        </div>
        <div className="space-y-5">
          <ProjectAccessPanel project={e} />
          <CompliancePanel project={e} />
          <AiLevelPanel project={e} />
          <TrackerPanel projectId={e.id} />
        </div>
      </PageBody>
      {inForce && (
        <AmendDialog
          project={e}
          record={inForce}
          permit={amending ?? []}
          open={amending !== null}
          onOpenChange={(o) => !o && setAmending(null)}
        />
      )}
    </AmendProvider>
  );
}

/* ── For whoever cannot change them ──────────────────────────────────────── */

function SummaryRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5 px-3.5 py-2.5">
      <dt className="text-fg-muted">{label}</dt>
      <dd className="min-w-0 text-right text-fg">{children}</dd>
    </div>
  );
}

const allowed = (on: boolean) => (on ? "Allowed" : "Not allowed");

/** The settings as they stand, in words: nothing to switch. */
function SettingsSummary({ project: e }: { project: Project }) {
  const catalog = useFrameworks();
  const frameworks = (catalog.data ?? []).filter((f) => e.compliance_frameworks.includes(f.key)).map((f) => f.short);
  const missing = roeParts(e);
  return (
    <Panel aria-label="Settings">
      <PanelHeader title="Settings" actions={<Badge tone="outline">Read only</Badge>} />
      <dl className="divide-y divide-border text-sm">
        <SummaryRow label="Who can open it">
          {e.restricted ? "Its members and administrators" : "Everyone on the team who can see this client"}
        </SummaryRow>
        {!(e.status !== "draft" && e.authorization) && (
        <SummaryRow label="Rules of Engagement">
          {e.roe_document ? (
            <a
              href={`/api/documents/${e.roe_document.id}`}
              className="inline-flex max-w-full min-w-0 items-center gap-1.5 underline-offset-2 hover:underline"
            >
              <FileText className="size-3.5 shrink-0 text-fg-muted" />
              <span className="truncate">{e.roe_document.filename}</span>
            </a>
          ) : (
            "Not uploaded"
          )}
          {e.roe_signed_by && (
            <span className="block text-xs text-fg-muted">
              Signed by {e.roe_signed_by}
              {e.roe_signed_on && ` on ${dayDate(e.roe_signed_on)}`}
            </span>
          )}
          {missing.length > 0 && e.roe_document && (
            <span className="block text-xs text-[var(--sev-medium)]">Missing: {roeMissingWords(e)}</span>
          )}
        </SummaryRow>
        )}
        <SummaryRow label="Destructive testing">
          {e.allow_destructive ? `Authorized ${dayTime(e.destructive_authorized_at)}` : "Off"}
        </SummaryRow>
        {NETWORK_GRANTS.map((g) => (
          <SummaryRow key={g} label={NETWORK_GRANT[g].short}>
            {allowed(e[g])}
          </SummaryRow>
        ))}
        <SummaryRow label="Screenshots">{e.keep_screenshots ? "Kept" : "Not kept"}</SummaryRow>
        <SummaryRow label="Compliance frameworks">
          {frameworks.length ? frameworks.join(" · ") : `${e.compliance_frameworks.length}`}
        </SummaryRow>
        <SummaryRow label="OWASP Top 10">{e.owasp_top10 ?? "2021"}</SummaryRow>
      </dl>
      <p className="border-t border-border px-3.5 py-2 text-xs text-fg-subtle">
        {e.status === "closed" ? "A closed project can't be changed." : "A Lead or Admin changes these."}
      </p>
    </Panel>
  );
}

/* ── For a Lead or Admin ─────────────────────────────────────────────────── */

/** The signed Rules of Engagement: the document, who signed it and when. */
function RoePanel({ project: e }: { project: Project }) {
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
      <PanelBody>
        <RoeForm project={e} layout="stack" />
      </PanelBody>
    </Panel>
  );
}

/** Under a switch the authorization on record does not cover. */
function NotCovered() {
  return (
    <p className="text-xs text-fg-muted">
      Not in the authorization on record: switching it on opens an amendment.
    </p>
  );
}

function DestructiveAuthPanel({ project: e }: { project: Project }) {
  const qc = useQueryClient();
  const missing = roeParts(e);
  // Granting needs the edition and the whole signed RoE; revoking needs neither.
  const ent = useEntitlements();
  const locked = !!ent.needs("scan.destructive");
  const canGrant = missing.length === 0 && !locked;
  const editable = e.allow_destructive || canGrant;
  // On an active project the signed document has to permit it first.
  const amend = useAmend();
  const covered = permits(e, "allow_destructive");

  const toggle = useMutation({
    mutationFn: (on: boolean) =>
      on
        ? api.post<Project>(`/projects/${e.id}/destructive-authorization`)
        : api.del<Project>(`/projects/${e.id}/destructive-authorization`),
    onSuccess: (_data, on) => {
      void qc.invalidateQueries({ queryKey: ["project", e.id] });
      void qc.invalidateQueries({ queryKey: ["projects"] });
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
        info="Off by default. Turn on only when the signed RoE authorizes it; each scan still opts in, and a reviewer approves its plan."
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
      <PanelBody className="space-y-2">
        {editable && (
          <div className="flex items-center justify-between gap-3 rounded-[var(--radius-md)] border border-border px-3 py-2">
            <span className="min-w-0">
              <span className="block text-sm text-fg">Allow destructive scans</span>
              <span className="block text-xs text-fg-subtle">
                Injection, default passwords, file uploads, intrusive templates, API access tests
              </span>
            </span>
            <Switch
              checked={e.allow_destructive}
              onCheckedChange={(on) => (on && !covered ? amend(["destructive"]) : toggle.mutate(on))}
              disabled={toggle.isPending || (!canGrant && !e.allow_destructive)}
              aria-label="Allow destructive scans"
              className="data-[state=checked]:border-danger data-[state=checked]:bg-danger"
            />
          </div>
        )}
        {!e.allow_destructive && (
          <>
            {locked && <EditionLock feature="scan.destructive" />}
            {missing.length > 0 && (
              <p className="text-xs text-fg-muted">Missing from the Rules of Engagement: {roeMissingWords(e)}.</p>
            )}
            {!covered && <NotCovered />}
          </>
        )}
        {e.allow_destructive && e.destructive_authorized_at && (
          <p className="text-xs text-fg-muted">
            Authorized on <span className="text-fg">{dayTime(e.destructive_authorized_at)}</span>.
          </p>
        )}
      </PanelBody>
    </Panel>
  );
}

/** What the Rules of Engagement authorize on the network: addresses inside a
 *  private network, and a port scan of the targets' hosts. Switching one on
 *  records what the signed RoE allows, so it asks first; off is at once. */
function NetworkAuthPanel({
  project: e,
  record,
  onRecordDone,
}: {
  project: Project;
  record: NetworkGrant[];
  onRecordDone: () => void;
}) {
  const qc = useQueryClient();
  // A switch turned on, waiting for its confirmation.
  const [asked, setAsked] = useState<NetworkGrant[]>([]);
  // The Overview's "Record in Settings…" opens the confirmation for what is
  // still off; what the authorization on record does not permit opens its
  // amendment instead.
  const amend = useAmend();
  const fromOverview = record.filter((g) => !e[g]);
  const beyond = fromOverview.filter((g) => !permits(e, g));
  const recording = asked.length > 0 ? asked : fromOverview.filter((g) => permits(e, g));
  const beyondKey = beyond.join(",");
  useEffect(() => {
    if (!beyondKey) return;
    amend(beyondKey.split(",").map((g) => techniqueOf(g as NetworkGrant)));
    onRecordDone();
    // Once for each ask of the Overview's.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [beyondKey]);

  const switchOff = useMutation({
    mutationFn: (grant: NetworkGrant) => api.patch<Project>(`/projects/${e.id}`, { [grant]: false }),
    onSuccess: (_data, grant) => {
      // Whether a target passes the gate, and what a scan may ask, depend on these.
      invalidateProject(qc, e.id);
      toast(NETWORK_GRANT[grant].off);
    },
    onError: (err) => toast("Couldn't update", { tone: "error", description: (err as ApiError).message }),
  });

  return (
    <Panel>
      <PanelHeader
        eyebrow="Authorization"
        title="Network"
        info="Off by default. Record only what the signed RoE authorizes: the RoE, not a setting, is what allows it."
      />
      <PanelBody className="space-y-2">
        <ul className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
          {NETWORK_GRANTS.map((grant) => (
            <li key={grant} className="flex items-center justify-between gap-3 px-3 py-2">
              <span className="min-w-0">
                <span className="block text-sm text-fg">{NETWORK_GRANT[grant].label}</span>
                <span className="block text-xs text-fg-subtle">{NETWORK_GRANT[grant].hint}</span>
              </span>
              <Switch
                checked={e[grant]}
                onCheckedChange={(on) =>
                  on ? (permits(e, grant) ? setAsked([grant]) : amend([techniqueOf(grant)])) : switchOff.mutate(grant)
                }
                disabled={switchOff.isPending}
                aria-label={NETWORK_GRANT[grant].label}
              />
            </li>
          ))}
        </ul>
      </PanelBody>
      <RecordGrantsDialog
        project={e}
        grants={recording}
        open={recording.length > 0}
        onOpenChange={(o) => {
          if (o) return;
          setAsked([]);
          if (fromOverview.length > 0 || record.length > 0) onRecordDone();
        }}
      />
    </Panel>
  );
}

/** "Does the signed RoE allow this?": recording a network grant, confirmed. */
function RecordGrantsDialog({
  project,
  grants,
  open,
  onOpenChange,
}: {
  project: Project;
  grants: NetworkGrant[];
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      {open && <RecordGrants project={project} grants={grants} onDone={() => onOpenChange(false)} />}
    </Dialog>
  );
}

function RecordGrants({ project: e, grants, onDone }: { project: Project; grants: NetworkGrant[]; onDone: () => void }) {
  const qc = useQueryClient();
  const [chosen, setChosen] = useState<Set<NetworkGrant>>(new Set(grants));
  const picked = grants.filter((g) => chosen.has(g));
  const save = useMutation({
    mutationFn: () => api.patch<Project>(`/projects/${e.id}`, Object.fromEntries(picked.map((g) => [g, true]))),
    onSuccess: () => {
      invalidateProject(qc, e.id);
      onDone();
      toast(
        picked.length === 1
          ? NETWORK_GRANT[picked[0]!].on
          : `${inWords(picked.map((g) => NETWORK_GRANT[g].short.toLowerCase()))} allowed`.replace(/^./, (c) => c.toUpperCase()),
        { tone: "success" },
      );
    },
    onError: (err) => toast("Couldn't update", { tone: "error", description: (err as ApiError).message }),
  });
  const one = grants.length === 1 ? grants[0]! : null;
  return (
    <DialogContent
      title={one ? `Record that the RoE allows ${NETWORK_GRANT[one].short.toLowerCase()}?` : "Record what the RoE allows?"}
      description="Record only what the signed Rules of Engagement authorize. The RoE, not this setting, is what allows it."
      footer={
        <>
          <DialogClose asChild>
            <Button size="sm">Cancel</Button>
          </DialogClose>
          <Button
            size="sm"
            variant="primary"
            disabled={picked.length === 0}
            loading={save.isPending}
            onClick={() => save.mutate()}
          >
            Record
          </Button>
        </>
      }
    >
      {one ? (
        <p className="text-sm text-fg-muted">
          <span className="text-fg">{NETWORK_GRANT[one].short}</span>: {NETWORK_GRANT[one].hint}
        </p>
      ) : (
        <ul className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
          {grants.map((g) => (
            <li key={g}>
              <label htmlFor={`record-${g}`} className="flex cursor-pointer items-start gap-2.5 px-3 py-2">
                <Checkbox
                  id={`record-${g}`}
                  className="mt-0.5"
                  checked={chosen.has(g)}
                  onCheckedChange={(on) =>
                    setChosen((cur) => {
                      const next = new Set(cur);
                      if (on === true) next.add(g);
                      else next.delete(g);
                      return next;
                    })
                  }
                />
                <span className="min-w-0">
                  <span className="block text-sm text-fg">{NETWORK_GRANT[g].short}</span>
                  <span className="block text-xs text-fg-subtle">{NETWORK_GRANT[g].hint}</span>
                </span>
              </label>
            </li>
          ))}
        </ul>
      )}
    </DialogContent>
  );
}

/** Whether a finding the scan's browser witnessed keeps a picture of the page.
 *  Off until switched on: a picture cannot be masked the way text is, and a
 *  page may show personal data. */
function EvidencePanel({ project: e }: { project: Project }) {
  const qc = useQueryClient();
  const label = "Keep screenshots";

  const toggle = useMutation({
    mutationFn: (on: boolean) => api.patch<Project>(`/projects/${e.id}`, { keep_screenshots: on }),
    onSuccess: (_data, on) => {
      invalidateProject(qc, e.id);
      toast(on ? "Screenshots are kept from the next scan" : "Screenshots are no longer kept", {
        tone: on ? "success" : "default",
      });
    },
    onError: (err) => toast("Couldn't update", { tone: "error", description: (err as ApiError).message }),
  });

  return (
    <Panel>
      <PanelHeader eyebrow="Evidence" title="Screenshots" />
      <PanelBody>
        <div className="flex items-center justify-between gap-3 rounded-[var(--radius-md)] border border-border px-3 py-2">
          <span className="min-w-0">
            <span className="flex items-center gap-1.5 text-sm text-fg">
              {label}
              <InfoTip label={`About ${label}`}>
                A picture of the page where a finding is seen. Passwords and the session are blanked; names and
                addresses on the page are not.
              </InfoTip>
            </span>
            <span className="block text-xs text-fg-subtle">Names and addresses on the page are not blanked.</span>
          </span>
          <Switch
            checked={e.keep_screenshots}
            onCheckedChange={(on) => toggle.mutate(on)}
            disabled={toggle.isPending}
            aria-label={label}
          />
        </div>
      </PanelBody>
    </Panel>
  );
}

const DEPTH: {
  field: "allow_proof" | "filters_in_scope";
  label: string;
  aside: string;
  tip: string;
  on: string;
  off: string;
}[] = [
  {
    field: "allow_proof",
    label: "Proof of impact",
    aside: "Reads the database's version where SQL injection is proven.",
    tip: "Where a scan with both keys proves SQL injection, it reads one harmless fact through the same condition to show what the weakness lets through: the database's own name for its version, its first 32 characters, for at most two findings a scan. No table is named and no row is read. Switch it on only where the Rules of Engagement allow reading from the database.",
    on: "Proof of impact is read from the next destructive scan",
    off: "Proof of impact is no longer read",
  },
  {
    field: "filters_in_scope",
    label: "Filters in scope",
    aside: "Tries other spellings of a value a filter refused.",
    tip: "Where something in front of the application (a web application firewall) refuses a value, a scan with both keys writes the same value up to six other ways: keywords in mixed case, tabs or line breaks for spaces, encoded once more. The scan's User-Agent, rate and request log do not change. That a filter can be passed is reported as a finding of its own. Off, a refused place is noted as not tested. Switch it on only where the Rules of Engagement put the filter in scope.",
    on: "Filters are in scope from the next destructive scan",
    off: "Filters are out of scope again",
  },
];

/** Two things a project's Rules of Engagement may allow beside what a scan
 *  with both keys already does. Each is off until a person switches it on. */
function AttackDepthPanel({ project: e }: { project: Project }) {
  const qc = useQueryClient();
  const toggle = useMutation({
    mutationFn: ({ field, on }: { field: (typeof DEPTH)[number]["field"]; on: boolean }) =>
      api.patch<Project>(`/projects/${e.id}`, { [field]: on }),
    onSuccess: (_data, { field, on }) => {
      invalidateProject(qc, e.id);
      const said = DEPTH.find((d) => d.field === field)!;
      toast(on ? said.on : said.off, { tone: on ? "success" : "default" });
    },
    onError: (err) => toast("Couldn't update", { tone: "error", description: (err as ApiError).message }),
  });
  const amend = useAmend();
  return (
    <Panel aria-label="Depth of testing">
      <PanelHeader
        eyebrow="Rules of Engagement"
        title="Depth of testing"
        info="What a destructive scan may do beyond proving a weakness is there. Both need the project's destructive authorization and a scan that asks for it; neither does anything by itself."
      />
      <PanelBody className="space-y-2">
        {DEPTH.map((d) => (
          <div
            key={d.field}
            className="flex items-center justify-between gap-3 rounded-[var(--radius-md)] border border-border px-3 py-2"
          >
            <span className="min-w-0">
              <span className="flex items-center gap-1.5 text-sm text-fg">
                {d.label}
                <InfoTip label={`About ${d.label}`}>{d.tip}</InfoTip>
              </span>
              <span className="block text-xs text-fg-subtle">{d.aside}</span>
            </span>
            <Switch
              checked={!!e[d.field]}
              onCheckedChange={(on) =>
                on && !permits(e, d.field) ? amend([techniqueOf(d.field)]) : toggle.mutate({ field: d.field, on })
              }
              disabled={toggle.isPending}
              aria-label={d.label}
            />
          </div>
        ))}
      </PanelBody>
    </Panel>
  );
}

const FOLLOW = "follow";

/** How much of the AI agents' work a model does for this project: the
 *  installation's level, or a lower one of its own. Shown only where a model
 *  answers and the installation lets it do something: without one there is
 *  nothing to choose. */
function AiLevelPanel({ project: e }: { project: Project }) {
  const qc = useQueryClient();
  const { can } = useAuth();
  const status = useQuery({
    queryKey: ["ai-status"],
    queryFn: () => api.get<AiStatus>("/ai"),
    enabled: can("ai:propose"),
  });
  const set = useMutation({
    mutationFn: (level: AiLevel | null) => api.putJson<Project>(`/projects/${e.id}/ai-level`, { level }),
    onSuccess: (_data, level) => {
      invalidateProject(qc, e.id);
      toast(level ? `AI level for this project: ${aiLevelLabel(level)}` : "This project follows the installation's AI level", {
        tone: "success",
      });
    },
    onError: (err) => toast("Couldn't update", { tone: "error", description: (err as ApiError).message }),
  });

  const st = status.data;
  const most = st?.level;
  if (!st || !most || most === "none" || !modelAnswers(st.mode)) return null;
  const own = e.ai_level ?? null;
  // A level saved while the installation allowed more reads as the installation's.
  const allowed = aiLevelsUpTo(most);
  const value = own && allowed.some((l) => l.value === own) ? own : FOLLOW;
  const inForce = AI_LEVELS.find((l) => l.value === (value === FOLLOW ? most : value));

  return (
    <Panel aria-label="How much AI">
      <PanelHeader
        eyebrow="AI"
        title="How much AI"
        info={
          <>
            How much of the AI agents&apos; work a model does for this project. The installation&apos;s level (
            {aiLevelLabel(most)}) is the most a project can have. A lower one here costs less: the agents it leaves
            out answer in their built-in form, which asks no model.
          </>
        }
      />
      <PanelBody className="space-y-2">
        <Segmented
          label="AI level for this project"
          value={value}
          onChange={(v) => set.mutate(v === FOLLOW ? null : (v as AiLevel))}
          options={[
            { value: FOLLOW, label: `Installation's (${aiLevelLabel(most)})` },
            ...allowed.map((l) => ({ value: l.value as string, label: l.label })),
          ]}
        />
        {inForce && (
          <p className="text-xs text-fg-subtle">
            {inForce.label}: {inForce.aside}
          </p>
        )}
        <ModelRequestsSwitch project={e} full={inForce?.value === "full"} />
        <DesignToModelSwitch project={e} />
      </PanelBody>
    </Panel>
  );
}

/** Whether a model may write requests for this project's targets: off until
 *  a person switches it on, and nothing by itself — a round has to ask for
 *  it, and a person approves that round. */
function ModelRequestsSwitch({ project: e, full }: { project: Project; full: boolean }) {
  const qc = useQueryClient();
  const toggle = useMutation({
    mutationFn: (on: boolean) => api.patch<Project>(`/projects/${e.id}`, { allow_model_requests: on }),
    onSuccess: (_data, on) => {
      invalidateProject(qc, e.id);
      toast(on ? "A round of a pentest may now ask a model to write requests" : "No model writes requests for this project", {
        tone: on ? "success" : "default",
      });
    },
    onError: (err) => toast("Couldn't update", { tone: "error", description: (err as ApiError).message }),
  });
  const label = "A model may write requests";
  const amend = useAmend();
  return (
    <div className="flex items-center justify-between gap-3 rounded-[var(--radius-md)] border border-border px-3 py-2">
      <span className="min-w-0">
        <span className="flex items-center gap-1.5 text-sm text-fg">
          {label}
          <InfoTip label={`About ${label}`}>
            <p>
              In a round of a pentest that asks for it, a model is shown the places the rounds found and writes
              requests for them: a place, a value and what would prove something.
            </p>
            <p>
              The engine checks each against its rules and sends it through the scan like any other request: this
              target only, the excluded paths, the rate, the request budget. Code decides what an answer showed; a
              model&apos;s word is never a finding. Every step is kept.
            </p>
            <p>
              Without the destructive authorization it may only look and compare accounts. With it, it writes values
              and requests by POST, PUT and PATCH. Never DELETE, never another host.
            </p>
            <p>Switch it on only where the Rules of Engagement allow it.</p>
          </InfoTip>
        </span>
        <span className="block text-xs text-fg-subtle">
          {full
            ? "Parts of the target's answers are shown to the model, masked."
            : "Needs the Full AI level."}
        </span>
      </span>
      <Switch
        checked={!!e.allow_model_requests}
        onCheckedChange={(on) =>
          on && !permits(e, "allow_model_requests") ? amend(["model_requests"]) : toggle.mutate(on)
        }
        disabled={toggle.isPending || (!full && !e.allow_model_requests)}
        aria-label={label}
      />
    </div>
  );
}

/** Whether a design document of this project's targets may be read by a
 *  model outside the installation: it is the customer's document. */
function DesignToModelSwitch({ project: e }: { project: Project }) {
  const qc = useQueryClient();
  const toggle = useMutation({
    mutationFn: (on: boolean) => api.patch<Project>(`/projects/${e.id}`, { allow_design_to_model: on }),
    onSuccess: (_data, on) => {
      invalidateProject(qc, e.id);
      toast(
        on ? "Design documents may now be read by a model outside this installation" : "Design documents stay inside this installation",
        { tone: on ? "success" : "default" },
      );
    },
    onError: (err) => toast("Couldn't update", { tone: "error", description: (err as ApiError).message }),
  });
  const label = "Design documents may go to a model";
  const amend = useAmend();
  return (
    <div className="flex items-center justify-between gap-3 rounded-[var(--radius-md)] border border-border px-3 py-2">
      <span className="min-w-0">
        <span className="flex items-center gap-1.5 text-sm text-fg">
          {label}
          <InfoTip label={`About ${label}`}>
            <p>
              A design document (FSD) uploaded for a target is read section by section into rules. With this on, a
              hosted model — or a self-hosted one at a public address — may do that reading.
            </p>
            <p>
              With it off, the built-in reader lists the sentences that hold a rule for a person to review, and a
              model inside your network may still read it. Only the rules a person approved are shown to the models
              that plan; the document itself goes nowhere else.
            </p>
            <p>Switch it on only where the customer agreed to it.</p>
          </InfoTip>
        </span>
        <span className="block text-xs text-fg-subtle">The document&apos;s text leaves this installation.</span>
      </span>
      <Switch
        checked={!!e.allow_design_to_model}
        onCheckedChange={(on) =>
          on && !permits(e, "allow_design_to_model") ? amend(["design_to_model"]) : toggle.mutate(on)
        }
        disabled={toggle.isPending}
        aria-label={label}
      />
    </div>
  );
}

/** A framework's name without the list of instruments a report cites in
 *  brackets ("OJK — commercial banks (POJK …)" reads "OJK — commercial
 *  banks"): the list is shown when the count beside it is pointed at. */
const plainName = (label: string) => label.replace(/\s*\(.*\)\s*$/, "");

type Top10Edition = string;
/** Until the installation has answered: the two editions it has always had. */
const TOP10_EDITIONS: Top10Edition[] = ["2021", "2025"];

/** The editions of the Top 10 this installation holds: one that was added
 *  as a file is offered like the two before it. */
function useTop10Editions() {
  const installed = useQuery({
    queryKey: ["standards"],
    queryFn: () => api.get<InstalledStandards>("/system/standards"),
    staleTime: 5 * 60_000,
  });
  return installed.data?.top10.editions ?? TOP10_EDITIONS;
}

/** Which compliance frameworks the project is held to: what a finding of it
 *  may be mapped to, and what its reports list. A bank is not a payment
 *  provider — a mapping to rules that do not bind the client is noise. */
function CompliancePanel({ project: e }: { project: Project }) {
  const qc = useQueryClient();
  const catalog = useFrameworks();
  const editions = useTop10Editions();
  const chosen = new Set(e.compliance_frameworks);

  const choose = useMutation({
    mutationFn: (keys: string[]) => api.patch<Project>(`/projects/${e.id}`, { compliance_frameworks: keys }),
    onSuccess: () => {
      invalidateProject(qc, e.id);
      toast("Compliance frameworks updated", {
        tone: "success",
        description: "They apply to new mappings and to the next report.",
      });
    },
    onError: (err) => toast("Couldn't update", { tone: "error", description: (err as ApiError).message }),
  });
  const toggle = (key: string, on: boolean) => {
    const next = (catalog.data ?? []).map((f) => f.key).filter((k) => (k === key ? on : chosen.has(k)));
    if (next.length === 0) {
      toast("Choose at least one", { tone: "error", description: "A project is held to at least one framework." });
      return;
    }
    choose.mutate(next);
  };
  const edition = useMutation({
    mutationFn: (year: Top10Edition) => api.patch<Project>(`/projects/${e.id}`, { owasp_top10: year }),
    onSuccess: (p) => {
      invalidateProject(qc, e.id);
      toast(`Reports count by the Top 10:${p.owasp_top10 ?? "2021"}`, { tone: "success" });
    },
    onError: (err) => toast("Couldn't update", { tone: "error", description: (err as ApiError).message }),
  });

  return (
    <Panel>
      <PanelHeader
        eyebrow="Compliance"
        title="Frameworks"
        info="Findings are mapped to these, and reports list them. A mapping aids judgement; it is not legal advice."
      />
      <PanelBody>
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <span className="inline-flex items-center gap-1.5 text-sm text-fg">
            OWASP Top 10
            <InfoTip label="About the OWASP Top 10 edition">
              A report's table of findings by category is of this edition. A finding shows its category of every
              installed edition whichever is chosen: 2021 as it was filed, a later one from its weakness (CWE).
            </InfoTip>
          </span>
          <Segmented<Top10Edition>
            label="OWASP Top 10 edition"
            value={e.owasp_top10 ?? "2021"}
            onChange={(year) => year !== (e.owasp_top10 ?? "2021") && edition.mutate(year)}
            options={editions.map((year) => ({ value: year, label: year }))}
          />
        </div>
        <ul className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
          {(catalog.data ?? []).map((f) => {
            const name = plainName(f.label);
            return (
              <li key={f.key} className="flex items-center justify-between gap-3 px-3 py-2">
                <span className="min-w-0 text-sm text-fg">
                  {name}
                  <span
                    className="ml-2 text-xs text-fg-subtle"
                    title={f.instruments.length ? `Read in: ${f.instruments.map((i) => i.title).join("; ")}` : undefined}
                  >
                    {f.controls} controls
                    {f.instruments.length > 0 &&
                      ` · ${f.instruments.length} regulation${f.instruments.length === 1 ? "" : "s"}`}
                  </span>
                </span>
                <Switch
                  checked={chosen.has(f.key)}
                  onCheckedChange={(on) => toggle(f.key, on)}
                  disabled={choose.isPending}
                  aria-label={name}
                />
              </li>
            );
          })}
        </ul>
      </PanelBody>
    </Panel>
  );
}
