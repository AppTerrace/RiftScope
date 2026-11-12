import { useQuery } from "@tanstack/react-query";
import { ArrowRight, ArrowUpRight, Check, CircleCheck, Minus, Radar } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Badge,
  EmptyState,
  ErrorState,
  Panel,
  PanelHeader,
  Skeleton,
  StatusDot,
  Table,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api } from "@/lib/api";
import { cn } from "@/lib/cn";
import { absoluteTime, relativeTime, windowPhase } from "@/lib/format";
import { SCAN_INTENSITY, SCAN_PROFILE, SCAN_STATUS, UNRESOLVED_STATUSES } from "@/lib/labels";
import { targetPath } from "@/lib/nav";
import type { AuthConfig, Project, FindingRow, Organization, Role, RoleInfo, ScanRow, SystemState, User } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";

/* ── Readiness strip ─────────────────────────────────────────────── */

function Metric({ label, value, foot, to }: { label: string; value: ReactNode; foot: string; to?: string }) {
  const body = (
    <>
      <div className="flex items-center justify-between">
        <span className="label-mono">{label}</span>
        {to && (
          <ArrowUpRight
            className="size-3.5 text-fg-subtle opacity-0 transition-opacity group-hover:opacity-100 group-focus-visible:opacity-100"
            aria-hidden
          />
        )}
      </div>
      <div className="mt-2 text-3xl leading-none font-medium tracking-[-0.03em] text-fg tabular-nums">{value}</div>
      <div className="mt-2 text-xs text-fg-subtle">{foot}</div>
    </>
  );
  // A figure the viewer can open is a link to the list behind it.
  return to ? (
    <Link
      to={to}
      className="group bg-surface px-4 py-3.5 transition-colors duration-[var(--dur-fast)] hover:bg-surface-hover focus-visible:outline-offset-[-2px]"
    >
      {body}
    </Link>
  ) : (
    <div className="bg-surface px-4 py-3.5">{body}</div>
  );
}

/* ── Needs attention ─────────────────────────────────────────────── */

interface Attention {
  id: string;
  tone: "danger" | "pending";
  title: string;
  body: string;
  to: string;
  /** Shown at the right edge, e.g. how many. */
  count?: number;
}

/** The work queue: what is blocked on a person, most urgent first. Every row
 *  opens the list (already filtered) or the record it is about. */
function NeedsAttention({ items, loading }: { items: Attention[]; loading: boolean }) {
  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Queue"
        title="Needs attention"
        actions={
          !loading && items.length > 0 ? (
            <Badge tone={items.some((i) => i.tone === "danger") ? "danger" : "outline"} mono>
              {items.length} open
            </Badge>
          ) : undefined
        }
      />
      {loading ? (
        <div role="status" aria-label="Loading" className="divide-y divide-border">
          {[0, 1, 2].map((i) => (
            <div key={i} className="flex h-[52px] items-center gap-3 px-3.5">
              <Skeleton className="w-52" />
              <Skeleton className="ml-auto w-8" />
            </div>
          ))}
        </div>
      ) : items.length === 0 ? (
        <EmptyState
          icon={CircleCheck}
          title="Nothing needs you right now"
          description="Scans waiting for approval, urgent findings and closing windows show up here."
          className="py-10"
        />
      ) : (
        <ul className="divide-y divide-border">
          {items.map((it) => (
            <li key={it.id}>
              <Link to={it.to} className="group flex items-center gap-3 px-3.5 py-2.5 hover:bg-surface-hover focus-visible:outline-offset-[-2px]">
                <span
                  aria-hidden
                  className={cn(
                    "size-1.5 shrink-0 rounded-full",
                    it.tone === "danger" ? "bg-danger" : "border border-fg-subtle",
                  )}
                />
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-sm font-medium text-fg">{it.title}</span>
                  <span className="block truncate text-xs text-fg-subtle">{it.body}</span>
                </span>
                {it.count !== undefined && (
                  <span className={cn("font-mono text-sm tabular-nums", it.tone === "danger" ? "text-danger" : "text-fg")}>
                    {it.count}
                  </span>
                )}
                <ArrowRight className="size-3.5 shrink-0 text-fg-subtle group-hover:text-fg" aria-hidden />
              </Link>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

/* ── Recent scans ────────────────────────────────────────────────── */

function RecentScans({ scans }: { scans: ScanRow[] | undefined }) {
  const recent = scans
    ? [...scans].sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at)).slice(0, 6)
    : undefined;
  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Engine"
        title="Recent scans"
        actions={
          <Link to="/scans" className="text-xs text-fg-muted hover:text-fg hover:underline">
            All scans
          </Link>
        }
      />
      {!recent ? (
        <div role="status" aria-label="Loading" className="divide-y divide-border">
          {[0, 1, 2].map((i) => (
            <div key={i} className="flex h-[52px] items-center gap-3 px-3.5">
              <Skeleton className="w-40" />
              <Skeleton className="ml-auto w-20" />
            </div>
          ))}
        </div>
      ) : recent.length === 0 ? (
        <EmptyState
          icon={Radar}
          title="No scans yet"
          description="Open a verified, ready target and plan a scan."
          className="py-10"
        />
      ) : (
        <ul className="divide-y divide-border">
          {recent.map((s) => {
            const st = SCAN_STATUS[s.status];
            return (
              <li key={s.id}>
                <Link
                  to={targetPath(s.project_id, s.target_id)}
                  className="flex items-center gap-3 px-3.5 py-2.5 hover:bg-surface-hover focus-visible:outline-offset-[-2px]"
                >
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-mono text-xs text-fg">{s.target_hostname}</span>
                    <span className="block truncate text-xs text-fg-subtle">
                      {SCAN_PROFILE[s.profile].label} · {SCAN_INTENSITY[s.intensity].label}
                      {s.status === "completed" && ` · ${s.findings_total} finding${s.findings_total === 1 ? "" : "s"}`}
                    </span>
                  </span>
                  <span className="flex shrink-0 flex-col items-end gap-0.5">
                    <StatusDot tone={st.tone} label={st.label} pulse={s.status === "running"} />
                    <span className="font-mono text-2xs text-fg-subtle tabular-nums" title={absoluteTime(s.created_at)}>
                      {relativeTime(s.created_at)}
                    </span>
                  </span>
                </Link>
              </li>
            );
          })}
        </ul>
      )}
    </Panel>
  );
}

/* ── Authorization chain ─────────────────────────────────────────── */

const GATES = [
  { n: "01", title: "Ownership", body: "DNS TXT, /.well-known token, or signed letter" },
  { n: "02", title: "Rules of Engagement", body: "Signed RoE with scope and criticality" },
  { n: "03", title: "Window", body: "Inside the authorization window only" },
  { n: "04", title: "Egress scope", body: "Proxy blocks anything out of scope" },
  { n: "05", title: "Human approval", body: "AI proposes · human approves · engine acts" },
];

function AuthorizationChain({ actionable }: { actionable: number | undefined }) {
  return (
    <Panel>
      <PanelHeader
        eyebrow="Gate"
        title="Authorization chain"
        actions={
          actionable ? (
            <StatusDot tone="accent" label={`${actionable} target${actionable !== 1 ? "s" : ""} actionable`} />
          ) : (
            <StatusDot tone="pending" label="Scanning locked" />
          )
        }
      />
      <ol className="grid grid-cols-1 divide-y divide-border sm:grid-cols-5 sm:divide-x sm:divide-y-0">
        {GATES.map((g) => (
          <li key={g.n} className="relative px-3.5 py-3.5">
            <div className="flex items-center justify-between">
              <span className="font-mono text-2xs text-fg-subtle">{g.n}</span>
              <Badge tone="outline" mono>
                Enforced
              </Badge>
            </div>
            <div className="mt-3 text-sm font-medium text-fg">{g.title}</div>
            <div className="mt-0.5 text-xs leading-relaxed text-fg-muted">{g.body}</div>
          </li>
        ))}
      </ol>
      <p className="border-t border-border px-3.5 py-2.5 text-xs text-fg-muted">
        A target is actionable only when every gate holds. Until then the engine has nothing it is allowed to reach.
      </p>
    </Panel>
  );
}

/* ── Getting started ─────────────────────────────────────────────── */

interface Step {
  title: string;
  body: string;
  done: boolean;
  to?: string;
  locked?: string;
}

function Checklist({ steps }: { steps: Step[] }) {
  const done = steps.filter((s) => s.done).length;
  return (
    <Panel>
      <PanelHeader
        eyebrow="Setup"
        title="Get the workspace ready"
        actions={
          <span className="font-mono text-2xs text-fg-subtle tabular-nums">
            {done}/{steps.length}
          </span>
        }
      />
      <div aria-hidden className="h-[2px] bg-surface-active">
        <div className="h-full bg-accent-line transition-[width]" style={{ width: `${(done / steps.length) * 100}%` }} />
      </div>
      <ul className="divide-y divide-border">
        {steps.map((s) => {
          const body = (
            <>
              <span
                className={cn(
                  "mt-0.5 grid size-4 shrink-0 place-items-center rounded-full border",
                  s.done ? "border-accent-line bg-accent text-accent-fg" : "border-border-strong border-dashed",
                )}
              >
                {s.done && <Check className="size-2.5" strokeWidth={3} aria-hidden />}
              </span>
              <span className="min-w-0 flex-1">
                <span className={cn("block text-sm", s.done ? "text-fg-muted line-through decoration-fg-subtle/50" : "font-medium text-fg")}>
                  {s.title}
                  <span className="sr-only">{s.done ? " (done)" : " (to do)"}</span>
                </span>
                <span className="block text-xs text-fg-subtle">{s.body}</span>
              </span>
              {s.locked ? (
                <Badge tone="outline" mono>
                  {s.locked}
                </Badge>
              ) : s.to && !s.done ? (
                <ArrowUpRight className="size-3.5 text-fg-subtle group-hover:text-fg" aria-hidden />
              ) : null}
            </>
          );
          return (
            <li key={s.title}>
              {s.to && !s.done && !s.locked ? (
                <Link to={s.to} className="group flex items-start gap-3 px-3.5 py-3 hover:bg-surface-hover">
                  {body}
                </Link>
              ) : (
                <div className="flex items-start gap-3 px-3.5 py-3">{body}</div>
              )}
            </li>
          );
        })}
      </ul>
    </Panel>
  );
}

/* ── Access ──────────────────────────────────────────────────────── */

function groupPermissions(perms: string[]): [string, string[]][] {
  const map = new Map<string, string[]>();
  for (const p of perms) {
    const [resource, verb] = p.split(":") as [string, string];
    map.set(resource, [...(map.get(resource) ?? []), verb]);
  }
  return [...map.entries()];
}

function YourAccess({ role, permissions }: { role: Role; permissions: string[] }) {
  return (
    <Panel>
      <PanelHeader eyebrow="You" title="Your access" actions={<Badge tone="inverse" mono>{role}</Badge>} />
      <dl className="divide-y divide-border">
        {groupPermissions(permissions).map(([resource, verbs]) => (
          <div key={resource} className="flex items-center justify-between gap-3 px-3.5 py-2">
            <dt className="text-sm text-fg capitalize">{resource}</dt>
            <dd className="flex flex-wrap justify-end gap-1">
              {verbs.map((v) => (
                <Badge key={v} mono>
                  {v}
                </Badge>
              ))}
            </dd>
          </div>
        ))}
      </dl>
    </Panel>
  );
}

const ROLE_ORDER: Role[] = ["Admin", "Lead", "Tester", "Developer", "ClientViewer"];
const ROLE_LABEL: Record<Role, string> = {
  Admin: "Admin",
  Lead: "Lead",
  Tester: "Tester",
  Developer: "Developer",
  ClientViewer: "Client viewer",
};

function RoleMatrix({ roles, current }: { roles: RoleInfo[]; current: Role }) {
  const all = [...new Set(roles.flatMap((r) => r.permissions))].sort();
  const byRole = new Map(roles.map((r) => [r.role, new Set(r.permissions)]));
  return (
    // On a phone, "Your access" above already lists the viewer's own permissions.
    <Panel className="hidden sm:block">
      <PanelHeader eyebrow="RBAC" title="Role matrix" actions={<span className="text-xs text-fg-subtle">Enforced server-side</span>} />
      <Table
        framed={false}
        className="@max-lg:[&_td]:px-1.5 @max-lg:[&_th]:h-auto @max-lg:[&_th]:px-1.5 @max-lg:[&_th]:py-1.5 @max-lg:[&_th]:whitespace-normal"
      >
        <Thead>
          <Tr>
            <Th className="w-[34%]">Permission</Th>
            {ROLE_ORDER.map((r) => (
              <Th key={r} className={cn("text-center", r === current && "text-fg")}>
                {r === current ? (
                  <span className="border-b border-accent-line pb-px">{ROLE_LABEL[r]}</span>
                ) : (
                  ROLE_LABEL[r]
                )}
              </Th>
            ))}
          </Tr>
        </Thead>
        <Tbody>
          {all.map((p, i) => {
            const [resource, verb] = p.split(":") as [string, string];
            const first = i === 0 || all[i - 1]!.split(":")[0] !== resource;
            return (
              <Tr key={p} className={cn(first && "border-t border-t-border-strong/30")}>
                <Td className="h-8">
                  <span className="block text-sm text-fg capitalize @lg:inline-block @lg:w-32">
                    {first ? resource : <span className="sr-only">{resource}</span>}
                  </span>
                  <span className="font-mono text-xs text-fg-muted">{verb}</span>
                </Td>
                {ROLE_ORDER.map((r) => {
                  const has = byRole.get(r)?.has(p);
                  return (
                    <Td key={r} className={cn("h-8 text-center", r === current && "bg-accent-weak/60")}>
                      {has ? (
                        <Check className="mx-auto size-3.5 text-fg" aria-label="Allowed" />
                      ) : (
                        <Minus className="mx-auto size-3.5 text-border-strong" aria-label="Not allowed" />
                      )}
                    </Td>
                  );
                })}
              </Tr>
            );
          })}
        </Tbody>
      </Table>
    </Panel>
  );
}

/* ── Page ────────────────────────────────────────────────────────── */

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const LIVE_SCAN = new Set(["awaiting_approval", "approved", "queued", "running"]);

const count = (n: number | undefined) => (n === undefined ? <Skeleton className="h-7 w-10" /> : n);

export function OverviewPage() {
  const { user, can } = useAuth();
  const canUsers = can("users:read");
  const canEng = can("projects:read");
  const canTargets = can("targets:read");
  const canFindings = can("findings:read");
  const canOrgs = can("orgs:manage");
  const projects = useQuery({
    queryKey: ["projects"],
    queryFn: () => api.get<Project[]>("/projects"),
    enabled: canEng,
  });
  const targets = useQuery({ queryKey: ["targets"], queryFn: () => api.get<TargetRow[]>("/targets"), enabled: canTargets });
  const findings = useQuery({
    queryKey: ["findings"],
    queryFn: () => api.get<FindingRow[]>("/findings"),
    enabled: canFindings,
  });
  const scans = useQuery({
    queryKey: ["scans"],
    queryFn: () => api.get<ScanRow[]>("/scans"),
    enabled: canTargets,
    // Follow a scan that is under way, so its status here isn't a stale snapshot.
    refetchInterval: (q) => ((q.state.data ?? []).some((s) => LIVE_SCAN.has(s.status)) ? 2000 : false),
  });
  const scanState = useQuery({
    queryKey: ["scan-state"],
    queryFn: () => api.get<SystemState>("/system/scan-state"),
    enabled: canTargets,
  });
  const orgs = useQuery({
    queryKey: ["organizations"],
    queryFn: () => api.get<Organization[]>("/organizations"),
    enabled: canOrgs,
  });
  const roles = useQuery({ queryKey: ["roles"], queryFn: () => api.get<RoleInfo[]>("/roles"), enabled: canUsers });
  const users = useQuery({ queryKey: ["users"], queryFn: () => api.get<User[]>("/users"), enabled: canUsers });
  const config = useQuery({ queryKey: ["auth-config"], queryFn: () => api.get<AuthConfig>("/auth/config") });

  if (!user) return null;
  const teamSize = users.data?.length;
  const activeEng = projects.data?.filter((e) => e.status === "active").length;
  // A mobile app has no ownership to verify: it is not one of the targets counted here.
  const verifiable = targets.data?.filter((t) => t.type !== "mobile_app");
  const verified = verifiable?.filter((t) => t.verification_status === "verified").length;
  const actionable = targets.data?.filter((t) => t.actionable).length;
  const open = findings.data?.filter((f) => UNRESOLVED_STATUSES.includes(f.status));
  const urgent = open?.filter((f) => f.severity === "critical" || f.severity === "high").length;

  // What is waiting on a person, most urgent first.
  const attention: Attention[] = [];
  if (scanState.data?.scanning_halted) {
    attention.push({
      id: "halted",
      tone: "danger",
      title: "Scanning is halted",
      body: scanState.data.halt_reason || "The kill switch is engaged. No scan can run until it is released.",
      to: "/scans",
    });
  }
  const awaiting = scans.data?.filter((s) => s.status === "awaiting_approval").length ?? 0;
  if (awaiting > 0) {
    attention.push({
      id: "approvals",
      tone: "pending",
      title: `${plural(awaiting, "scan")} waiting for approval`,
      body: can("scans:run") ? "Review each plan, then approve or reject it." : "A lead or tester has to approve the plan.",
      to: "/scans?filter=awaiting_approval",
      count: awaiting,
    });
  }
  for (const sev of ["critical", "high"] as const) {
    const n = open?.filter((f) => f.severity === sev).length ?? 0;
    if (n > 0) {
      attention.push({
        id: sev,
        tone: "danger",
        title: `${plural(n, `${sev} finding`)} unresolved`,
        body: !can("findings:triage")
          ? "Open these to see the evidence and the fix."
          : sev === "critical"
            ? "Confirm, assign and fix these first."
            : "Triage and schedule these this cycle.",
        to: `/findings?status=unresolved&sev=${sev}`,
        count: n,
      });
    }
  }
  const claimed = findings.data?.filter((f) => f.status === "fix_claimed").length ?? 0;
  if (claimed > 0) {
    attention.push({
      id: "retest",
      tone: "pending",
      title: `${plural(claimed, "fix", "fixes")} claimed, not yet retested`,
      body: can("scans:run") ? "Retest to close the finding or reopen it." : "Waiting for a tester to retest.",
      to: "/findings?status=fix_claimed",
      count: claimed,
    });
  }
  for (const p of projects.data ?? []) {
    if (p.status !== "active") continue;
    const win = windowPhase(p.window_start, p.window_end);
    if (win.phase === "closed") {
      attention.push({
        id: `window-${p.id}`,
        tone: "danger",
        title: `${p.name}: window ${win.label}`,
        body: "Nothing can be scanned outside the authorization window.",
        to: `/projects/${p.id}`,
      });
    } else if (win.soon) {
      attention.push({
        id: `window-${p.id}`,
        tone: "pending",
        title: `${p.name}: window ${win.label}`,
        body: "Finish scanning and retests before it closes.",
        to: `/projects/${p.id}`,
      });
    }
  }
  // Setup chores go only to the people who can do them.
  const drafts = projects.data?.filter((p) => p.status === "draft").length ?? 0;
  if (drafts > 0 && can("projects:manage")) {
    attention.push({
      id: "drafts",
      tone: "pending",
      title: `${plural(drafts, "draft project")} not yet active`,
      body: "Upload the signed Rules of Engagement, then activate.",
      to: "/projects?status=draft",
      count: drafts,
    });
  }
  // A mobile app is analysed from its file: there is no ownership to verify.
  const unverified =
    targets.data?.filter((t) => t.type !== "mobile_app" && t.verification_status !== "verified").length ?? 0;
  if (unverified > 0 && can("targets:verify")) {
    attention.push({
      id: "unverified",
      tone: "pending",
      title: `${plural(unverified, "target")} not verified`,
      body: "Prove ownership before anything can be scanned.",
      to: "/targets?filter=unverified",
      count: unverified,
    });
  }
  const showQueue = canEng || canTargets || canFindings;
  const queueLoading =
    (canEng && projects.isPending) || (canTargets && (targets.isPending || scans.isPending)) || (canFindings && findings.isPending);

  const steps: Step[] = [
    { title: "Administrator account created", body: "Seeded on first boot.", done: true },
    {
      title: "Invite your team",
      body: "Add leads and testers, and give clients read-only access.",
      done: (teamSize ?? 0) > 1,
      to: can("users:manage") ? "/users" : undefined,
    },
    {
      title: "Connect single sign-on",
      body: "Set RS_OIDC_ISSUER, client ID and secret on the API.",
      done: config.data?.oidc_enabled ?? false,
    },
    {
      title: "Add a client organization",
      body: "Who you are assessing for.",
      done: (orgs.data?.length ?? 0) > 0,
      to: canOrgs ? "/organizations" : undefined,
    },
    {
      title: "Open a project",
      body: "Upload the signed RoE and set the window.",
      done: (activeEng ?? 0) > 0,
      to: canEng ? "/projects" : undefined,
    },
    {
      title: "Verify a target",
      body: "Prove ownership by DNS TXT, a /.well-known token or a signed letter.",
      done: (verified ?? 0) > 0,
      to: canTargets ? "/targets" : undefined,
    },
    {
      title: "Run the first scan",
      body: "Plan it, have it approved, and let the engine run.",
      done: scans.data?.some((s) => s.status === "completed") ?? false,
      to: canTargets ? "/scans" : undefined,
    },
  ];

  return (
    <div>
      <PageHeader
        eyebrow="Workspace"
        title="Overview"
        description={
          <>
            Signed in as <span className="text-fg">{user.name || user.email}</span>. Nothing can be scanned until a target
            clears the full authorization chain.
          </>
        }
      />
      <PageBody className="space-y-5">
        <Panel className="grid grid-cols-2 gap-px overflow-hidden bg-border lg:grid-cols-4">
          <Metric
            label="Projects"
            to={canEng ? "/projects" : undefined}
            value={canEng ? count(activeEng) : "—"}
            foot={
              !canEng
                ? "Not visible to your role"
                : projects.data
                  ? `Active · ${projects.data.length} in total`
                  : "Active"
            }
          />
          <Metric
            label="Verified targets"
            to={canTargets ? "/targets" : undefined}
            value={
              !canTargets ? (
                "—"
              ) : targets.data ? (
                <>
                  {verified}
                  <span className="text-fg-subtle">/{verifiable?.length ?? 0}</span>
                </>
              ) : (
                count(undefined)
              )
            }
            foot={
              !canTargets
                ? "Not visible to your role"
                : targets.data?.length
                  ? `${actionable} actionable now`
                  : "No targets registered"
            }
          />
          <Metric
            label="Open findings"
            to={canFindings ? "/findings?status=unresolved" : undefined}
            value={canFindings ? count(open?.length) : "—"}
            foot={!canFindings ? "Not visible to your role" : open ? `${urgent} critical or high` : "Needing work"}
          />
          <Metric
            label="Team"
            to={canUsers ? "/users" : undefined}
            value={teamSize === undefined ? (users.isPending && canUsers ? <Skeleton className="h-7 w-10" /> : "—") : teamSize}
            foot={canUsers ? "Active and disabled accounts" : "Visible to leads and admins"}
          />
        </Panel>

        {showQueue && (
          <div
            className={cn(
              "grid grid-cols-[minmax(0,1fr)] gap-5",
              canTargets && "lg:grid-cols-[minmax(0,1.25fr)_minmax(0,1fr)]",
            )}
          >
            <NeedsAttention items={attention} loading={queueLoading} />
            {canTargets && <RecentScans scans={scans.data} />}
          </div>
        )}

        <AuthorizationChain actionable={actionable} />

        <div className="grid grid-cols-[minmax(0,1fr)] gap-5 lg:grid-cols-[minmax(0,1.25fr)_minmax(0,1fr)]">
          <Checklist steps={steps} />
          <YourAccess role={user.role} permissions={user.permissions} />
        </div>

        {canUsers &&
          (roles.data ? (
            <RoleMatrix roles={roles.data} current={user.role} />
          ) : roles.isError ? (
            <Panel>
              <PanelHeader eyebrow="RBAC" title="Role matrix" />
              <ErrorState
                title="Couldn't load the role matrix"
                message={(roles.error as Error).message}
                onRetry={() => void roles.refetch()}
              />
            </Panel>
          ) : (
            <Panel className="space-y-3 p-4" aria-busy>
              <Skeleton className="w-40" />
              <Skeleton className="w-full" />
              <Skeleton className="w-3/4" />
            </Panel>
          ))}
      </PageBody>
    </div>
  );
}
