import { useQuery } from "@tanstack/react-query";
import { ArrowUpRight, Check, Minus } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Badge,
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
import type { AuthConfig, Role, RoleInfo, User } from "@/lib/types";

/* ── Readiness strip ─────────────────────────────────────────────── */

function Metric({ label, value, foot }: { label: string; value: ReactNode; foot: string }) {
  return (
    <div className="bg-surface px-4 py-3.5">
      <div className="label-mono">{label}</div>
      <div className="mt-2 text-3xl leading-none font-medium tracking-[-0.03em] text-fg tabular-nums">{value}</div>
      <div className="mt-2 text-xs text-fg-subtle">{foot}</div>
    </div>
  );
}

/* ── Authorization chain ─────────────────────────────────────────── */

const GATES = [
  { n: "01", title: "Ownership", body: "DNS TXT, /.well-known token, or signed letter", lands: "Phase 1" },
  { n: "02", title: "Rules of Engagement", body: "Signed RoE with scope and criticality", lands: "Phase 1" },
  { n: "03", title: "Window", body: "Inside the authorization window only", lands: "Phase 1" },
  { n: "04", title: "Egress scope", body: "Proxy blocks anything out of scope", lands: "Planned" },
  { n: "05", title: "Human approval", body: "AI proposes · human approves · engine acts", lands: "Planned" },
];

function AuthorizationChain() {
  return (
    <Panel>
      <PanelHeader
        eyebrow="Gate"
        title="Authorization chain"
        actions={<StatusDot tone="pending" label="Scanning locked" />}
      />
      <ol className="grid grid-cols-1 divide-y divide-border sm:grid-cols-5 sm:divide-x sm:divide-y-0">
        {GATES.map((g) => (
          <li key={g.n} className="relative px-3.5 py-3.5">
            <div className="flex items-center justify-between">
              <span className="font-mono text-2xs text-fg-subtle">{g.n}</span>
              <Badge tone="outline" mono>
                {g.lands}
              </Badge>
            </div>
            <div className="mt-3 text-sm font-medium text-fg">{g.title}</div>
            <div className="mt-0.5 text-xs leading-relaxed text-fg-muted">{g.body}</div>
            {/* progress rail: empty until the gate is implemented and satisfied */}
            <div aria-hidden className="mt-3 h-[3px] rounded-full bg-surface-active" />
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
    <Panel>
      <PanelHeader eyebrow="RBAC" title="Role matrix" actions={<span className="text-xs text-fg-subtle">Enforced server-side</span>} />
      <Table framed={false}>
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
                  <span className="inline-block w-32 text-sm text-fg capitalize">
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

export function OverviewPage() {
  const { user, can } = useAuth();
  const canUsers = can("users:read");
  const roles = useQuery({ queryKey: ["roles"], queryFn: () => api.get<RoleInfo[]>("/roles"), enabled: canUsers });
  const users = useQuery({ queryKey: ["users"], queryFn: () => api.get<User[]>("/users"), enabled: canUsers });
  const config = useQuery({ queryKey: ["auth-config"], queryFn: () => api.get<AuthConfig>("/auth/config") });

  if (!user) return null;
  const teamSize = users.data?.length;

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
    { title: "Add a client organization", body: "Who you are assessing for.", done: false, locked: "Phase 1" },
    { title: "Open an engagement", body: "Upload the signed RoE and set the window.", done: false, locked: "Phase 1" },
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
          <Metric label="Engagements" value="0" foot="None open" />
          <Metric label="Verified targets" value={<>0<span className="text-fg-subtle">/0</span></>} foot="No targets registered" />
          <Metric label="Open findings" value={<span className="text-fg-subtle">—</span>} foot="Scanning not yet enabled" />
          <Metric
            label="Team"
            value={teamSize === undefined ? (users.isPending && canUsers ? <Skeleton className="h-7 w-10" /> : "—") : teamSize}
            foot={canUsers ? "Active and disabled accounts" : "Visible to leads and admins"}
          />
        </Panel>

        <AuthorizationChain />

        <div className="grid gap-5 lg:grid-cols-[minmax(0,1.25fr)_minmax(0,1fr)]">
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
