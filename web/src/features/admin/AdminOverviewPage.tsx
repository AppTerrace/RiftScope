import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import { Badge, Panel, PanelHeader } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { FEATURES, editionLabel } from "@/features/licensing/editions";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { APPROVAL_POLICY } from "@/features/system/approvalPolicy";
import { api } from "@/lib/api";
import { ADMIN_NAV, canSee } from "@/lib/nav";
import type { NamedAuditPage, Organization, Project, UserRow } from "@/lib/types";
import type { AiProposal, AiStatus, LimitUsage, ScanSettingsPayload } from "@/lib/types_ext";
import type { AgentAccess, NotificationChannel, NotificationMeta } from "@/lib/types_platform";
import { stamp } from "./when";

type Tone = "accent" | "danger" | "neutral";

interface Area {
  state: string;
  tone: Tone;
  /** How it stands, in a few facts; the first is the main one. */
  lines: string[];
  action: string;
}

const over = (u: LimitUsage | undefined) => !!u && u.max > 0 && u.used > u.max;
const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("en")} ${n === 1 ? one : many}`;
/** "…" while a fact is being read; it is never guessed. */
const LOADING = "…";

/** The Admin area's first page: how each part of the installation stands, in
 *  a line or two each, read from the part itself (a channel that cannot send,
 *  the AI's actual mode, when the license ends, what waits), so a problem shows
 *  without opening every page. A page this reader may only look at says View. */
export function AdminOverviewPage() {
  const { can } = useAuth();
  const ent = useEntitlements();
  const shownIds = new Set(ADMIN_NAV.slice(1).filter((n) => canSee(n, can)).map((n) => n.id));
  const on = (id: string) => shownIds.has(id);

  const users = useQuery({
    queryKey: ["users"],
    queryFn: () => api.get<UserRow[]>("/users"),
    enabled: on("users"),
  });
  const orgs = useQuery({
    queryKey: ["organizations"],
    queryFn: () => api.get<Organization[]>("/organizations"),
    enabled: on("organizations"),
  });
  const projects = useQuery({
    queryKey: ["projects"],
    queryFn: () => api.get<Project[]>("/projects"),
    enabled: on("organizations"),
  });
  const audit = useQuery({
    queryKey: ["audit", "latest"],
    queryFn: () => api.get<NamedAuditPage>("/audit?limit=1"),
    enabled: on("audit"),
  });
  const scanSettings = useQuery({
    queryKey: ["scan-settings"],
    queryFn: () => api.get<ScanSettingsPayload>("/system/scan-settings"),
    enabled: on("scan-configuration"),
  });
  const ai = useQuery({ queryKey: ["ai-status"], queryFn: () => api.get<AiStatus>("/ai"), enabled: on("ai") });
  const waiting = useQuery({
    queryKey: ["ai-proposals", "pending"],
    queryFn: () => api.get<AiProposal[]>("/ai/proposals?status=pending&limit=200"),
    enabled: on("ai"),
  });
  const notifyMeta = useQuery({
    queryKey: ["notification-meta"],
    queryFn: () => api.get<NotificationMeta>("/notifications/meta"),
    enabled: on("notifications"),
  });
  const channels = useQuery({
    queryKey: ["notification-channels"],
    queryFn: () => api.get<NotificationChannel[]>("/notifications/channels"),
    enabled: on("notifications"),
  });
  const agentAccess = useQuery({
    queryKey: ["agent-access"],
    queryFn: () => api.get<AgentAccess>("/system/agent-access"),
    enabled: on("agent-access"),
  });

  const limits = ent.data?.limits ?? {};
  const areas: Record<string, Area> = {
    users: usersArea(users.data, limits.seats, can("users:manage")),
    organizations: organizationsArea(orgs.data, projects.data, users.data, limits.organizations),
    audit: {
      state: "Recording",
      tone: "accent",
      lines: audit.data
        ? [
            plural(audit.data.total, "entry", "entries"),
            audit.data.items[0] ? `last ${stamp(audit.data.items[0].created_at)}` : "",
          ].filter(Boolean)
        : [audit.isError ? "Every privileged action, in a hash-chained log" : LOADING],
      action: "View the audit log",
    },
    "scan-configuration": scanConfigurationArea(scanSettings.data, can("system:manage")),
    ai: aiArea(ai.data, waiting.data),
    notifications: notificationsArea(ent.needs("notifications"), notifyMeta.data, channels.data),
    licensing: licensingArea(ent.data),
  };
  // Shown once it is known how it stands; a failed read shows no card rather than a guess.
  if (!agentAccess.isError) areas["agent-access"] = agentAccessArea(agentAccess.data);

  const shown = ADMIN_NAV.slice(1).filter((n) => shownIds.has(n.id) && areas[n.id]);
  const attention = shown.filter((n) => areas[n.id]!.tone === "danger").length;
  const missing = can("system:manage") && ent.data ? FEATURES.filter((f) => !ent.has(f.key)) : [];

  return (
    <>
      <PageHeader
        title="Admin"
        description={
          attention > 0
            ? `${attention} ${attention === 1 ? "area needs" : "areas need"} attention`
            : "Nothing needs attention"
        }
        info="How each part of this installation stands, read from the part itself. A red badge needs someone who can change it; a page you can only look at says View."
      />
      <PageBody className="space-y-5">
        <ul aria-label="Admin areas" className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {shown.map((n) => {
            const a = areas[n.id]!;
            return (
              <li key={n.id}>
                <Panel aria-label={n.label} className="flex h-full flex-col gap-2 p-4">
                  <div className="flex items-center justify-between gap-2">
                    <h2 className="flex items-center gap-2 text-sm font-medium text-fg">
                      <n.icon className="size-4 text-fg-subtle" aria-hidden />
                      {n.label}
                    </h2>
                    <Badge tone={a.tone}>{a.state}</Badge>
                  </div>
                  <ul className="flex-1 space-y-0.5 text-sm text-fg-muted">
                    {a.lines.map((line, i) => (
                      <li key={i} className={i > 0 && a.tone === "danger" ? "text-danger" : undefined}>
                        {line}
                      </li>
                    ))}
                  </ul>
                  <Link to={n.to} className="text-xs font-medium text-accent-text hover:underline">
                    {a.action}
                  </Link>
                </Panel>
              </li>
            );
          })}
        </ul>

        {missing.length > 0 && (
          <Panel>
            <PanelHeader
              title={`Not in ${ent.data?.edition_label ?? "this edition"}`}
              info="Listed once here. Other pages show a one-line note where one of these would be, instead of a form you cannot use."
              actions={
                <Link to="/admin/licensing" className="text-xs font-medium text-accent-text hover:underline">
                  Licensing
                </Link>
              }
            />
            <ul aria-label="Features this edition lacks" className="flex flex-wrap gap-2 p-4">
              {missing.map((f) => {
                const needs = ent.needs(f.key);
                return (
                  <li
                    key={f.key}
                    className="flex items-center gap-2 rounded-[var(--radius-md)] border border-border bg-bg px-2.5 py-1 text-sm"
                  >
                    {f.label}
                    {needs && <span className="font-mono text-2xs text-fg-subtle">{editionLabel(needs)}</span>}
                  </li>
                );
              })}
            </ul>
          </Panel>
        )}
      </PageBody>
    </>
  );
}

function usersArea(people: UserRow[] | undefined, seats: LimitUsage | undefined, manage: boolean): Area {
  if (!people) return { state: LOADING, tone: "neutral", lines: [LOADING], action: manage ? "Manage users" : "View users" };
  const active = people.filter((u) => u.is_active);
  const unseeing = active.filter((u) => u.role === "ClientViewer" && !u.organization_id).length;
  const everywhere = active.filter((u) => u.role === "Developer" && !u.organization_id).length;
  const locked = active.filter((u) => u.locked_until && Date.parse(u.locked_until) > Date.now()).length;
  const seatLine = seats
    ? `${seats.used.toLocaleString("en")} of ${seats.max > 0 ? seats.max.toLocaleString("en") : "unlimited"} seats in use (admins, leads, testers)`
    : plural(people.length, "person", "people");
  return {
    state: over(seats) ? "Over the limit" : plural(people.length, "person", "people"),
    tone: over(seats) || unseeing > 0 ? "danger" : "neutral",
    lines: [
      seatLine,
      unseeing > 0 ? `${plural(unseeing, "client viewer")} without an organization ${unseeing === 1 ? "sees" : "see"} nothing` : "",
      everywhere > 0 ? `${plural(everywhere, "developer")} ${everywhere === 1 ? "sees" : "see"} every client's projects and findings` : "",
      locked > 0 ? `${plural(locked, "account")} locked after failed sign-ins` : "",
    ].filter(Boolean),
    action: manage ? "Manage users" : "View users",
  };
}

function organizationsArea(
  orgs: Organization[] | undefined,
  projects: Project[] | undefined,
  people: UserRow[] | undefined,
  limit: LimitUsage | undefined,
): Area {
  if (!orgs) return { state: LOADING, tone: "neutral", lines: [LOADING], action: "Manage organizations" };
  const viewers = (people ?? []).filter((u) => u.role === "ClientViewer" && u.is_active).length;
  return {
    state: over(limit) ? "Over the limit" : plural(orgs.length, "organization"),
    tone: over(limit) ? "danger" : "neutral",
    lines: [
      [
        limit ? `${limit.used} of ${limit.max} organizations` : plural(orgs.length, "organization"),
        projects ? plural(projects.length, "project") : "",
      ]
        .filter(Boolean)
        .join(" · "),
      people ? plural(viewers, "client viewer") : "",
    ].filter(Boolean),
    action: "Manage organizations",
  };
}

function scanConfigurationArea(payload: ScanSettingsPayload | undefined, manage: boolean): Area {
  const action = manage ? "Edit the configuration" : "View the configuration";
  if (!payload) return { state: LOADING, tone: "neutral", lines: [LOADING], action };
  const customised = JSON.stringify(payload.settings) !== JSON.stringify(payload.defaults);
  const off = payload.settings.disabled_checks.length;
  return {
    state: customised ? "Customised" : "Defaults",
    tone: "neutral",
    lines: [
      APPROVAL_POLICY[payload.settings.second_approver]?.line ?? "",
      off > 0 ? `${plural(off, "built-in check")} switched off` : "Every built-in check on",
    ].filter(Boolean),
    action,
  };
}

function aiArea(s: AiStatus | undefined, waiting: AiProposal[] | undefined): Area {
  if (!s) return { state: LOADING, tone: "neutral", lines: [LOADING], action: "Open AI agents" };
  const offState = !s.enabled || s.mode === "disabled";
  const broken = s.mode === "misconfigured";
  // The API's label already ends "(hosted)" or "(self-hosted)": say it once.
  const model = s.model_label.replace(/\s*\((?:self-)?hosted\)$/, "");
  const answers =
    s.mode === "hosted" || s.mode === "anthropic"
      ? `${model}, hosted`
      : s.mode === "self_hosted"
        ? `${model}, self-hosted`
        : `Built-in proposer${s.offline ? ", offline" : ""}`;
  const n = waiting?.filter((p) => p.status === "pending").length;
  return {
    state: offState ? "Off" : broken ? "Misconfigured" : "Propose-only",
    tone: broken ? "danger" : offState ? "neutral" : "accent",
    lines: [
      broken ? `Misconfigured${s.error ? `: ${s.error}` : ""}` : answers,
      n === undefined ? "" : n === 0 ? "No proposal waiting" : `${plural(n, "proposal")} waiting`,
    ].filter(Boolean),
    action: "Open AI agents",
  };
}

function notificationsArea(
  needs: string | null,
  meta: NotificationMeta | undefined,
  channels: NotificationChannel[] | undefined,
): Area {
  if (needs) {
    return {
      state: "Not sending",
      tone: "neutral",
      lines: [`Needs ${editionLabel(needs)}`, "Channels are kept; nothing is sent"],
      action: "View channels",
    };
  }
  if (!meta || !channels) return { state: LOADING, tone: "neutral", lines: [LOADING], action: "Set up channels" };
  const on = channels.filter((c) => c.enabled);
  const email = on.filter((c) => c.kind === "email");
  if (email.length > 0 && !meta.smtp_configured) {
    return {
      state: "Email can't send",
      tone: "danger",
      lines: [plural(on.length, "channel") + " on", `${plural(email.length, "email channel")} without mail settings on this server`],
      action: "Open notifications",
    };
  }
  if (channels.length === 0) {
    return { state: "No channels", tone: "neutral", lines: ["Nobody is told when a scan finishes"], action: "Set up channels" };
  }
  return {
    state: on.length > 0 ? "Sending" : "Paused",
    tone: on.length > 0 ? "accent" : "neutral",
    lines: [`${plural(on.length, "channel")} on${channels.length > on.length ? ` · ${channels.length - on.length} paused` : ""}`],
    action: "Open notifications",
  };
}

function agentAccessArea(a: AgentAccess | undefined): Area {
  const action = "Open agent access";
  if (!a) return { state: LOADING, tone: "neutral", lines: [LOADING], action };
  if (a.on) {
    return {
      state: "On",
      tone: "accent",
      lines: ["What a tool returns goes to the model of whoever connects"],
      action,
    };
  }
  return {
    state: "Off",
    tone: "neutral",
    lines: [
      !a.enabled
        ? "No assistant can connect"
        : a.held_off
          ? "Turned on, held off by this server"
          : "Turned on, not in this edition",
    ],
    action,
  };
}

function licensingArea(e: ReturnType<typeof useEntitlements>["data"]): Area {
  if (!e) return { state: LOADING, tone: "neutral", lines: [LOADING], action: "Open licensing" };
  const ends = e.expires_at ? stamp(e.expires_at).replace(/, \d{2}:\d{2}$/, "") : "";
  const ending = e.state === "grace" || e.state === "expired" || (e.days_to_expiry !== null && e.days_to_expiry <= 30);
  const targets = e.limits.active_targets;
  return {
    state: e.edition_label,
    tone: !e.licensed ? "neutral" : ending ? "danger" : "accent",
    lines: [
      !e.licensed
        ? "No license installed"
        : e.state === "expired"
          ? `License ended ${ends}`
          : e.state === "grace"
            ? `License ended ${ends}; ${plural(e.grace_days_left ?? 0, "day")} of grace left`
            : ends
              ? `License ends ${ends}`
              : "Licensed, no end date",
      targets && targets.max > 0 ? `${targets.used.toLocaleString("en")} of ${targets.max.toLocaleString("en")} active targets` : "",
    ].filter(Boolean),
    action: "Open licensing",
  };
}
