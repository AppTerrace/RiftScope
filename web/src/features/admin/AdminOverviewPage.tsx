import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import { Badge, Panel, PanelHeader } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { FEATURES, editionLabel } from "@/features/licensing/editions";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { api } from "@/lib/api";
import { ADMIN_NAV, canSee } from "@/lib/nav";
import type { User } from "@/lib/types";
import type { LimitUsage } from "@/lib/types_ext";

type Tone = "accent" | "danger" | "neutral";

interface Area {
  id: string;
  state: string;
  tone: Tone;
  line: string;
  action: string;
}

const over = (u: LimitUsage | undefined) => !!u && u.max > 0 && u.used > u.max;
const ofMax = (u: LimitUsage, noun: string) =>
  `${u.used.toLocaleString()} of ${u.max > 0 ? u.max.toLocaleString() : "unlimited"} ${noun}`;

/** The Admin area's first page: how each part of the installation stands, in
 *  one line each, so a problem (seats over the limit, nothing sent) shows
 *  without opening every page. */
export function AdminOverviewPage() {
  const { can } = useAuth();
  const ent = useEntitlements();
  const users = useQuery({
    queryKey: ["users"],
    queryFn: () => api.get<User[]>("/users"),
    enabled: can("users:read"),
  });
  const limits = ent.data?.limits ?? {};
  const people = users.data ?? [];
  const unseeing = people.filter((u) => u.role === "ClientViewer" && u.is_active && !u.organization_id).length;
  const notificationsNeed = ent.needs("notifications");

  const areas: Record<string, Area> = {
    users: {
      id: "users",
      state: over(limits.seats) ? "Over the limit" : `${people.length.toLocaleString()} people`,
      tone: over(limits.seats) || unseeing > 0 ? "danger" : "neutral",
      line: [
        limits.seats ? ofMax(limits.seats, "tester seats in use") : `${people.length} people`,
        unseeing > 0
          ? `${unseeing} client viewer${unseeing === 1 ? "" : "s"} without an organization ${unseeing === 1 ? "sees" : "see"} nothing`
          : "",
      ]
        .filter(Boolean)
        .join(" · "),
      action: "Manage users",
    },
    organizations: {
      id: "organizations",
      state: over(limits.organizations) ? "Over the limit" : "In use",
      tone: over(limits.organizations) ? "danger" : "neutral",
      line: limits.organizations ? ofMax(limits.organizations, "organizations") : "Client organizations you assess for",
      action: "Manage organizations",
    },
    audit: {
      id: "audit",
      state: "Recording",
      tone: "accent",
      line: "Every privileged action, in a hash-chained log",
      action: "Open the audit log",
    },
    "scan-configuration": {
      id: "scan-configuration",
      state: "In use",
      tone: "neutral",
      line: "The checks, rules and probe lists every scan uses",
      action: "Edit the configuration",
    },
    ai: {
      id: "ai",
      state: "Propose-only",
      tone: "accent",
      line: ent.has("ai.models")
        ? "Model-backed proposals; a person approves each one"
        : "The built-in proposer, offline; a person approves each proposal",
      action: "Open AI agents",
    },
    notifications: {
      id: "notifications",
      state: notificationsNeed ? "Not sending" : "Available",
      tone: "neutral",
      line: notificationsNeed
        ? `Needs ${editionLabel(notificationsNeed)}. Channels can be kept; nothing is sent.`
        : "Webhook and email channels, and the delivery log",
      action: "Set up channels",
    },
    licensing: {
      id: "licensing",
      state: ent.data?.edition_label ?? "…",
      tone: ent.data && !ent.data.licensed ? "neutral" : "accent",
      line: [
        ent.data?.licensed ? "Licensed" : "No license installed",
        limits.active_targets ? ofMax(limits.active_targets, "active targets") : "",
      ]
        .filter(Boolean)
        .join(" · "),
      action: "Open licensing",
    },
  };

  const shown = ADMIN_NAV.slice(1).filter((n) => canSee(n, can) && areas[n.id]);
  const attention = shown.filter((n) => areas[n.id]!.tone === "danger").length;
  const missing = can("system:manage") && ent.data ? FEATURES.filter((f) => !ent.has(f.key)) : [];

  return (
    <>
      <PageHeader
        title="Admin"
        description={
          attention > 0
            ? `How this installation stands. ${attention} ${attention === 1 ? "area needs" : "areas need"} an admin.`
            : "How this installation stands."
        }
      />
      <PageBody className="space-y-5">
        <ul aria-label="Admin areas" className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {shown.map((n) => {
            const a = areas[n.id]!;
            return (
              <li key={n.id}>
                <Panel className="flex h-full flex-col gap-2 p-4">
                  <div className="flex items-center justify-between gap-2">
                    <h2 className="flex items-center gap-2 text-sm font-medium text-fg">
                      <n.icon className="size-4 text-fg-subtle" aria-hidden />
                      {n.label}
                    </h2>
                    <Badge tone={a.tone}>{a.state}</Badge>
                  </div>
                  <p className="flex-1 text-sm text-fg-muted">{a.line}</p>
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
