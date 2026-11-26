import { useQuery } from "@tanstack/react-query";
import { ArrowUpRight, Check } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";

import { Button, InfoTip, Panel, PanelHeader } from "@/components/ui";
import { useTargets, useUsers } from "@/features/approvals/queries";
import { useAuth } from "@/features/auth/useAuth";
import { api } from "@/lib/api";
import { cn } from "@/lib/cn";
import type { AuthConfig, Organization, Project, ScanRow } from "@/lib/types";

interface Step {
  key: string;
  title: string;
  /** How, for its ⓘ. */
  how: string;
  done: boolean;
  to?: string;
  /** Not needed to work: it can be skipped. */
  optional?: boolean;
}

const SKIPPED_KEY = "rs-setup-skipped";

function readSkipped(): string[] {
  try {
    const raw = JSON.parse(localStorage.getItem(SKIPPED_KEY) ?? "[]");
    return Array.isArray(raw) ? raw.filter((k): k is string => typeof k === "string") : [];
  } catch {
    return [];
  }
}

function writeSkipped(keys: string[]) {
  try {
    localStorage.setItem(SKIPPED_KEY, JSON.stringify(keys));
  } catch {
    /* storage may be unavailable: the step is skipped for this visit */
  }
}

/** The first things an administrator sets up. An optional step (single
 *  sign-on) can be skipped; once every required step is done the panel goes
 *  away, whatever is left of the optional ones. Shown to admins only. */
export function SetupChecklist({ projects, scans }: { projects: Project[] | undefined; scans: ScanRow[] | undefined }) {
  const { can } = useAuth();
  const users = useUsers(can("users:read"));
  const targets = useTargets(can("targets:read"));
  const orgs = useQuery({
    queryKey: ["organizations"],
    queryFn: () => api.get<Organization[]>("/organizations"),
    enabled: can("orgs:manage"),
  });
  const config = useQuery({ queryKey: ["auth-config"], queryFn: () => api.get<AuthConfig>("/auth/config") });
  const [skipped, setSkipped] = useState<string[]>(readSkipped);

  // Until everything it counts is known, it says nothing rather than something wrong.
  if (!users.data || !targets.data || !orgs.data || !config.data || !projects || !scans) return null;

  const steps: Step[] = [
    {
      key: "team",
      title: "Invite your team",
      how: "Add leads and testers, and give clients read-only access.",
      done: users.data.length > 1,
      to: "/admin/users",
    },
    {
      key: "sso",
      title: "Connect single sign-on",
      how: "Set RS_OIDC_ISSUER, the client ID and the secret on the API. Optional: people can sign in with a password.",
      done: config.data.oidc_enabled,
      optional: true,
    },
    {
      key: "org",
      title: "Add a client organization",
      how: "The organization you assess for.",
      done: orgs.data.length > 0,
      to: "/admin/organizations",
    },
    {
      key: "project",
      title: "Open a project",
      how: "Upload the signed Rules of Engagement and set the window.",
      done: projects.some((p) => p.status === "active"),
      to: "/projects",
    },
    {
      key: "target",
      title: "Verify a target",
      how: "Prove ownership by DNS TXT, a /.well-known token or a signed letter.",
      done: targets.data.some((t) => t.verification_status === "verified"),
      to: "/targets",
    },
    {
      key: "scan",
      title: "Run the first scan",
      how: "Plan it, have it approved, and let the engine run.",
      done: scans.some((s) => s.status === "completed"),
      to: "/scans",
    },
  ];
  const required = steps.filter((s) => !s.optional);
  if (required.every((s) => s.done)) return null;
  const shown = steps.filter((s) => !(s.optional && skipped.includes(s.key)));
  const done = shown.filter((s) => s.done).length;

  const skip = (key: string) => {
    const next = [...new Set([...skipped, key])];
    writeSkipped(next);
    setSkipped(next);
  };

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        title="Get the workspace ready"
        actions={
          <span className="font-mono text-2xs text-fg-subtle tabular-nums">
            {done}/{shown.length}
          </span>
        }
      />
      <div aria-hidden className="h-[2px] bg-surface-active">
        <div className="h-full bg-accent-line" style={{ width: `${(done / shown.length) * 100}%` }} />
      </div>
      <ul className="divide-y divide-border">
        {shown.map((s) => (
          <li key={s.key} className="flex items-center gap-2.5 px-3.5 py-2">
            <span
              className={cn(
                "grid size-4 shrink-0 place-items-center rounded-full border",
                s.done ? "border-accent-line bg-accent text-accent-fg" : "border-dashed border-border-strong",
              )}
            >
              {s.done && <Check className="size-2.5" strokeWidth={3} aria-hidden />}
            </span>
            {s.to && !s.done ? (
              <Link to={s.to} className="group inline-flex min-w-0 items-center gap-1 text-sm font-medium text-fg hover:underline">
                {s.title}
                <ArrowUpRight className="size-3.5 text-fg-subtle group-hover:text-fg" aria-hidden />
              </Link>
            ) : (
              <span className={cn("min-w-0 text-sm", s.done ? "text-fg-muted line-through decoration-fg-subtle/50" : "font-medium text-fg")}>
                {s.title}
              </span>
            )}
            {s.optional && !s.done && <span className="text-xs text-fg-subtle">Optional</span>}
            <span className="sr-only">{s.done ? "(done)" : "(to do)"}</span>
            {!s.done && (
              <span className="ml-auto flex items-center gap-2">
                {s.optional && (
                  <Button size="sm" variant="ghost" onClick={() => skip(s.key)} aria-label={`Skip ${s.title}`}>
                    Skip
                  </Button>
                )}
                <InfoTip label={`About ${s.title}`}>{s.how}</InfoTip>
              </span>
            )}
          </li>
        ))}
      </ul>
    </Panel>
  );
}
