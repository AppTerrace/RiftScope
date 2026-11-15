import { ArrowRight, ArrowUpRight } from "lucide-react";
import { Link } from "react-router-dom";

import { Badge, Kbd, Panel, PanelHeader } from "@/components/ui";
import { cn } from "@/lib/cn";
import type { Role } from "@/lib/types";
import { modKey } from "@/lib/useHotkeys";

/* ── Roles ───────────────────────────────────────────────────────── */

const ROLES: { role: Role; label: string; body: string }[] = [
  {
    role: "Admin",
    label: "Admin",
    body: "Runs the workspace: users, client organizations, licenses and notifications. Can do everything a lead can, and is the only role that can delete a project.",
  },
  {
    role: "Lead",
    label: "Lead",
    body: "Runs assessments: opens projects, adds and verifies targets, approves scans, triages findings, generates reports and reads the audit log.",
  },
  {
    role: "Tester",
    label: "Tester",
    body: "Does the testing: plans and runs scans on verified targets, records findings with evidence and generates reports.",
  },
  {
    role: "Developer",
    label: "Developer",
    body: "Fixes what was found: reads findings, moves them through the fix and marks a fix ready for retest.",
  },
  {
    role: "ClientViewer",
    label: "Client viewer",
    body: "Follows the work for one organization: reads its projects, findings and reports. Cannot change anything.",
  },
];

export function RolesOverview({ current }: { current: Role }) {
  return (
    <Panel>
      <PanelHeader eyebrow="Roles" title="Who does what" />
      <ul className="grid grid-cols-1 divide-y divide-border sm:grid-cols-2 sm:divide-y-0 lg:grid-cols-5 lg:divide-x">
        {ROLES.map((r) => (
          <li
            key={r.role}
            className={cn("px-3.5 py-3.5 sm:border-b sm:border-border lg:border-b-0", r.role === current && "bg-accent-weak/60")}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-medium text-fg">{r.label}</span>
              {r.role === current && (
                <Badge tone="inverse" mono>
                  You
                </Badge>
              )}
            </div>
            <p className="mt-1 text-xs leading-relaxed text-fg-muted">{r.body}</p>
          </li>
        ))}
      </ul>
    </Panel>
  );
}

/* ── How an assessment works ─────────────────────────────────────── */

interface Stage {
  n: string;
  title: string;
  body: string;
  who: string;
  to: string;
  /** Opening the page needs this permission. */
  permission: string;
}

const STAGES: Stage[] = [
  {
    n: "01",
    title: "Organization",
    body: "Add the client you are assessing for. A client viewer is tied to one organization and sees only its work.",
    who: "Admin",
    to: "/organizations",
    permission: "orgs:manage",
  },
  {
    n: "02",
    title: "Project",
    body: "Open a project, upload the signed Rules of Engagement and set the authorization window. Nothing is scanned outside that window.",
    who: "Admin · Lead",
    to: "/projects",
    permission: "projects:read",
  },
  {
    n: "03",
    title: "Targets",
    body: "Add the assets in scope and prove you own them: a DNS TXT record, a /.well-known token or a signed letter. A mobile app is analysed from its file instead.",
    who: "Admin · Lead",
    to: "/targets",
    permission: "targets:read",
  },
  {
    n: "04",
    title: "Scan",
    body: "Plan a scan, have a person approve it, and the engine runs it. The gate is checked again at every step, and the kill switch on Scans stops everything at once.",
    who: "Admin · Lead · Tester",
    to: "/scans",
    permission: "targets:read",
  },
  {
    n: "05",
    title: "Findings",
    body: "Confirm what the scan found, assign it, fix it and retest. Each finding carries its evidence and how to fix it.",
    who: "Everyone reads · Lead, Developer triage",
    to: "/findings",
    permission: "findings:read",
  },
  {
    n: "06",
    title: "Report",
    body: "Generate a report from the project page. Everyone on the project, clients included, downloads it from there.",
    who: "Admin · Lead · Tester generate",
    to: "/projects",
    permission: "reports:read",
  },
];

export function AssessmentFlow({ can }: { can: (permission: string) => boolean }) {
  return (
    <Panel>
      <PanelHeader eyebrow="Workflow" title="How an assessment works" />
      <ol className="divide-y divide-border">
        {STAGES.map((s) => {
          const open = can(s.permission);
          const body = (
            <>
              <span className="w-6 shrink-0 font-mono text-2xs leading-5 text-fg-subtle">{s.n}</span>
              <span className="min-w-0 flex-1">
                <span className="block text-sm font-medium text-fg">{s.title}</span>
                <span className="block text-xs leading-relaxed text-fg-muted">{s.body}</span>
              </span>
              <span className="hidden shrink-0 text-right text-2xs text-fg-subtle sm:block sm:w-56">{s.who}</span>
              {open ? (
                <ArrowUpRight className="mt-0.5 size-3.5 shrink-0 text-fg-subtle group-hover:text-fg" aria-hidden />
              ) : (
                <span aria-hidden className="w-3.5 shrink-0" />
              )}
            </>
          );
          return (
            <li key={s.n}>
              {open ? (
                <Link to={s.to} className="group flex items-start gap-3 px-3.5 py-3 hover:bg-surface-hover focus-visible:outline-offset-[-2px]">
                  {body}
                </Link>
              ) : (
                <div className="flex items-start gap-3 px-3.5 py-3">{body}</div>
              )}
            </li>
          );
        })}
      </ol>
      <p className="border-t border-border px-3.5 py-2.5 text-xs text-fg-muted">
        A target can be scanned only when its ownership is verified, the signed Rules of Engagement are on file and the
        window is open. Until then the engine has nothing it is allowed to reach.
      </p>
    </Panel>
  );
}

/* ── Finding lifecycle ───────────────────────────────────────────── */

const MAIN_PATH = ["Open", "Confirmed", "Assigned", "In progress", "Fix claimed", "Retesting", "Closed"];

const SIDE_PATHS: { status: string; body: string }[] = [
  { status: "False positive", body: "Not a real issue. It can become a rule so it is not raised again for that organization." },
  { status: "Risk accepted", body: "Kept on purpose, with an approver and an expiry date." },
  { status: "Reopened", body: "The retest still found it, or it came back after closing." },
];

export function FindingLifecycle() {
  return (
    <Panel>
      <PanelHeader eyebrow="Findings" title="The life of a finding" />
      <div className="px-3.5 py-3.5">
        <ol className="flex flex-wrap items-center gap-x-1.5 gap-y-2" aria-label="Usual path of a finding">
          {MAIN_PATH.map((s, i) => (
            <li key={s} className="flex items-center gap-1.5">
              <Badge tone={s === "Closed" ? "inverse" : "outline"} mono>
                {s}
              </Badge>
              {i < MAIN_PATH.length - 1 && <ArrowRight className="size-3 text-fg-subtle" aria-hidden />}
            </li>
          ))}
        </ol>
        <p className="mt-3 text-xs leading-relaxed text-fg-muted">
          A developer marks a fix as claimed when it is shipped; a retest then closes the finding or reopens it.
        </p>
      </div>
      <dl className="divide-y divide-border border-t border-border">
        {SIDE_PATHS.map((p) => (
          <div key={p.status} className="flex items-center gap-3 px-3.5 py-2">
            <dt className="w-32 shrink-0">
              <Badge mono>{p.status}</Badge>
            </dt>
            <dd className="text-xs text-fg-muted">{p.body}</dd>
          </div>
        ))}
      </dl>
    </Panel>
  );
}

/* ── For clients ─────────────────────────────────────────────────── */

export function ForClients() {
  return (
    <Panel>
      <PanelHeader eyebrow="Clients" title="If you are a client" />
      <ul className="divide-y divide-border text-sm">
        <li className="px-3.5 py-2.5">
          <span className="font-medium text-fg">Projects</span>
          <span className="block text-xs text-fg-muted">
            The assessments run for your organization, with their scope and authorization window.
          </span>
        </li>
        <li className="px-3.5 py-2.5">
          <span className="font-medium text-fg">Findings</span>
          <span className="block text-xs text-fg-muted">
            What was found, how severe it is, the evidence, how to fix it and where the fix stands.
          </span>
        </li>
        <li className="px-3.5 py-2.5">
          <span className="font-medium text-fg">Reports</span>
          <span className="block text-xs text-fg-muted">Download the reports on each project page.</span>
        </li>
      </ul>
      <p className="border-t border-border px-3.5 py-2.5 text-xs text-fg-muted">
        Your access is read-only and limited to your organization. To change scope, dates or a finding, contact the lead
        on your project.
      </p>
    </Panel>
  );
}

/* ── Tips ────────────────────────────────────────────────────────── */

export function Tips() {
  const rows: [string[], string][] = [
    [[modKey, "K"], "Search pages, projects, targets and findings"],
    [["G", "O"], "Go to a page: G, then the letter shown next to it in the sidebar"],
    [["?"], "See every keyboard shortcut"],
    [["["], "Collapse or expand the sidebar"],
  ];
  return (
    <Panel>
      <PanelHeader eyebrow="Tips" title="Getting around" />
      <dl className="divide-y divide-border">
        {rows.map(([keys, label]) => (
          <div key={label} className="flex items-center gap-3 px-3.5 py-2">
            <dt className="flex w-20 shrink-0 gap-0.5">
              {keys.map((k) => (
                <Kbd key={k}>{k}</Kbd>
              ))}
            </dt>
            <dd className="text-xs text-fg-muted">{label}</dd>
          </div>
        ))}
      </dl>
    </Panel>
  );
}
