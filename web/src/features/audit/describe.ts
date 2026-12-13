/* An audit entry told as a sentence with names and links: "Maya Okafor
   approved the full scan of Patient portal". One formatter for the Audit log
   and a target's Activity tab. The log keeps ids and an email; the API adds
   the names they have now (GET /audit). */
import { FINDING_STATUS, PRIORITY, REPORT_KIND, ROLE_LABEL, SCAN_PROFILE, auditActionLabel } from "@/lib/labels";
import { scanPath, targetPath } from "@/lib/nav";
import type { FindingStatus, NamedAuditEntry, Priority, ReportKind, ScanProfile } from "@/lib/types";

import { actorLabel } from "./actor";

/** A piece of a sentence: words, or a name that links to its page. */
export type Piece = string | { text: string; to?: string };

export interface AuditSentence {
  /** Who did it: a person's name, their email when the name is unknown, or
   *  "RiftScope" for what the system did by itself. */
  who: string;
  /** What they did, starting lower case: "approved the full scan of ", link. */
  did: Piece[];
}

const str = (v: unknown): string => (typeof v === "string" ? v : typeof v === "number" ? String(v) : "");
const num = (v: unknown): number => (typeof v === "number" ? v : 0);
/** "owasp_top10 2025 A05:2025" as a person reads it, each of a list of them. */
const filedUnder = (v: unknown): string =>
  (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [])
    .map((x) => x.replace(/^owasp_top10 /, "Top 10 ").replace(/^owasp_api_top10 /, "API Top 10 ").replace(/^owasp_llm_top10 /, "LLM Top 10 ").replace(/^owasp_agentic_top10 /, "Agentic Top 10 ").replace(/^owasp_aitg /, "AI Testing Guide "))
    .join(", ") || "nothing";
const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("en")} ${n === 1 ? one : many}`;
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const joined = (parts: string[]): string =>
  parts.length < 2 ? parts.join("") : `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`;

const RETENTION_CLASS: Record<string, string> = {
  proof: "proof",
  report: "reports",
  finding: "findings",
  ai_log: "AI logs",
};
/** {proof: 90, report: 0, …} as "proof 90 days, reports kept, …". */
function retentionPeriods(to: unknown): string {
  const days = (to && typeof to === "object" ? to : {}) as Record<string, unknown>;
  return Object.entries(RETENTION_CLASS)
    .map(([key, label]) => {
      const n = Number(days[key]) || 0;
      return n > 0 ? `${label} ${plural(n, "day")}` : `${label} kept`;
    })
    .join(", ");
}

const REMOVED_KIND: Record<string, [string, string?]> = {
  exchanges: ["kept request"],
  screenshots: ["screenshot"],
  attachments: ["attached file"],
  reports: ["report"],
  findings: ["finding"],
  decisions: ["AI decision"],
  steps: ["AI step"],
  conversations: ["AI conversation"],
  messages: ["AI message"],
  backups: ["backup"],
};
/** {exchanges: 2, screenshots: 0} as "2 kept requests". */
function retentionRemoved(removed: unknown): string {
  const counts = (removed && typeof removed === "object" ? removed : {}) as Record<string, unknown>;
  const parts = Object.entries(counts)
    .filter(([, n]) => Number(n) > 0)
    .map(([kind, n]) => {
      const [one, many] = REMOVED_KIND[kind] ?? [kind.replace(/s$/, "")];
      return plural(Number(n), one, many);
    });
  return joined(parts) || "nothing";
}
/** A note a person typed, cut to a line and quoted. */
const quote = (s: string, max = 120) => `“${s.length > max ? `${s.slice(0, max - 1).trimEnd()}…` : s}”`;
const status = (v: unknown) =>
  FINDING_STATUS[str(v) as FindingStatus]?.label.toLowerCase() ?? str(v).replace(/_/g, " ");

/** The thing an entry is about, named and linked to its page. */
function entity(e: NamedAuditEntry): Piece | null {
  const id = e.entity_id;
  const name = e.entity_name ?? "";
  switch (e.entity_type) {
    case "finding":
      return { text: name ? `“${name}”` : "a finding", to: `/findings/${id}` };
    case "target":
      return { text: name || e.target_name || "a target", to: targetPath("", id) };
    case "project":
    case "engagement":
      return { text: name || e.project_name || "a project", to: `/projects/${id}` };
    case "scan":
      return { text: "a scan", to: scanPath(id) };
    case "organization":
      return { text: name || "an organization", to: `/admin/organizations?org=${id}` };
    case "user":
      return { text: name || str(e.details.email) || "an account" };
    case "ai_proposal":
      return { text: name ? `“${name}”` : "an AI proposal", to: "/admin/ai" };
    default:
      return name ? { text: name } : null;
  }
}

function target(e: NamedAuditEntry): Piece | null {
  if (!e.target_id) return null;
  return { text: e.target_name || "a target", to: targetPath("", e.target_id) };
}

function project(e: NamedAuditEntry): Piece | null {
  if (!e.project_id) return null;
  return { text: e.project_name || "a project", to: `/projects/${e.project_id}` };
}

/** " of Patient portal", " on Patient portal": the target, when the entry names one. */
function onTarget(e: NamedAuditEntry, word = "of"): Piece[] {
  const t = target(e);
  return t ? [` ${word} `, t] : [];
}

/** "the full scan" or "a full scan", linked to the scan's page. */
function scan(e: NamedAuditEntry, article: "a" | "the"): Piece {
  const profile = SCAN_PROFILE[str(e.details.profile) as ScanProfile]?.label.toLowerCase();
  const text = profile ? `${article} ${profile} scan` : `${article} scan`;
  return e.entity_type === "scan" && e.entity_id ? { text, to: scanPath(e.entity_id) } : text;
}

export function auditSentence(e: NamedAuditEntry): AuditSentence {
  const d = e.details;
  const who = actorLabel(e) || "RiftScope";
  const it = entity(e);
  const thing: Piece[] = it ? [it] : [];
  const did = (...pieces: (Piece | Piece[] | null | false | undefined)[]): AuditSentence => ({
    who,
    did: pieces.flat().filter((p): p is Piece => !!p),
  });
  const action = e.action.replace(/^engagement\./, "project.");

  switch (action) {
    // Signing in and out.
    case "auth.login": {
      const factor =
        d.second_factor === "totp" ? " and a code" : d.second_factor === "recovery_code" ? " and a recovery code" : "";
      const how =
        d.method === "sso"
          ? "signed in with single sign-on"
          : d.method === "saml"
            ? "signed in with SAML"
            : factor
              ? "signed in with a password"
              : "signed in";
      return did(how + factor);
    }
    case "auth.logout":
      return did("signed out");
    case "auth.sessions_end":
      return did(
        d.which === "others" ? "ended their other sessions" : "ended one of their other sessions",
        typeof d.ended === "number" && d.ended > 1 ? ` (${d.ended})` : "",
      );
    case "upload.scan_refused":
      // The operator's scanner reported an uploaded file; nothing was stored.
      return did("uploaded a file the scanner reported: it was refused", str(d.what) ? ` (${str(d.what)})` : "");
    case "upload.scan_failed":
      // Written once an hour for the same person; uploads are refused while the scanner fails.
      return did("could not upload: the scanner for uploaded files failed");
    case "access.refused":
      // A request the role does not allow, or one only a signed-in person may make that came with an API token.
      // Written once an hour for the same account at the same route.
      return did(
        "was refused ",
        str(d.route) || "a request",
        d.why === "token" ? ": only a signed-in person may, and this came with an API token" : str(d.needs) ? `: it needs ${str(d.needs)}` : "",
      );
    case "auth.login_failed":
      if (d.reason === "temporary_password_expired")
        return { who: e.entity_name || who, did: ["could not sign in: the temporary password had expired"] };
      return { who: str(d.email) || e.entity_name || who, did: ["could not sign in: wrong password"] };
    case "auth.client_throttled":
      return {
        who: "A client",
        did: [`was held after ${num(d.failures)} failed sign-ins in ${num(d.window_minutes)} minutes`],
      };
    case "auth.second_factor_failed":
      return { who: str(d.email) || e.entity_name || who, did: ["entered a wrong second-factor code"] };
    case "auth.lockout":
      return { who: str(d.email) || e.entity_name || who, did: ["was locked out after too many failed sign-ins"] };
    case "auth.login_refused":
      return {
        who: str(d.email) || e.entity_name || who,
        did: [
          d.reason === "sso_no_group"
            ? "was refused at sign-in: in none of the mapped groups"
            : "was refused at sign-in: the license does not allow the role their groups give",
        ],
      };
    case "user.password_change":
      return did("changed their password");
    case "user.sso_link":
      return did(d.via === "saml" ? "linked their account to SAML sign-in" : "linked their account to single sign-on");
    case "user.second_factor_enrol":
      return did("set up a second factor");
    case "user.second_factor_disable":
      return did("turned their second factor off");
    case "user.recovery_codes_renew":
      return did("made new recovery codes");
    case "user.second_factor_reset":
      return did("reset the second factor of ", thing, d.unlocked ? " and lifted its lock" : "");
    case "sign_in.group_mapping_change":
      return did("changed which groups give which role");

    // People.
    case "user.create":
      return did("added ", thing, ` as ${ROLE_LABEL[str(d.role)] ?? str(d.role)}`);
    case "user.role_change":
      return did(
        "made ",
        thing,
        ` ${ROLE_LABEL[str(d.to)] ?? str(d.to)} (was ${ROLE_LABEL[str(d.from)] ?? str(d.from)})`,
        d.via === "group_mapping" ? ` by the group ${str(d.group)}` : "",
      );
    case "user.role_kept":
      return did("kept ", thing, " an administrator: the last active one, whatever the groups say");
    case "user.organization_change":
      return did(d.to ? "changed the organization " : "unpinned ", thing, d.to ? " sees" : " from an organization");
    case "user.activate":
      return did("re-enabled ", thing);
    case "user.deactivate":
      return did("disabled ", thing);
    case "user.delete":
      // Entries written before addresses were left out of the log name it.
      return did("deleted the account of ", str(d.email) || "someone who had done no work here");
    case "user.erase":
      return did("erased the personal data of an account");
    case "user.personal_data_export":
      return d.own
        ? did("took the file of what is held about them")
        : did("took the file of what is held about ", thing.length ? thing : "an account");
    case "organization.delete":
      return did(`deleted the organization ${str(d.name)} with ${plural(list(d.projects).length, "project")}`);
    case "retention.set":
      return did("set how long data is kept: ", retentionPeriods(d.to));
    case "retention.sweep":
      return did(
        `removed ${retentionRemoved(d.removed)} past the retention period of ${plural(Number(d.days) || 0, "day")}`,
        d.class === "backup" || !thing.length ? "" : " from ",
        d.class === "backup" ? "" : thing,
      );
    case "user.password_reset":
      if (d.via === "command_line")
        return { who: "Someone at the server's shell", did: ["made a new temporary password for ", ...thing] };
      return did("reset the password of ", thing, d.unlocked ? " and lifted its lock" : "");
    case "user.sessions_end":
      return did("ended the sessions of ", thing, ": they sign in again");
    case "user.sessions_end_all":
      return did("ended everyone's sessions: every account but theirs signs in again");
    case "api_token.create":
      return did("created an API token");
    case "api_token.revoke":
      return did("revoked an API token");

    // Organizations and projects.
    case "organization.create":
      return did("added the organization ", thing);
    case "organization.update":
      return did("updated the organization ", thing);
    case "project.create":
      return did("created ", thing);
    case "project.update":
      return did("edited the details of ", thing);
    case "project.activate":
      return num(d.version)
        ? did("activated ", thing, `, its authorization on record as version ${num(d.version)}`)
        : did("activated ", thing);
    case "project.authorization_amend":
      return did("amended the authorization of ", thing, `: version ${num(d.version)} is in force`);
    case "project.close":
      return did("closed ", thing);
    case "project.halt":
      return did("halted the testing of ", thing, str(d.reason) ? `: “${str(d.reason)}”` : "");
    case "project.resume":
      return did("lifted the halt on the testing of ", thing);
    case "project.delete":
      return did("deleted the project ", str(d.name) || "");
    case "sample.create":
      return did("made the sample project, with no RoE and no ownership proof, around the practice target ", str(d.practice_target) || "");
    case "sample.delete":
      return did("removed the sample project");
    case "project.roe_upload":
      return did("uploaded the Rules of Engagement of ", thing);
    case "project.destructive_authorize":
      return did("recorded that the RoE of ", thing, " allows destructive testing");
    case "project.destructive_revoke":
      return did("switched off destructive testing for ", thing);
    case "project.audit_pack":
      return did("downloaded the audit pack of ", thing);
    case "report.generate": {
      const kind = REPORT_KIND[str(d.kind) as ReportKind]?.label.toLowerCase() ?? "report";
      return did(`generated ${/^[aeiou]/.test(kind) ? "an" : "a"} ${kind} of `, project(e) ?? thing);
    }

    // What holds the records to what they were (docs/adr/0011, 0012).
    case "audit.checkpoint":
      return did(
        d.chain_ok === false
          ? `found the audit log changed, and signed that as checkpoint ${num(d.seq)}`
          : `verified the audit log up to entry #${num(d.through_id)} and signed checkpoint ${num(d.seq)}`,
      );
    case "report.changed":
      return did("was refused a report that is no longer the file that was stored", project(e) && " · ", project(e));
    case "report.manifest":
      return did("took the signed manifest of a released report", project(e) && " of ", project(e));
    case "evidence.changed":
      return did("opened proof that was changed after it was stored", onTarget(e, "on"));

    // Targets.
    case "target.create":
      return did("added the target ", thing);
    case "target.update":
      return did("edited ", thing);
    case "target.delete":
      return did("deleted the target ", str(d.label) || str(d.base_url));
    case "target.ready":
      return did("marked ", thing, " ready to scan");
    case "target.verification_revoke":
      return did("revoked the verification of ", thing);
    case "target.verify.letter_upload":
      return did(num(d.covers) > 1 ? `uploaded a signed letter for ${plural(num(d.covers), "target")}, ` : "uploaded a signed letter for ", thing);
    case "target.verify.letter_approve":
      // With the policy's second approver switched off, one's own letter: said, never implied.
      return did(
        "approved the signed letter for ",
        thing,
        d.second_approver === false ? ", their own submission: no second approver was required" : "",
      );
    case "target.verify.dns_txt":
    case "target.verify.well_known":
      return did(
        d.outcome === "verified" ? "verified " : "tried to verify ",
        thing,
        action.endsWith("dns_txt") ? " by DNS" : " by its well-known file",
        d.outcome === "verified" ? "" : ": it did not check out",
      );
    case "target.scan_settings.update":
      return did("changed the scan settings of ", thing);
    case "target.auth.update":
      return did("changed how scans sign in to ", thing);
    case "target.auth.clear":
      return did("removed the sign-in of ", thing);
    case "target.auth.test":
      return did("tested the sign-in of ", thing, d.ok ? ": it worked" : ": it failed");
    case "target.identity.add":
      return did(`added the account “${str(d.label)}” to `, thing);
    case "target.identity.update":
      return did(`changed the account “${str(d.label)}” of `, thing);
    case "target.identity.remove":
      return did(`removed the account “${str(d.label)}” from `, thing);
    case "target.identity.test":
      return did(`tested the account “${str(d.label)}” of `, thing, d.ok ? ": it worked" : ": it failed");
    case "target.preflight.allowed":
      return did("checked ", thing, ": it can be scanned now");
    case "target.preflight.blocked":
      return did("checked ", thing, ": it cannot be scanned now");

    // Scans.
    case "scan.plan":
      return did("planned ", scan(e, "a"), onTarget(e));
    case "scan.approve":
      return did("approved ", scan(e, "the"), onTarget(e));
    case "scan.reject":
      return did("rejected ", scan(e, "the"), onTarget(e), str(d.note).trim() ? `: ${quote(str(d.note).trim())}` : "");
    case "scan.stop":
      return did("stopped ", scan(e, "the"), onTarget(e));
    case "scan.scheduled":
      return did("started a scheduled scan", onTarget(e));
    case "scan.blocked":
      return { who: "The gate", did: ["refused ", scan(e, "a"), ...onTarget(e)] };
    case "scan.executed": {
      const st = str(d.status);
      const run: Piece[] = [scan(e, "the"), ...onTarget(e)];
      if (st === "completed") {
        const fresh = num(d.findings_new);
        return {
          who: "RiftScope",
          did: ["finished ", ...run, `: ${plural(num(d.findings_total), "finding")}${fresh ? `, ${fresh.toLocaleString("en")} new` : ""}`],
        };
      }
      if (st === "failed") return { who: "RiftScope", did: ["could not finish ", ...run] };
      if (st === "killed") return { who: "The kill switch", did: ["halted ", ...run] };
      if (st === "cancelled") return { who: "RiftScope", did: ["stopped ", ...run] };
      return { who: "RiftScope", did: ["ran ", ...run] };
    }
    case "pentest.start":
      return did("started a pentest", onTarget(e));
    case "pentest.round_review": {
      const round = num(d.round) ? `round ${num(d.round)}` : "a round";
      const outcome = d.outcome === "follow_up" ? " for follow-up" : d.outcome === "inconclusive" ? " as inconclusive" : "";
      return did(outcome ? "marked " : "reviewed ", round, outcome, onTarget(e, "on"));
    }
    case "pentest.review_check": {
      const round = num(d.round) ? `round ${num(d.round)}` : "a round";
      const verb = d.decision === "agree" ? "agreed with" : d.decision === "return" ? "returned" : "checked";
      return did(verb, " the review of ", round, onTarget(e, "on"), d.decision === "return" ? " for revision" : "");
    }
    case "pentest.close":
      return did("closed the pentest", onTarget(e));
    case "pentest.blocked":
      return { who: "The gate", did: ["refused a pentest", ...onTarget(e)] };
    case "killswitch.engage":
      return did("halted all scanning", str(d.reason).trim() ? `: ${quote(str(d.reason).trim())}` : "");
    case "killswitch.resume":
      return did("resumed scanning");

    // Findings.
    case "finding.manual_create":
      return did("recorded ", str(d.title) ? `“${str(d.title)}”` : thing, onTarget(e, "on"));
    case "finding.update": {
      const changed = Array.isArray(d.changed) ? (d.changed as string[]) : [];
      // Confirming is the person's sign-off; taking it back withdraws it.
      const signed = d.sign_off === "given" ? " and signed it off" : d.sign_off === "withdrawn" ? ", which withdrew its sign-off" : "";
      if (d.from !== d.to && d.to) return did("moved ", thing, ` from ${status(d.from)} to ${status(d.to)}${signed}`);
      if (changed.includes("assignee_id")) return did("assigned ", thing);
      if (changed.includes("priority")) return did("changed the priority of ", thing);
      if (changed.includes("fix_note")) return did("wrote the fix note of ", thing);
      return did("updated ", thing);
    }
    case "finding.severity_confirm": {
      const score = typeof d.score === "number" ? ` at ${d.score.toFixed(1)}` : "";
      const priority = PRIORITY[str(d.priority) as Priority]?.label;
      return did("confirmed the rating of ", thing, score, priority ? `, ${priority}` : "");
    }
    case "finding.sign_off":
      return did("signed off ", thing, d.from === d.to ? "" : `, which confirmed it`);
    case "finding.risk_accept":
      return did("accepted the risk of ", thing, str(d.reason).trim() ? `: ${quote(str(d.reason).trim())}` : "");
    case "finding.risk_acceptance_expired":
      return { who: "RiftScope", did: ["reopened ", ...thing, ": its risk acceptance ran out"] };
    case "finding.retest_start":
      return did("started a retest of ", thing);
    case "finding.retest_done":
      return { who: "A retest", did: [d.reproduced ? "found " : "no longer found ", ...thing] };
    case "finding.retest_by_hand": {
      const came = str(d.outcome) === "fixed" ? "fixed" : str(d.outcome) === "still_there" ? "still there" : "could not tell";
      return did("retested ", thing, ` by hand: ${came}`);
    }
    case "finding.retest_plan":
      return did("planned a retest of ", thing);
    case "retest_round.start":
      return did(`started a retest round of ${plural(num(d.findings), "finding")} in `, project(e) ?? thing);
    case "retest_round.resume":
      return did("took up a retest round again in ", project(e) ?? thing);
    case "finding.issue_create":
      return did("created an issue for ", thing);
    case "finding.issue_unlink":
      return did("unlinked the issue of ", thing);
    case "finding.fix_claimed_by_tracker":
      return { who: "The issue tracker", did: ["claimed a fix for ", ...thing] };
    case "finding.compliance_map":
      return did("mapped ", thing, " to compliance controls");
    case "finding.mappings": {
      // Filed again under the lists: by a scan that changed what it is, by a
      // person who did, or because a person asked for this release's tables.
      const why = str(d.why);
      const how = why === "tables" ? " under this release's tables" : why === "edit" ? " after changing what it is" : "";
      const moved = `: ${filedUnder(d.before)} → ${filedUnder(d.after)}`;
      if (why === "scan") return { who: "A scan", did: ["filed ", ...thing, " again", moved] };
      return did("filed ", thing, ` again${how}`, moved);
    }
    case "project.mappings_reissue":
      return did(
        `filed the findings of `,
        project(e) ?? thing,
        ` again under this release's tables: ${plural(num(d.moved), "finding")} moved`,
        num(d.never_issued) ? `, ${plural(num(d.never_issued), "finding")} filed for the first time` : "",
      );
    case "suppression_rule.create":
      return did("added the false-positive rule ", str(d.title) ? `“${str(d.title)}”` : "");
    case "suppression_rule.update":
      return did("changed the false-positive rule ", str(d.title) ? `“${str(d.title)}”` : "");
    case "suppression_rule.delete":
      return did("deleted the false-positive rule ", str(d.title) ? `“${str(d.title)}”` : "");

    // AI agents.
    case "ai.propose":
      return did("asked an AI agent for ", thing);
    case "ai.approve":
      return did("approved ", thing);
    case "ai.reject":
      return did("rejected ", thing);
    case "ai_settings.update":
      return did("changed the AI settings");
    case "resolution.promote":
      return did(`filed fix guidance for ${str(d.cwe) || "a weakness"} in the resolution library`);

    default: {
      // Settings, licensing and the like: the action's own name, and what it is about.
      const label = auditActionLabel(e.action).toLowerCase();
      return did(label, it ? [" · ", it] : []);
    }
  }
}

/** The whole sentence as plain text: for a title, a test or a search. */
export function sentenceText(s: AuditSentence, withWho = true): string {
  const did = s.did.map((p) => (typeof p === "string" ? p : p.text)).join("");
  return withWho ? `${s.who} ${did}` : did.charAt(0).toUpperCase() + did.slice(1);
}

/** Everything the entry recorded, "key: value" for each, for the line under
 *  the sentence (cut to two lines until opened). Ids and hashes are left to
 *  the export: nothing a person reads. */
export function auditDetails(d: Record<string, unknown>): string {
  return Object.entries(d)
    .filter(([k]) => !/(^|_)(id|sha256)$/.test(k))
    .map(([k, v]) => [k.replace(/_/g, " "), detailValue(v)] as const)
    .filter(([, v]) => v !== "")
    .map(([k, v]) => `${k}: ${v}`)
    .join(" · ");
}

function detailValue(v: unknown): string {
  if (v === null || v === undefined) return "";
  if (Array.isArray(v)) return v.map((x) => (typeof x === "object" ? JSON.stringify(x) : String(x))).join(", ");
  if (typeof v === "object") {
    return Object.entries(v)
      .filter(([, n]) => n !== 0 && n !== "" && n !== null && n !== undefined)
      .map(([k, n]) => `${k} ${typeof n === "object" ? JSON.stringify(n) : String(n)}`)
      .join(", ");
  }
  return String(v);
}

/** Sign-ins, sign-outs, failed sign-ins and lockouts: what "Hide sign-ins" leaves out. */
export const isSignIn = (action: string) => action.startsWith("auth.");
