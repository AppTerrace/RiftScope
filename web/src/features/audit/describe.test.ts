import { describe, expect, it } from "vitest";

import type { NamedAuditEntry } from "@/lib/types";
import { auditDetails, auditSentence, sentenceText } from "./describe";

const entry = (over: Partial<NamedAuditEntry>): NamedAuditEntry => ({
  id: 1,
  created_at: "2026-11-17T04:04:00Z",
  actor_email: "maya@example.test",
  action: "scan.approve",
  entity_type: "scan",
  entity_id: "s1",
  project_id: "p1",
  target_id: "t1",
  details: {},
  hash: "h",
  actor_name: "Maya Okafor",
  entity_name: "",
  target_name: "Patient portal",
  project_name: "Q4 External Assessment",
  ...over,
});

describe("auditSentence", () => {
  it("describes the manual round decision without quoting evidence", () => {
    const describeRound = (outcome: string) =>
      sentenceText(auditSentence(entry({
        action: "pentest.round_review", entity_type: "pentest",
        details: { round: 2, outcome, note: "private reference" },
      })));
    expect(describeRound("reviewed")).toBe("Maya Okafor reviewed round 2 on Patient portal");
    expect(describeRound("follow_up")).toBe("Maya Okafor marked round 2 for follow-up on Patient portal");
    expect(describeRound("inconclusive")).toBe("Maya Okafor marked round 2 as inconclusive on Patient portal");
  });

  it("describes an independent decision without quoting either note", () => {
    const describeCheck = (decision: string) =>
      sentenceText(auditSentence(entry({
        action: "pentest.review_check", entity_type: "pentest",
        details: { round: 2, decision, note: "private reference", verification_note: "private check" },
      })));
    expect(describeCheck("agree")).toBe("Maya Okafor agreed with the review of round 2 on Patient portal");
    expect(describeCheck("return")).toBe("Maya Okafor returned the review of round 2 on Patient portal for revision");
    expect(describeCheck("other")).toBe("Maya Okafor checked the review of round 2 on Patient portal");
  });

  it("names the person and links what they acted on", () => {
    const s = auditSentence(entry({ action: "scan.plan", details: { profile: "full" } }));
    expect(sentenceText(s)).toBe("Maya Okafor planned a full scan of Patient portal");
    expect(s.did).toContainEqual({ text: "a full scan", to: "/scans/s1" });
    expect(s.did).toContainEqual({ text: "Patient portal", to: "/targets/t1" });
    // Without the person, for a table with an Actor column.
    expect(sentenceText(s, false)).toBe("Planned a full scan of Patient portal");
  });

  it("says when someone approved their own letter, and nothing more when a second person did", () => {
    const approve = (details: Record<string, unknown>) =>
      sentenceText(
        auditSentence(entry({ action: "target.verify.letter_approve", entity_type: "target", entity_id: "t1", details })),
      );
    expect(approve({ second_approver: true })).toBe("Maya Okafor approved the signed letter for Patient portal");
    // Recorded before there was a policy: a second person, as the rule then was.
    expect(approve({})).toBe("Maya Okafor approved the signed letter for Patient portal");
    expect(approve({ second_approver: false })).toBe(
      "Maya Okafor approved the signed letter for Patient portal, their own submission: no second approver was required",
    );
  });

  it("says what the sample project went without when it was made", () => {
    const made = auditSentence(
      entry({ action: "sample.create", entity_type: "project", details: { practice_target: "http://practice:8000" } }),
    );
    expect(sentenceText(made)).toBe(
      "Maya Okafor made the sample project, with no RoE and no ownership proof, around the practice target http://practice:8000",
    );
    expect(sentenceText(auditSentence(entry({ action: "sample.delete", entity_type: "project" })))).toBe(
      "Maya Okafor removed the sample project",
    );
  });

  it("tells a finding's move in the words of its statuses", () => {
    const s = auditSentence(
      entry({
        action: "finding.update",
        entity_type: "finding",
        entity_id: "f1",
        entity_name: "SQL injection in parameter ‘q’",
        details: { from: "open", to: "confirmed", changed: ["status", "triage_note"] },
      }),
    );
    expect(sentenceText(s)).toBe("Maya Okafor moved “SQL injection in parameter ‘q’” from open to confirmed");
    expect(s.did).toContainEqual({ text: "“SQL injection in parameter ‘q’”", to: "/findings/f1" });
  });

  it("says when a move signed a finding off, or withdrew its sign-off", () => {
    const moved = (details: Record<string, unknown>) =>
      sentenceText(
        auditSentence(entry({ action: "finding.update", entity_type: "finding", entity_id: "f1", entity_name: "SQL injection", details })),
      );
    expect(moved({ from: "open", to: "confirmed", changed: ["status"], sign_off: "given" })).toBe(
      "Maya Okafor moved “SQL injection” from open to confirmed and signed it off",
    );
    expect(moved({ from: "confirmed", to: "open", changed: ["status"], sign_off: "withdrawn" })).toBe(
      "Maya Okafor moved “SQL injection” from confirmed to open, which withdrew its sign-off",
    );
    const signed = auditSentence(
      entry({
        action: "finding.sign_off",
        entity_type: "finding",
        entity_id: "f1",
        entity_name: "SQL injection",
        details: { from: "risk_accepted", to: "risk_accepted", evidence_state: "described" },
      }),
    );
    expect(sentenceText(signed)).toBe("Maya Okafor signed off “SQL injection”");
  });

  it("says what a finding was filed under before and after it was filed again", () => {
    const filed = (details: Record<string, unknown>) =>
      sentenceText(
        auditSentence(entry({ action: "finding.mappings", entity_type: "finding", entity_id: "f1", entity_name: "SQL injection", details })),
      );
    const moved = { before: ["owasp_top10 2021 A03:2021", "owasp_top10 2025 A05:2025"], after: ["owasp_top10 2021 A03:2021", "owasp_top10 2025 A04:2025"] };
    expect(filed({ ...moved, why: "tables" })).toBe(
      "Maya Okafor filed “SQL injection” again under this release's tables: Top 10 2021 A03:2021, Top 10 2025 A05:2025 → Top 10 2021 A03:2021, Top 10 2025 A04:2025",
    );
    expect(filed({ before: [], after: ["owasp_api_top10 2023 API1:2023"], why: "edit" })).toBe(
      "Maya Okafor filed “SQL injection” again after changing what it is: nothing → API Top 10 2023 API1:2023",
    );
    expect(filed({ ...moved, why: "scan", scan_id: "s1" })).toMatch(/^A scan filed “SQL injection” again: Top 10 2021/);
    expect(
      sentenceText(
        auditSentence(
          entry({ action: "project.mappings_reissue", entity_type: "project", entity_id: "p1", details: { findings: 40, moved: 2, never_issued: 1 } }),
        ),
      ),
    ).toMatch(/again under this release's tables: 2 findings moved, 1 finding filed for the first time$/);
  });

  it("says what the system did by itself, and why a scan was refused", () => {
    expect(
      sentenceText(
        auditSentence(
          entry({ action: "scan.executed", actor_email: "", actor_name: "", details: { status: "completed", findings_total: 12, findings_new: 3 } }),
        ),
      ),
    ).toBe("RiftScope finished the scan of Patient portal: 12 findings, 3 new");
    expect(sentenceText(auditSentence(entry({ action: "killswitch.engage", entity_type: "system", details: { reason: "Client reported an outage" } })))).toBe(
      "Maya Okafor halted all scanning: “Client reported an outage”",
    );
  });

  it("names people by name, and failed sign-ins by the address tried", () => {
    expect(
      sentenceText(
        auditSentence(
          entry({ action: "user.role_change", entity_type: "user", entity_id: "u2", entity_name: "Priya Raman", details: { from: "Tester", to: "Developer" } }),
        ),
      ),
    ).toBe("Maya Okafor made Priya Raman Developer (was Tester)");
    expect(
      sentenceText(auditSentence(entry({ action: "auth.lockout", actor_email: "", actor_name: "", entity_type: "user", details: { email: "tom@example.test" } }))),
    ).toBe("tom@example.test was locked out after too many failed sign-ins");
  });

  it("says whose sessions were ended, and by whom", () => {
    const mine = { entity_type: "user", entity_id: "u1", entity_name: "Maya Okafor" };
    expect(sentenceText(auditSentence(entry({ ...mine, action: "auth.sessions_end", details: { ended: 1, which: "one" } })))).toBe(
      "Maya Okafor ended one of their other sessions",
    );
    expect(sentenceText(auditSentence(entry({ ...mine, action: "auth.sessions_end", details: { ended: 3, which: "others" } })))).toBe(
      "Maya Okafor ended their other sessions (3)",
    );
    expect(
      sentenceText(
        auditSentence(entry({ action: "user.sessions_end", entity_type: "user", entity_id: "u2", entity_name: "Tom Reyes", details: { ended: 2 } })),
      ),
    ).toBe("Maya Okafor ended the sessions of Tom Reyes: they sign in again");
    expect(sentenceText(auditSentence(entry({ action: "user.sessions_end_all", entity_type: "user", entity_id: undefined, details: { ended: 14 } })))).toBe(
      "Maya Okafor ended everyone's sessions: every account but theirs signs in again",
    );
  });

  it("says a file the scanner reported, and a scanner that failed", () => {
    const upload = { entity_type: "upload", entity_id: "ab".repeat(32), entity_name: "" };
    expect(
      sentenceText(
        auditSentence(entry({ ...upload, action: "upload.scan_refused", details: { what: "attachment", size: 120, sha256: "ab".repeat(32), scanner_said: "FOUND" } })),
      ),
    ).toBe("Maya Okafor uploaded a file the scanner reported: it was refused (attachment)");
    expect(
      sentenceText(
        auditSentence(entry({ entity_type: "upload_scanner", entity_id: "scanner", entity_name: "", action: "upload.scan_failed", details: { why: "status 2" } })),
      ),
    ).toBe("Maya Okafor could not upload: the scanner for uploaded files failed");
  });

  it("says what was refused, and why", () => {
    const route = { entity_type: "route", entity_id: "POST /api/users", entity_name: "" };
    expect(
      sentenceText(
        auditSentence(
          entry({ ...route, action: "access.refused", details: { route: "POST /api/users", needs: "users:manage", role: "Tester", why: "permission" } }),
        ),
      ),
    ).toBe("Maya Okafor was refused POST /api/users: it needs users:manage");
    expect(
      sentenceText(
        auditSentence(
          entry({ ...route, action: "access.refused", details: { route: "POST /api/users", needs: "a signed-in person", role: "Admin", why: "token", via_token: "rs_ab12" } }),
        ),
      ),
    ).toBe("Maya Okafor was refused POST /api/users: only a signed-in person may, and this came with an API token");
  });

  it("says a client that was held after too many failed sign-ins", () => {
    const nobody = { actor_email: "", actor_name: "", entity_type: "user" };
    expect(
      sentenceText(
        auditSentence(
          entry({ ...nobody, action: "auth.login_failed", entity_name: "Tom Reyes", details: { during: "login", reason: "temporary_password_expired" } }),
        ),
      ),
    ).toBe("Tom Reyes could not sign in: the temporary password had expired");
    expect(
      sentenceText(
        auditSentence(entry({ ...nobody, action: "user.password_reset", entity_id: "u2", entity_name: "Tom Reyes", details: { via: "command_line" } })),
      ),
    ).toBe("Someone at the server's shell made a new temporary password for Tom Reyes");
    expect(
      sentenceText(
        auditSentence(
          entry({ ...nobody, action: "auth.client_throttled", entity_type: "client", details: { failures: 30, window_minutes: 15 } }),
        ),
      ),
    ).toBe("A client was held after 30 failed sign-ins in 15 minutes");
  });

  it("says what holds the records to what they were, in words", () => {
    const system = { actor_email: "", actor_name: "", entity_type: "audit", project_id: null, target_id: null };
    expect(
      sentenceText(auditSentence(entry({ ...system, action: "audit.checkpoint", details: { seq: 4, through_id: 120, chain_ok: true } }))),
    ).toBe("RiftScope verified the audit log up to entry #120 and signed checkpoint 4");
    expect(
      sentenceText(auditSentence(entry({ ...system, action: "audit.checkpoint", details: { seq: 5, through_id: 130, chain_ok: false } }))),
    ).toBe("RiftScope found the audit log changed, and signed that as checkpoint 5");
    expect(sentenceText(auditSentence(entry({ action: "report.changed", entity_type: "report", target_id: null })))).toBe(
      "Maya Okafor was refused a report that is no longer the file that was stored · Q4 External Assessment",
    );
    expect(sentenceText(auditSentence(entry({ action: "report.manifest", entity_type: "report", target_id: null })))).toBe(
      "Maya Okafor took the signed manifest of a released report of Q4 External Assessment",
    );
    expect(sentenceText(auditSentence(entry({ action: "evidence.changed", entity_type: "finding" })))).toBe(
      "Maya Okafor opened proof that was changed after it was stored on Patient portal",
    );
  });

  it("does not take an account that is gone for the system", () => {
    // Entries name their actor by id: an erased account has a name to show…
    const erased = entry({ actor_email: "", actor_name: "Erased account", actor_id: "u9", action: "scan.plan" });
    expect(auditSentence(erased).who).toBe("Erased account");
    // …a deleted one has none, and is still a person's doing…
    const deleted = entry({ actor_email: "", actor_name: "", actor_id: "u9", action: "scan.plan" });
    expect(auditSentence(deleted).who).toBe("A deleted account");
    // …and what no account did is RiftScope's.
    const system = entry({ actor_email: "", actor_name: "", actor_id: null, action: "scan.plan" });
    expect(auditSentence(system).who).toBe("RiftScope");
  });

  it("says what was kept for how long, and what a sweep removed, in counts", () => {
    const set = entry({
      action: "retention.set",
      entity_type: "system",
      entity_id: "retention",
      project_id: null,
      target_id: null,
      details: { from: {}, to: { proof: 90, report: 0, finding: 730, ai_log: 1 } },
    });
    expect(sentenceText(auditSentence(set))).toBe(
      "Maya Okafor set how long data is kept: proof 90 days, reports kept, findings 730 days, AI logs 1 day",
    );
    const swept = entry({
      actor_email: "",
      actor_name: "",
      actor_id: null,
      action: "retention.sweep",
      entity_type: "project",
      entity_id: "p1",
      target_id: null,
      details: { class: "proof", days: 90, removed: { exchanges: 12, screenshots: 1, attachments: 0 } },
    });
    expect(sentenceText(auditSentence(swept))).toBe(
      "RiftScope removed 12 kept requests and 1 screenshot past the retention period of 90 days from Q4 External Assessment",
    );
    const backups = entry({
      actor_email: "",
      actor_name: "",
      actor_id: null,
      action: "retention.sweep",
      entity_type: "system",
      entity_id: "backups",
      project_id: null,
      target_id: null,
      details: { class: "backup", days: 30, removed: { backups: 2 }, names: ["a", "b"] },
    });
    expect(sentenceText(auditSentence(backups))).toBe(
      "RiftScope removed 2 backups past the retention period of 30 days",
    );
  });

  it("tells an erasure, a handed-over file and a deleted organization without an address", () => {
    const erased = entry({
      action: "user.erase",
      entity_type: "user",
      entity_id: "u9",
      entity_name: "Erased account",
      details: { account: "3f9a:0123", removed: {}, kept: {} },
    });
    expect(sentenceText(auditSentence(erased))).toBe("Maya Okafor erased the personal data of an account");
    const own = entry({ action: "user.personal_data_export", entity_type: "user", details: { own: true } });
    expect(sentenceText(auditSentence(own))).toBe("Maya Okafor took the file of what is held about them");
    const other = entry({
      action: "user.personal_data_export",
      entity_type: "user",
      entity_name: "Priya Raman",
      details: { own: false },
    });
    expect(sentenceText(auditSentence(other))).toBe("Maya Okafor took the file of what is held about Priya Raman");
    const org = entry({
      action: "organization.delete",
      entity_type: "organization",
      entity_id: "o1",
      details: { name: "Kestrel Bank", projects: ["A", "B"], erased_accounts_unpinned: 1 },
    });
    expect(sentenceText(auditSentence(org))).toBe(
      "Maya Okafor deleted the organization Kestrel Bank with 2 projects",
    );
  });

  it("falls back to the action's own name for what it has no words for", () => {
    const s = auditSentence(entry({ action: "wordlist.bulk_add", entity_type: "wordlist", entity_id: "", details: {} }));
    expect(sentenceText(s)).toBe("Maya Okafor wordlist bulk add");
  });

  it("tells the second factor and the roles that groups give, never a code", () => {
    const text = (over: Partial<NamedAuditEntry>) => sentenceText(auditSentence(entry({ entity_type: "user", entity_id: "u1", ...over })));
    expect(text({ action: "auth.login", details: { method: "password", second_factor: "totp" } })).toBe(
      "Maya Okafor signed in with a password and a code",
    );
    expect(text({ action: "auth.login", details: { method: "saml", second_factor: "recovery_code" } })).toBe(
      "Maya Okafor signed in with SAML and a recovery code",
    );
    expect(text({ action: "auth.second_factor_failed", actor_name: "", actor_email: "", details: { email: "ana@example.test" } })).toBe(
      "ana@example.test entered a wrong second-factor code",
    );
    expect(text({ action: "user.second_factor_reset", entity_name: "Ana", details: { unlocked: true } })).toBe(
      "Maya Okafor reset the second factor of Ana and lifted its lock",
    );
    expect(
      text({
        action: "user.role_change",
        actor_name: "",
        actor_email: "",
        entity_name: "Ana",
        details: { from: "Tester", to: "Lead", via: "group_mapping", group: "rs-leads" },
      }),
    ).toBe("RiftScope made Ana Lead (was Tester) by the group rs-leads");
    expect(text({ action: "user.role_kept", actor_name: "", actor_email: "", entity_name: "Maya", details: { reason: "last_admin" } })).toBe(
      "RiftScope kept Maya an administrator: the last active one, whatever the groups say",
    );
    expect(
      text({ action: "auth.login_refused", actor_name: "", actor_email: "", details: { email: "ana@example.test", reason: "sso_no_group" } }),
    ).toBe("ana@example.test was refused at sign-in: in none of the mapped groups");
  });

  it("reads entries recorded when projects were engagements", () => {
    const s = auditSentence(entry({ action: "engagement.close", entity_type: "engagement", entity_id: "p1", entity_name: "Depot review" }));
    expect(sentenceText(s)).toBe("Maya Okafor closed Depot review");
    expect(s.did).toContainEqual({ text: "Depot review", to: "/projects/p1" });
  });
});

describe("auditDetails", () => {
  it("lists every recorded value, but no ids or hashes", () => {
    expect(
      auditDetails({ profile: "full", checks: ["headers", "tls"], document_id: "d1", sha256: "x", note: "", removed: { scans: 0, findings: 2 } }),
    ).toBe("profile: full · checks: headers, tls · removed: findings 2");
  });
});
