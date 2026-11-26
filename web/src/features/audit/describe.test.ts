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
  it("names the person and links what they acted on", () => {
    const s = auditSentence(entry({ action: "scan.plan", details: { profile: "full" } }));
    expect(sentenceText(s)).toBe("Maya Okafor planned a full scan of Patient portal");
    expect(s.did).toContainEqual({ text: "a full scan", to: "/scans/s1" });
    expect(s.did).toContainEqual({ text: "Patient portal", to: "/targets/t1" });
    // Without the person, for a table with an Actor column.
    expect(sentenceText(s, false)).toBe("Planned a full scan of Patient portal");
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

  it("falls back to the action's own name for what it has no words for", () => {
    const s = auditSentence(entry({ action: "wordlist.bulk_add", entity_type: "wordlist", entity_id: "", details: {} }));
    expect(sentenceText(s)).toBe("Maya Okafor wordlist bulk add");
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
