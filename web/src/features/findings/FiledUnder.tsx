import { InfoTip } from "@/components/ui";
import { dayDate } from "@/lib/format";
import type { Finding } from "@/lib/types";
import { howFiled } from "./filed";

const LIST: Record<string, string> = {
  owasp_top10: "OWASP Top 10",
  owasp_api_top10: "OWASP API Security Top 10",
  owasp_llm_top10: "OWASP Top 10 for LLM Applications",
  owasp_agentic_top10: "OWASP Top 10 for Agentic Applications",
  owasp_aitg: "OWASP AI Testing Guide",
  mitre_attack: "MITRE ATT&CK",
};

/** The standards a finding is mapped to, each in the version it was filed
 *  under and with where the mapping came from. Behind a tip beside the
 *  finding's categories: most readers need the category, an assessor needs
 *  this. Absent for a finding with no mapping. */
export function FiledUnder({ finding: f }: { finding: Pick<Finding, "mappings" | "compliance"> }) {
  const mappings = f.mappings ?? [];
  if (!mappings.length) return null;
  const framework = new Map((f.compliance ?? []).map((c) => [c.framework, c.framework_short]));
  return (
    <InfoTip label="How this finding is mapped to standards" title="Mapped to" align="start">
      <ul className="space-y-1.5 text-xs">
        {mappings.map((m) => (
          <li key={`${m.standard} ${m.version} ${m.item}`}>
            <span className="text-fg">
              {LIST[m.standard] ?? framework.get(m.standard) ?? m.standard}
              {m.version && ` ${m.version}`} · <span className="font-mono">{m.item}</span>
              {m.title && ` ${m.title}`}
            </span>
            <span className="block text-fg-muted">
              {howFiled(m)}
              {m.issued_at && ` · ${dayDate(m.issued_at)}`}
            </span>
            {m.note && <span className="block text-fg-muted">{m.note}</span>}
          </li>
        ))}
      </ul>
      {mappings.some((m) => m.standard === "mitre_attack") && (
        <p className="mt-2 text-xs text-fg-muted">
          An ATT&CK technique says what an adversary could do with this weakness, by this product's own table from
          weakness classes to techniques. It does not say that anyone did.
        </p>
      )}
      <p className="mt-2 text-xs text-fg-muted">
        A mapping stays as it was filed. A later release's tables do not move it until someone who releases reports
        files the project's findings again; the audit log then says what moved.
      </p>
    </InfoTip>
  );
}
