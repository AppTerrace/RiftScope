import { Link } from "react-router-dom";

import { Badge, Panel, PanelBody, PanelHeader } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import type { Finding } from "@/lib/types";

/** A finding a false-positive rule marked, not a person, says so and leads to
 *  the rules. (A rule is made with "Mark false positive…" on a finding, or
 *  "Apply to matching findings…" on one already dismissed.) */
export function FalsePositiveMemory({ finding: f }: { finding: Finding }) {
  const { can } = useAuth();
  const suppressed = f.status === "false_positive" && !!f.suppressed_by_rule_id;
  if (!suppressed) return null;

  return (
    <Panel aria-label="False-positive rule">
      <PanelHeader
        title="False-positive rule"
        actions={
          <Badge tone="outline" mono>
            suppressed by rule
          </Badge>
        }
      />
      <PanelBody>
        <p className="text-xs text-fg-muted">
          A false-positive rule marked this finding — nobody triaged it by hand. {f.triage_note}{" "}
          {can("findings:triage") && (
            <Link to="/findings/rules" className="text-fg underline underline-offset-2">
              False-positive rules
            </Link>
          )}
        </p>
      </PanelBody>
    </Panel>
  );
}
