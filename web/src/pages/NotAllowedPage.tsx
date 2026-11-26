import { LockKeyhole } from "lucide-react";
import { Link } from "react-router-dom";

import { PageBody } from "@/components/layout/PageHeader";
import { Button, EmptyState, Panel } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { ROLE_LABEL } from "@/lib/labels";
import { useDocumentTitle } from "@/lib/useDocumentTitle";

/** What a role sees, in a few words, for the page that refuses it. */
const ROLE_SEES: Record<string, string> = {
  Admin: "Everything.",
  Lead: "Every project and its work, users and the audit log.",
  Tester: "Projects, targets, scans, findings, approvals and reports.",
  Developer: "Projects, targets, scans, the findings you fix, and reports.",
  ClientViewer: "Your organization's projects, findings and reports.",
};

/** A page the signed-in role may not open. Shown where it was asked for, so the
 *  address stays in the bar; it names nothing the reader may not see. */
export function NotAllowedPage() {
  useDocumentTitle("Not available");
  const { user } = useAuth();
  const role = user?.role ?? "";
  return (
    <PageBody>
      <Panel>
        <EmptyState
          icon={LockKeyhole}
          title={role ? `This page is not available to a ${(ROLE_LABEL[role] ?? role).toLowerCase()}` : "This page is not available"}
          description={
            <>
              {ROLE_SEES[role] ? <>You can see: {ROLE_SEES[role]} </> : null}
              If you need it, ask an administrator.
            </>
          }
          action={
            <Button asChild size="sm" variant="secondary">
              <Link to="/">Back to Home</Link>
            </Button>
          }
        />
      </Panel>
    </PageBody>
  );
}
