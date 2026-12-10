import { SearchX } from "lucide-react";
import { Link } from "react-router-dom";

import { PageBody } from "@/components/layout/PageHeader";
import { Button, EmptyState, Panel } from "@/components/ui";
import { useDocumentTitle } from "@/lib/useDocumentTitle";

/** An address that maps to nothing: inside the app, with its menu and search. */
export function NotFoundPage() {
  useDocumentTitle("Not found");
  return (
    <PageBody>
      <h1 className="sr-only">Page not found</h1>
      <Panel>
        <EmptyState
          icon={SearchX}
          title="Nothing at this address"
          description="It may have moved, or the link may be incomplete."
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
