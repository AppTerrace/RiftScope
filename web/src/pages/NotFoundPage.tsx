import { Link } from "react-router-dom";

import { Button } from "@/components/ui";
import { useDocumentTitle } from "@/lib/useDocumentTitle";

export function NotFoundPage() {
  useDocumentTitle("Not found");
  return (
    <div className="dot-grid flex min-h-full flex-col items-center justify-center gap-4 bg-bg p-6 text-center">
      <div className="reticle border border-border bg-surface px-10 py-8">
        <div className="font-mono text-3xl font-medium tracking-[-0.04em] text-fg">404</div>
        <div className="label-mono mt-2">Out of scope</div>
      </div>
      <p className="max-w-xs text-sm text-fg-muted">This address doesn't map to anything in RiftScope.</p>
      <Button asChild size="sm">
        <Link to="/">Back to overview</Link>
      </Button>
    </div>
  );
}
