import { Link } from "react-router-dom";

import { Button } from "@/components/ui";

export function NotFoundPage() {
  return (
    <div className="flex min-h-full flex-col items-center justify-center gap-3 p-6 text-center">
      <p className="font-mono text-sm text-fg-subtle">404</p>
      <h1 className="text-lg font-semibold text-fg">Page not found</h1>
      <Button asChild variant="secondary" size="sm">
        <Link to="/">Back to overview</Link>
      </Button>
    </div>
  );
}
