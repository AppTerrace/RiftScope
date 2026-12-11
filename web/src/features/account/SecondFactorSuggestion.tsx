import { ShieldCheck, X } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";

import { Button } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";

const DISMISSED_KEY = "rs-second-factor-suggestion";

function readDismissed(): string | null {
  try {
    return sessionStorage.getItem(DISMISSED_KEY);
  } catch {
    return null;
  }
}

/** Suggests a second factor to an Admin, Lead or Tester who has a password
 *  and no factor, on an installation that does not require one of them (the
 *  server decides: `second_factor_suggested`). Nothing is refused. Put away,
 *  it stays away for this browser session and comes back at the next. */
export function SecondFactorSuggestion() {
  const { user } = useAuth();
  const [dismissed, setDismissed] = useState(readDismissed);
  if (!user?.second_factor_suggested || dismissed === user.id) return null;

  function dismiss() {
    setDismissed(user!.id);
    try {
      sessionStorage.setItem(DISMISSED_KEY, user!.id);
    } catch {
      /* storage may be unavailable; it stays away for this page */
    }
  }

  return (
    <div
      role="status"
      className="flex shrink-0 items-center gap-2.5 border-b border-border bg-bg-subtle px-4 py-1.5 text-xs text-fg"
    >
      <ShieldCheck className="size-3.5 shrink-0 text-fg-muted" aria-hidden />
      <span className="min-w-0 flex-1">Your account runs scans or manages this installation and has no second factor.</span>
      <Link to="/account/second-factor" className="shrink-0 font-medium text-fg underline-offset-2 hover:underline">
        Set one up
      </Link>
      <Button variant="ghost" size="icon-sm" aria-label="Dismiss second factor suggestion" onClick={dismiss}>
        <X />
      </Button>
    </div>
  );
}
