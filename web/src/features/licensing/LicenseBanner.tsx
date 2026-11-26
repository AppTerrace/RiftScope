import { AlertTriangle, X } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";

import { Button } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { cn } from "@/lib/cn";
import { licenseNotice } from "./notice";
import { useEntitlements } from "./useEntitlements";

const DISMISSED_KEY = "rs-license-banner";

function readDismissed(): string | null {
  try {
    return localStorage.getItem(DISMISSED_KEY);
  } catch {
    return null;
  }
}

/** The app-wide license banner: while the license is in grace, expired,
 *  invalid or not activated, has a week or less left to activate, or a limit
 *  that refuses additions is at 90% or more. Only whoever can act on it (an
 *  admin) sees the milder notices; a notice that something is refused (danger)
 *  goes to every staff user, so nobody wonders why. Admins get a link to
 *  Licensing. Put away, it stays away until the situation changes. */
export function LicenseBanner() {
  const { can } = useAuth();
  const ent = useEntitlements();
  const [dismissed, setDismissed] = useState(readDismissed);
  const notice = licenseNotice(ent.data);
  if (!notice || notice.key === dismissed) return null;
  if (notice.tone !== "danger" && !can("system:manage")) return null;

  function dismiss() {
    setDismissed(notice!.key);
    try {
      localStorage.setItem(DISMISSED_KEY, notice!.key);
    } catch {
      /* storage may be unavailable; it stays away for this page */
    }
  }

  const danger = notice.tone === "danger";
  return (
    <div
      role="status"
      className={cn(
        "flex shrink-0 items-center gap-2.5 border-b px-4 py-1.5 text-xs text-fg",
        danger ? "border-[color-mix(in_srgb,var(--danger)_40%,var(--border))] bg-danger-weak" : "border-border bg-bg-subtle",
      )}
    >
      <AlertTriangle className={cn("size-3.5 shrink-0", danger ? "text-danger" : "text-fg-muted")} aria-hidden />
      <span className="min-w-0 flex-1">{notice.text}</span>
      {can("system:manage") && (
        <Link to="/admin/licensing" className="shrink-0 font-medium text-fg underline-offset-2 hover:underline">
          Licensing
        </Link>
      )}
      <Button variant="ghost" size="icon-sm" aria-label="Dismiss license notice" onClick={dismiss}>
        <X />
      </Button>
    </div>
  );
}
