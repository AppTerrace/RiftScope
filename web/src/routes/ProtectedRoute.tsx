import type { ReactNode } from "react";
import { Navigate, useLocation } from "react-router-dom";

import { LogoMark } from "@/components/brand/Logo";
import { Spinner } from "@/components/ui";
import { PasswordChangeRequiredScreen } from "@/features/account/PasswordChangeRequiredScreen";
import { SecondFactorRequiredScreen } from "@/features/account/SecondFactorRequiredScreen";
import { useAuth } from "@/features/auth/useAuth";
import { NotAllowedPage } from "@/pages/NotAllowedPage";

export function BootScreen() {
  return (
    <div role="status" className="dot-grid flex h-full flex-col items-center justify-center gap-4 bg-bg">
      <LogoMark size={32} />
      <span className="flex items-center gap-2 font-mono text-2xs tracking-wide text-fg-subtle uppercase">
        <Spinner /> Checking session
      </span>
    </div>
  );
}

/** Signed in, and (when given) holding ``permission`` or any of ``anyOf``. A page
 *  the role may not open says so where it was asked for, keeping its address. */
export function ProtectedRoute({
  children,
  permission,
  anyOf,
}: {
  children: ReactNode;
  permission?: string;
  anyOf?: readonly string[];
}) {
  const { user, isLoading, can } = useAuth();
  const location = useLocation();

  if (isLoading) return <BootScreen />;
  if (!user) {
    return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />;
  }
  // The installation requires a second factor and this account has none: the
  // enrolment in place of the app (the API refuses everything else meanwhile).
  if (user.must_enrol_second_factor) return <SecondFactorRequiredScreen />;
  // The password was made for this account by someone else: its owner chooses
  // one first (the API refuses everything else meanwhile). After the second
  // factor, as the API orders the two.
  if (user.must_change_password) return <PasswordChangeRequiredScreen />;
  if ((permission && !can(permission)) || (anyOf && !anyOf.some((p) => can(p)))) {
    return <NotAllowedPage />;
  }
  return <>{children}</>;
}
