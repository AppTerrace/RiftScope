import type { ReactNode } from "react";
import { Navigate, useLocation } from "react-router-dom";

import { LogoMark } from "@/components/brand/Logo";
import { Spinner } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";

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

export function ProtectedRoute({ children, permission }: { children: ReactNode; permission?: string }) {
  const { user, isLoading, can } = useAuth();
  const location = useLocation();

  if (isLoading) return <BootScreen />;
  if (!user) {
    return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />;
  }
  if (permission && !can(permission)) return <Navigate to="/" replace />;
  return <>{children}</>;
}
