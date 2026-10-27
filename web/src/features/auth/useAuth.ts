import { use } from "react";

import { AuthContext, type AuthValue } from "./auth-context";

export function useAuth(): AuthValue {
  const ctx = use(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within AuthProvider");
  return ctx;
}
