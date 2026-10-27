import { useQuery } from "@tanstack/react-query";
import { KeyRound, ShieldCheck } from "lucide-react";
import { useState, type FormEvent } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";

import { Button, Input, Label, Spinner } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import type { AuthConfig, Me } from "@/lib/types";
import { useAuth } from "./useAuth";

const SSO_ERRORS: Record<string, string> = {
  sso_not_provisioned: "Your SSO account is not provisioned in RiftScope. Contact an administrator.",
  sso_email_unverified: "Your identity provider has not verified your email address.",
  sso_account_conflict: "An account with this email already exists. Sign in with your password.",
  account_disabled: "This account has been disabled.",
  sso_failed: "Single sign-on failed. Please try again.",
  sso_invalid_token: "Single sign-on returned an invalid token.",
};

export function LoginPage() {
  const { refetch } = useAuth();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const config = useQuery({
    queryKey: ["auth-config"],
    queryFn: () => api.get<AuthConfig>("/auth/config"),
  });

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(SSO_ERRORS[params.get("error") ?? ""] ?? null);
  const [submitting, setSubmitting] = useState(false);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      await api.post<Me>("/auth/login", { email, password });
      await refetch();
      navigate("/", { replace: true });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Login failed");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="flex min-h-full items-center justify-center bg-bg px-4 py-12">
      <div className="w-full max-w-sm">
        <div className="mb-6 flex items-center gap-2">
          <div className="grid size-8 place-items-center rounded-[var(--radius-md)] bg-accent text-accent-fg">
            <ShieldCheck className="size-5" />
          </div>
          <div>
            <p className="text-sm font-semibold text-fg">RiftScope</p>
            <p className="text-xs text-fg-subtle">Authorized security assessment</p>
          </div>
        </div>

        <div className="rounded-[var(--radius-lg)] border border-border bg-surface p-5">
          <h1 className="text-base font-semibold text-fg">Sign in</h1>
          <p className="mt-0.5 text-sm text-fg-muted">Access is restricted to authorized testers.</p>

          {error && (
            <div
              role="alert"
              className="mt-4 rounded-[var(--radius-md)] border border-[color-mix(in_srgb,var(--danger)_40%,var(--border))] bg-[color-mix(in_srgb,var(--danger)_8%,transparent)] px-3 py-2 text-sm text-danger"
            >
              {error}
            </div>
          )}

          {config.data?.oidc_enabled && (
            <>
              <Button asChild variant="secondary" className="mt-4 w-full">
                <a href="/api/auth/oidc/login">
                  <KeyRound className="size-4" />
                  Continue with {config.data.oidc_provider_name}
                </a>
              </Button>
              {config.data.password_login_enabled && (
                <div className="my-4 flex items-center gap-3 text-xs text-fg-subtle">
                  <span className="h-px flex-1 bg-border" />
                  or
                  <span className="h-px flex-1 bg-border" />
                </div>
              )}
            </>
          )}

          {config.data?.password_login_enabled !== false && (
            <form onSubmit={onSubmit} className="mt-4 space-y-3">
              <div className="space-y-1.5">
                <Label htmlFor="email">Email</Label>
                <Input
                  id="email"
                  type="email"
                  autoComplete="username"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="password">Password</Label>
                <Input
                  id="password"
                  type="password"
                  autoComplete="current-password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
              </div>
              <Button type="submit" className="w-full" disabled={submitting}>
                {submitting && <Spinner className="text-accent-fg" />}
                Sign in
              </Button>
            </form>
          )}
        </div>
        <p className="mt-4 text-center text-xs text-fg-subtle">
          All activity is logged. Unauthorized use is prohibited.
        </p>
      </div>
    </div>
  );
}
