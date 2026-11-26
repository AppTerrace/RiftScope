import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight, Eye, EyeOff, KeyRound } from "lucide-react";
import { useState, type FormEvent, type KeyboardEvent } from "react";
import { useLocation, useNavigate, useSearchParams } from "react-router-dom";

import { Wordmark } from "@/components/brand/Logo";
import { Button, Field, Input, Skeleton } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import type { AuthConfig, Me } from "@/lib/types";
import { useDocumentTitle } from "@/lib/useDocumentTitle";
import { returnPath, stashSsoReturn } from "@/lib/nav";
import { useAuth } from "./useAuth";

const SSO_ERRORS: Record<string, string> = {
  sso_not_provisioned: "Your SSO identity isn't provisioned in RiftScope. Ask an administrator to add you.",
  sso_email_unverified: "Your identity provider hasn't verified your email address.",
  sso_account_conflict: "This email is already linked to another SSO identity.",
  sso_seat_limit: "Every tester seat of this RiftScope license is taken. Ask an administrator to free one or add seats.",
  account_disabled: "This account has been disabled.",
  sso_failed: "Single sign-on didn't complete. Try again.",
  sso_invalid_token: "Single sign-on returned an invalid token.",
};

const CHAIN = [
  { n: "01", title: "Ownership verified", body: "DNS TXT, /.well-known token, or a signed letter." },
  { n: "02", title: "Rules of Engagement signed", body: "Scope, window and criticality on file." },
  { n: "03", title: "Inside the window", body: "Nothing runs before it opens or after it closes." },
  { n: "04", title: "Egress scoped", body: "The proxy only lets in-scope traffic leave." },
  { n: "05", title: "Human approves, engine acts", body: "AI may propose. It never sends traffic." },
];

export function LoginPage() {
  const { refetch } = useAuth();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const location = useLocation();
  const [params] = useSearchParams();
  useDocumentTitle("Sign in");
  const config = useQuery({
    queryKey: ["auth-config"],
    queryFn: () => api.get<AuthConfig>("/auth/config"),
  });

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [reveal, setReveal] = useState(false);
  const [capsLock, setCapsLock] = useState(false);
  const [error, setError] = useState<string | null>(SSO_ERRORS[params.get("error") ?? ""] ?? null);
  const [submitting, setSubmitting] = useState(false);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      await api.post<Me>("/auth/login", { email, password });
      // Whatever an earlier session cached (it may have been someone else's, ended
      // by expiry rather than sign-out) must not show under this account.
      qc.removeQueries({ predicate: (q) => q.queryKey[0] !== "me" && q.queryKey[0] !== "auth-config" });
      await refetch();
      navigate(returnPath(location.state), { replace: true });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Sign-in failed. Check your connection.");
      setPassword("");
    } finally {
      setSubmitting(false);
    }
  }

  const trackCaps = (e: KeyboardEvent<HTMLInputElement>) => setCapsLock(e.getModifierState("CapsLock"));

  return (
    <div className="grid min-h-full bg-bg lg:grid-cols-[minmax(440px,1fr)_minmax(0,1.15fr)]">
      {/* ── Form column ─────────────────────────────────────────── */}
      <div className="flex flex-col px-6 py-6 sm:px-12">
        <Wordmark />

        <div className="flex flex-1 items-center">
          <div className="w-full max-w-[360px] py-12">
            <div className="label-mono">Restricted access</div>
            <h1 className="mt-2 text-2xl font-semibold tracking-[-0.02em] text-fg">Sign in to RiftScope</h1>

            {error && (
              <div
                role="alert"
                className="mt-6 border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg"
              >
                {error}
              </div>
            )}

            {config.isPending ? (
              <div className="mt-6 space-y-3" aria-hidden>
                <Skeleton className="h-8" />
                <Skeleton className="h-8" />
                <Skeleton className="h-8" />
              </div>
            ) : (
              <>
                {config.data?.oidc_enabled && (
                  <Button asChild size="md" className="mt-6 h-9 w-full">
                    {/* The identity provider returns to "/": keep the page that asked for the sign-in. */}
                    <a href="/api/auth/oidc/login" onClick={() => stashSsoReturn(location.state)}>
                      <KeyRound />
                      Continue with {config.data.oidc_provider_name}
                    </a>
                  </Button>
                )}

                {config.data?.oidc_enabled && config.data.password_login_enabled && (
                  <div className="my-5 flex items-center gap-3">
                    <span className="h-px flex-1 bg-border" />
                    <span className="label-mono">or with email</span>
                    <span className="h-px flex-1 bg-border" />
                  </div>
                )}

                {config.data?.password_login_enabled !== false ? (
                  <form onSubmit={onSubmit} className={config.data?.oidc_enabled ? "space-y-4" : "mt-6 space-y-4"}>
                    <Field id="email" label="Work email">
                      <Input
                        id="email"
                        type="email"
                        autoComplete="username"
                        // The sign-in form is the page's sole purpose; landing in the email field is expected.
                        // eslint-disable-next-line jsx-a11y/no-autofocus
                        autoFocus
                        required
                        placeholder="you@company.com"
                        className="h-9"
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                      />
                    </Field>
                    <Field
                      id="password"
                      label="Password"
                      error={capsLock ? "Caps Lock is on" : null}
                    >
                      <Input
                        id="password"
                        type={reveal ? "text" : "password"}
                        autoComplete="current-password"
                        required
                        className="h-9"
                        value={password}
                        onKeyDown={trackCaps}
                        onKeyUp={trackCaps}
                        onChange={(e) => setPassword(e.target.value)}
                        // Caps Lock is a warning about the keyboard, not a wrong value.
                        aria-invalid={false}
                        trailing={
                          <button
                            type="button"
                            onClick={() => setReveal((r) => !r)}
                            aria-label={reveal ? "Hide password" : "Show password"}
                            aria-pressed={reveal}
                            className="grid size-7 place-items-center rounded-[var(--radius-sm)] text-fg-subtle hover:bg-surface-hover hover:text-fg"
                          >
                            {reveal ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
                          </button>
                        }
                      />
                    </Field>
                    <Button
                      type="submit"
                      variant={config.data?.oidc_enabled ? "secondary" : "primary"}
                      className="h-9 w-full"
                      loading={submitting}
                    >
                      Sign in
                      {!submitting && <ArrowRight />}
                    </Button>
                    {/* No self-service reset: an administrator sets a new password (Admin › Users). */}
                    <p className="text-xs text-fg-muted">Forgot your password? Ask your administrator.</p>
                  </form>
                ) : (
                  !config.data?.oidc_enabled && (
                    <p className="mt-6 text-sm text-fg-muted">No sign-in method is enabled. Contact an administrator.</p>
                  )
                )}
              </>
            )}
          </div>
        </div>

        <p className="font-mono text-2xs leading-relaxed text-fg-subtle uppercase">
          Sessions are recorded · Unauthorized testing is illegal
        </p>
      </div>

      {/* ── Authorization chain ─────────────────────────────────── */}
      <aside
        aria-label="How RiftScope authorizes work"
        className="dot-grid relative hidden border-l border-border bg-bg-subtle lg:flex lg:flex-col lg:justify-center lg:px-14 xl:px-20"
      >
        <div className="reticle max-w-[520px] border border-border bg-surface p-7">
          <div className="flex items-center justify-between">
            <span className="label-mono">Authorization chain</span>
            <span className="font-mono text-2xs text-fg-subtle">5 / 5 required</span>
          </div>
          <p className="mt-3 text-lg font-medium tracking-[-0.01em] text-fg">
            Every gate must hold before a single packet reaches a target.
          </p>
          <ol className="mt-6">
            {CHAIN.map((step, i) => (
              <li key={step.n} className="relative grid grid-cols-[28px_1fr] gap-3 pb-5 last:pb-0">
                {i < CHAIN.length - 1 && (
                  <span aria-hidden className="absolute top-6 bottom-0 left-[13.5px] w-px bg-border" />
                )}
                <span className="grid size-7 place-items-center rounded-full border border-border-strong bg-surface font-mono text-2xs text-fg-muted">
                  {step.n}
                </span>
                <div className="pt-0.5">
                  <div className="text-sm font-medium text-fg">{step.title}</div>
                  <div className="text-sm text-fg-muted">{step.body}</div>
                </div>
              </li>
            ))}
          </ol>
        </div>
      </aside>
    </div>
  );
}
