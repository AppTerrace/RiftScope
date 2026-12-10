import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, ArrowRight, Eye, EyeOff, KeyRound, ShieldCheck } from "lucide-react";
import { useState, type FormEvent, type KeyboardEvent } from "react";
import { useLocation, useNavigate, useSearchParams } from "react-router-dom";

import { Wordmark } from "@/components/brand/Logo";
import { Button, Field, InfoTip, Input, Skeleton } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import type { AuthConfig, Me, SecondStep } from "@/lib/types";
import { useDocumentTitle } from "@/lib/useDocumentTitle";
import { returnPath, stashSsoReturn, takeSsoReturn } from "@/lib/nav";
import { useAuth } from "./useAuth";

const SSO_ERRORS: Record<string, string> = {
  sso_not_provisioned: "Your SSO identity isn't provisioned in RiftScope. Ask an administrator to add you.",
  sso_email_unverified: "Your identity provider hasn't verified your email address.",
  sso_account_conflict: "This email is already linked to another SSO identity.",
  sso_seat_limit: "Every tester seat of this RiftScope license is taken. Ask an administrator to free one or add seats.",
  sso_license: "This RiftScope license does not allow the role your groups give. Ask an administrator.",
  sso_no_group: "None of your groups gives access to RiftScope. Ask an administrator.",
  account_disabled: "This account has been disabled.",
  sso_failed: "Single sign-on didn't complete. Try again.",
  sso_invalid_token: "Single sign-on returned an invalid token.",
  saml_failed: "Single sign-on didn't complete. Try again.",
};

const CHAIN = [
  { n: "01", title: "Ownership verified", body: "DNS TXT, /.well-known token, or a signed letter." },
  { n: "02", title: "Rules of Engagement signed", body: "Scope, window and criticality on file." },
  { n: "03", title: "Inside the window", body: "Nothing runs before it opens or after it closes." },
  { n: "04", title: "Egress scoped", body: "The proxy only lets in-scope traffic leave." },
  { n: "05", title: "Human approves, engine acts", body: "AI may propose. It never sends traffic." },
];

/** The code a refusal of the second step carries, if any. */
function refusalCode(err: unknown): string {
  if (!(err instanceof ApiError) || !err.detail || typeof err.detail !== "object") return "";
  const code = (err.detail as { code?: unknown }).code;
  return typeof code === "string" ? code : "";
}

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
  // The second step: after a password, or after the identity provider sent the
  // browser back here with ?step=code. No session exists until it passes.
  const [step, setStep] = useState<"password" | "code">(params.get("step") === "code" ? "code" : "password");
  const [code, setCode] = useState("");
  // Sent back here by the identity provider: the page kept before leaving is
  // where to go once the code is right (useSsoReturn reads it only at "/").
  const [fromProvider] = useState(() => params.get("step") === "code");

  async function signedIn(kept: string | null = null) {
    // Whatever an earlier session cached (it may have been someone else's, ended
    // by expiry rather than sign-out) must not show under this account.
    qc.removeQueries({ predicate: (q) => q.queryKey[0] !== "me" && q.queryKey[0] !== "auth-config" });
    await refetch();
    navigate(kept ?? returnPath(location.state), { replace: true });
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const answer = await api.post<Me | SecondStep>("/auth/login", { email, password });
      setPassword("");
      if ("second_step" in answer) {
        setStep("code");
        return;
      }
      await signedIn();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Sign-in failed. Check your connection.");
      setPassword("");
    } finally {
      setSubmitting(false);
    }
  }

  async function onCode(e: FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      await api.post<Me>("/auth/login/second-factor", { code });
      // Taken before the session is read again, which would otherwise spend it.
      await signedIn(fromProvider ? takeSsoReturn() : null);
    } catch (err) {
      const refused = refusalCode(err);
      if (refused === "second_step_expired" || SSO_ERRORS[refused]) {
        // Nothing to retry here: back to the first step, saying why.
        setStep("password");
        setError(SSO_ERRORS[refused] ?? (err as ApiError).message);
      } else {
        setError(err instanceof ApiError ? err.message : "Sign-in failed. Check your connection.");
      }
      setCode("");
    } finally {
      setSubmitting(false);
    }
  }

  function startAgain() {
    setStep("password");
    setCode("");
    setError(null);
  }

  const trackCaps = (e: KeyboardEvent<HTMLInputElement>) => setCapsLock(e.getModifierState("CapsLock"));
  const providers = [
    config.data?.oidc_enabled && {
      href: "/api/auth/oidc/login",
      name: config.data.oidc_provider_name,
    },
    config.data?.saml_enabled && {
      href: "/api/auth/saml/login",
      name: config.data.saml_provider_name ?? "SAML",
    },
  ].filter((p): p is { href: string; name: string } => !!p);
  const sso = providers.length > 0;

  return (
    <div className="grid min-h-full bg-bg lg:grid-cols-[minmax(440px,1fr)_minmax(0,1.15fr)]">
      {/* ── Form column ─────────────────────────────────────────── */}
      {/* The page's main landmark, and where "Skip to content" lands. */}
      <main id="main" tabIndex={-1} className="flex flex-col px-6 py-6 focus:outline-none sm:px-12">
        <Wordmark />

        <div className="flex flex-1 items-center">
          <div className="w-full max-w-[360px] py-12">
            <div className="label-mono">Restricted access</div>
            <h1 className="mt-2 text-2xl font-semibold tracking-[-0.02em] text-fg">
              {step === "code" ? "Enter your code" : "Sign in to RiftScope"}
            </h1>

            {error && (
              <div
                role="alert"
                className="mt-6 border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg"
              >
                {error}
              </div>
            )}

            {step === "code" ? (
              <form onSubmit={onCode} className="mt-6 space-y-4">
                <Field
                  id="code"
                  label="Code"
                  hint="From your authenticator app, or a recovery code"
                  tip="Your account has a second factor. Open the authenticator app you set up for RiftScope and type the six digits it shows now. Without your phone, type one of your recovery codes instead: each works once. Wrong codes count towards the same lock as wrong passwords."
                >
                  <Input
                    id="code"
                    autoComplete="one-time-code"
                    // The only thing this step asks for.
                    // eslint-disable-next-line jsx-a11y/no-autofocus
                    autoFocus
                    required
                    spellCheck={false}
                    className="h-9 font-mono tracking-[0.2em]"
                    value={code}
                    onChange={(e) => setCode(e.target.value)}
                  />
                </Field>
                <Button type="submit" variant="primary" className="h-9 w-full" loading={submitting}>
                  Verify
                  {!submitting && <ShieldCheck />}
                </Button>
                <button
                  type="button"
                  onClick={startAgain}
                  className="flex items-center gap-1.5 text-xs text-fg-muted hover:text-fg"
                >
                  <ArrowLeft className="size-3.5" aria-hidden />
                  Start again
                </button>
              </form>
            ) : config.isPending ? (
              <div className="mt-6 space-y-3" aria-hidden>
                <Skeleton className="h-8" />
                <Skeleton className="h-8" />
                <Skeleton className="h-8" />
              </div>
            ) : (
              <>
                {providers.map((p, i) => (
                  <Button key={p.href} asChild size="md" className={i === 0 ? "mt-6 h-9 w-full" : "mt-2 h-9 w-full"}>
                    {/* The identity provider returns to "/": keep the page that asked for the sign-in. */}
                    <a href={p.href} onClick={() => stashSsoReturn(location.state)}>
                      <KeyRound />
                      Continue with {p.name}
                    </a>
                  </Button>
                ))}

                {sso && config.data?.password_login_enabled && (
                  <div className="my-5 flex items-center gap-3">
                    <span className="h-px flex-1 bg-border" />
                    <span className="label-mono">or with email</span>
                    <span className="h-px flex-1 bg-border" />
                  </div>
                )}

                {config.data?.password_login_enabled !== false ? (
                  <form onSubmit={onSubmit} className={sso ? "space-y-4" : "mt-6 space-y-4"}>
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
                      variant={sso ? "secondary" : "primary"}
                      className="h-9 w-full"
                      loading={submitting}
                    >
                      Sign in
                      {!submitting && <ArrowRight />}
                    </Button>
                    {/* No self-service reset: an administrator sets a new password (Admin › Users). */}
                    <p className="flex items-center gap-1 text-xs text-fg-muted">
                      Forgot your password? Ask your administrator.
                      <InfoTip label="About a lost password or phone">
                        An administrator gives you a new password from Admin › Users. A lost phone is the same:
                        use a recovery code, or ask an administrator to reset your second factor. A new password
                        alone does not take the second factor away.
                      </InfoTip>
                    </p>
                  </form>
                ) : (
                  !sso && (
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
      </main>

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
