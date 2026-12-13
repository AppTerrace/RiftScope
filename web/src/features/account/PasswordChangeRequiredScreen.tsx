import { useMutation, useQueryClient } from "@tanstack/react-query";
import { LogOut } from "lucide-react";
import { useState, type FormEvent } from "react";

import { Wordmark } from "@/components/brand/Logo";
import { Button, Field, InfoTip, Input } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api } from "@/lib/api";
import { toast } from "@/lib/toast";
import { useDocumentTitle } from "@/lib/useDocumentTitle";

/** The server's minimum (api/app/security.py). */
const MIN_PASSWORD_LENGTH = 12;

/** What an account sees, in place of the app, while its password is one that
 *  was made for it (by an administrator, or generated for the first
 *  administrator): the change of password, and a way to sign out. The API
 *  refuses everything else meanwhile. */
export function PasswordChangeRequiredScreen() {
  const { user, logout } = useAuth();
  const qc = useQueryClient();
  useDocumentTitle("Choose your own password");
  const [form, setForm] = useState({ current: "", next: "", confirm: "" });
  const [touched, setTouched] = useState(false);

  const change = useMutation({
    mutationFn: () => api.post("/auth/password", { current_password: form.current, new_password: form.next }),
    onSuccess: () => {
      toast("Password changed", { tone: "success" });
      void qc.invalidateQueries({ queryKey: ["me"] });
    },
    // A wrong current password is typed again, not edited.
    onError: () => setForm((f) => ({ ...f, current: "" })),
  });

  const nextError =
    touched && form.next.length < MIN_PASSWORD_LENGTH
      ? `Use at least ${MIN_PASSWORD_LENGTH} characters.`
      : touched && form.next === form.current
        ? "Choose a password other than the one you were given."
        : null;
  const confirmError = touched && form.confirm !== form.next ? "The two new passwords are not the same." : null;

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    setTouched(true);
    if (form.next.length < MIN_PASSWORD_LENGTH || form.next === form.current || form.confirm !== form.next) return;
    change.mutate();
  }

  return (
    <div className="flex min-h-full flex-col bg-bg px-6 py-6 sm:px-12">
      <Wordmark />
      <div className="flex flex-1 items-center">
        <div className="w-full max-w-[440px] py-12">
          <div className="label-mono">Required</div>
          <h1 className="mt-2 flex items-center gap-2 text-2xl font-semibold tracking-[-0.02em] text-fg">
            Choose your own password
            <InfoTip label="About this step">
              The password you signed in with was made for you: an administrator typed or reset it, or it was
              generated when the installation was set up. Someone else has seen it, so it is changed before
              anything else can be done with this account.
            </InfoTip>
          </h1>
          <p className="mt-1 text-sm text-fg-muted">{user?.email}</p>
          <form className="mt-6 space-y-4" onSubmit={onSubmit}>
            <Field id="pwr-current" label="The password you were given">
              <Input
                id="pwr-current"
                type="password"
                autoComplete="current-password"
                required
                value={form.current}
                onChange={(e) => setForm({ ...form, current: e.target.value })}
              />
            </Field>
            <Field
              id="pwr-new"
              label="New password"
              hint={`At least ${MIN_PASSWORD_LENGTH} characters, and not a common password.`}
              error={nextError}
            >
              <Input
                id="pwr-new"
                type="password"
                autoComplete="new-password"
                required
                value={form.next}
                onChange={(e) => setForm({ ...form, next: e.target.value })}
              />
            </Field>
            <Field id="pwr-confirm" label="New password again" error={confirmError}>
              <Input
                id="pwr-confirm"
                type="password"
                autoComplete="new-password"
                required
                value={form.confirm}
                onChange={(e) => setForm({ ...form, confirm: e.target.value })}
              />
            </Field>
            {change.isError && (
              <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
                {change.error.message}
              </p>
            )}
            <Button type="submit" size="sm" variant="primary" loading={change.isPending}>
              Change password
            </Button>
          </form>
          <button
            type="button"
            onClick={() => void logout()}
            className="mt-8 flex items-center gap-1.5 text-xs text-fg-muted hover:text-fg"
          >
            <LogOut className="size-3.5" aria-hidden />
            Sign out
          </button>
        </div>
      </div>
    </div>
  );
}
