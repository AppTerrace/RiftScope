import { useEffect, useRef, useState, type FormEvent } from "react";

import { Button, Dialog, DialogContent, Field, Input } from "@/components/ui";
import { api, ApiError, onStepUp, type StepUpAsk } from "@/lib/api";
import { useAuth } from "./useAuth";

/** Asks the signed-in person to confirm who they are, when an action asks
 *  for it (lib/api.ts `onStepUp`): a code from their authenticator app where
 *  they have a second factor, their password where they have none. The action
 *  that asked is sent again by the API layer once this is answered; closing
 *  the dialog leaves it refused. Mounted once, for the whole app. */
export function StepUpDialog() {
  const { logout } = useAuth();
  const [ask, setAsk] = useState<StepUpAsk | null>(null);
  const [value, setValue] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const answer = useRef<((confirmed: boolean) => void) | null>(null);

  useEffect(() => {
    onStepUp(
      (asked) =>
        new Promise<boolean>((resolve) => {
          // A second action asking while the first is open is not confirmed.
          if (answer.current) return resolve(false);
          answer.current = resolve;
          setValue("");
          setError(null);
          setAsk(asked);
        }),
    );
    return () => onStepUp(null);
  }, []);

  function close(confirmed: boolean) {
    answer.current?.(confirmed);
    answer.current = null;
    setAsk(null);
    setBusy(false);
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (!ask || ask.method === "sign_in" || !value || busy) return;
    setBusy(true);
    setError(null);
    try {
      await api.post<void>("/auth/step-up", ask.method === "code" ? { code: value.trim() } : { password: value });
      close(true);
    } catch (err) {
      setError((err as ApiError).message);
      setBusy(false);
    }
  }

  const byCode = ask?.method === "code";
  return (
    <Dialog open={ask !== null} onOpenChange={(o) => !o && !busy && close(false)}>
      <DialogContent
        title="Confirm that it is you"
        description="This action asks for it when you signed in a while ago."
        footer={
          <>
            <Button size="sm" disabled={busy} onClick={() => close(false)}>
              Cancel
            </Button>
            {ask?.method === "sign_in" ? (
              <Button
                size="sm"
                variant="primary"
                onClick={() => {
                  close(false);
                  void logout();
                }}
              >
                Sign out
              </Button>
            ) : (
              <Button type="submit" form="step-up" size="sm" variant="primary" loading={busy} disabled={!value}>
                Confirm
              </Button>
            )}
          </>
        }
      >
        {ask?.method === "sign_in" ? (
          <p className="text-sm text-fg-muted">
            Your account signs in through your organization&apos;s identity provider. Sign out and in again, then
            repeat the action.
          </p>
        ) : (
          <form id="step-up" onSubmit={onSubmit}>
            <Field
              id="step-up-value"
              label={byCode ? "Code from your authenticator app" : "Your password"}
              tip={byCode ? "Six digits from the app. A recovery code works too, once." : undefined}
              error={error}
            >
              <Input
                id="step-up-value"
                type={byCode ? "text" : "password"}
                inputMode={byCode ? "numeric" : undefined}
                autoComplete={byCode ? "one-time-code" : "current-password"}
                aria-invalid={!!error}
                aria-describedby={error ? "step-up-value-error" : undefined}
                value={value}
                onChange={(e) => setValue(e.target.value)}
              />
            </Field>
          </form>
        )}
      </DialogContent>
    </Dialog>
  );
}
