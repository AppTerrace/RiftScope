import { useMutation } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { Button, Dialog, DialogClose, DialogContent, Field, Input } from "@/components/ui";
import { api } from "@/lib/api";
import { toast } from "@/lib/toast";

/** The server's minimum (api/app/security.py). */
const MIN_PASSWORD_LENGTH = 12;

const EMPTY = { current: "", next: "", confirm: "" };

/** Change the signed-in person's own password. The server signs every other
 *  session of theirs out and keeps this one. */
export function ChangePasswordDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const [form, setForm] = useState(EMPTY);
  const [touched, setTouched] = useState(false);

  const change = useMutation({
    mutationFn: () => api.post("/auth/password", { current_password: form.current, new_password: form.next }),
    onSuccess: () => {
      close();
      toast("Password changed", { tone: "success", description: "Your other sessions were signed out." });
    },
    // A wrong current password is typed again, not edited.
    onError: () => setForm((f) => ({ ...f, current: "" })),
  });

  // Radix does not call onOpenChange for a programmatic close, so the form is
  // cleared here too: a password must not wait in a closed dialog.
  function close() {
    onOpenChange(false);
    setForm(EMPTY);
    setTouched(false);
    change.reset();
  }

  const nextError =
    touched && form.next.length < MIN_PASSWORD_LENGTH ? `Use at least ${MIN_PASSWORD_LENGTH} characters.` : null;
  const confirmError = touched && form.confirm !== form.next ? "The two new passwords are not the same." : null;

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    setTouched(true);
    if (form.next.length < MIN_PASSWORD_LENGTH || form.confirm !== form.next) return;
    change.mutate();
  }

  return (
    <Dialog open={open} onOpenChange={(o) => (o ? onOpenChange(true) : close())}>
      <DialogContent
        title="Change password"
        description="You stay signed in here. Every other session of yours is signed out."
        footer={
          <>
            <DialogClose asChild>
              <Button size="sm">Cancel</Button>
            </DialogClose>
            <Button type="submit" form="change-password" size="sm" variant="primary" loading={change.isPending}>
              Change password
            </Button>
          </>
        }
      >
        <form id="change-password" className="space-y-4" onSubmit={onSubmit}>
          <Field id="pw-current" label="Current password">
            <Input
              id="pw-current"
              type="password"
              autoComplete="current-password"
              required
              value={form.current}
              onChange={(e) => setForm({ ...form, current: e.target.value })}
            />
          </Field>
          <Field id="pw-new" label="New password" hint={`At least ${MIN_PASSWORD_LENGTH} characters, and not a common password.`} error={nextError}>
            <Input
              id="pw-new"
              type="password"
              autoComplete="new-password"
              required
              value={form.next}
              onChange={(e) => setForm({ ...form, next: e.target.value })}
            />
          </Field>
          <Field id="pw-confirm" label="New password again" error={confirmError}>
            <Input
              id="pw-confirm"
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
        </form>
      </DialogContent>
    </Dialog>
  );
}
