import { LogOut } from "lucide-react";

import { Wordmark } from "@/components/brand/Logo";
import { InfoTip } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { useDocumentTitle } from "@/lib/useDocumentTitle";
import { Enrolment } from "./SecondFactorPage";

/** What an account with a password sees, in place of the app, where the
 *  installation requires a second factor and it has none yet: the enrolment,
 *  and a way to sign out. The API refuses everything else meanwhile. */
export function SecondFactorRequiredScreen() {
  const { user, logout } = useAuth();
  useDocumentTitle("Set up a second factor");
  return (
    <div className="flex min-h-full flex-col bg-bg px-6 py-6 sm:px-12">
      <Wordmark />
      <div className="flex flex-1 items-center">
        <div className="w-full max-w-[440px] py-12">
          <div className="label-mono">Required</div>
          <h1 className="mt-2 flex items-center gap-2 text-2xl font-semibold tracking-[-0.02em] text-fg">
            Set up a second factor
            <InfoTip label="About the second factor">
              This installation asks every account that has a password for a code from an authenticator app
              after the password. Until it is set up, nothing else can be done with this account. API tokens
              made before keep working; a new one waits until it is set up.
            </InfoTip>
          </h1>
          <p className="mt-1 text-sm text-fg-muted">{user?.email}</p>
          <div className="mt-6">
            <Enrolment />
          </div>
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
