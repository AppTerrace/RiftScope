import { MutationCache, QueryCache, QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";

import { UnsavedChangesProvider } from "@/components/layout/UnsavedChanges";

import { App } from "./App";
import { ThemeProvider } from "./components/layout/ThemeProvider";
import { Toaster, TooltipProvider } from "./components/ui";
import { AuthProvider } from "./features/auth/AuthContext";
import { StepUpDialog } from "./features/auth/StepUpDialog";
import { ENTITLEMENTS_KEY } from "./features/licensing/useEntitlements";
import { ApiError, licenseRefusal } from "./lib/api";
import { applyTheme, getStoredTheme } from "./lib/theme";
import { toast } from "./lib/toast";
import "./styles/index.css";

// Apply before first paint to avoid a theme flash.
applyTheme(getStoredTheme());

// A 401 while signed in means the session ended (expired, revoked by a role or
// password change, or the account was disabled). Drop the cached user so the
// route guard sends them to sign in and back, instead of every panel showing
// its own "couldn't load" error.
function onRequestError(error: unknown) {
  // Refused by the license: what the page knows of it is out of date (it
  // expired, or a limit filled up), so ask again and the markers catch up.
  if (licenseRefusal(error)) void queryClient.invalidateQueries({ queryKey: ENTITLEMENTS_KEY });
  if (!(error instanceof ApiError) || error.status !== 401) return;
  if (!queryClient.getQueryData(["me"])) return;
  queryClient.setQueryData(["me"], null);
  toast("Your session ended", { tone: "error", description: "Sign in again to pick up where you left off." });
}

const queryClient = new QueryClient({
  queryCache: new QueryCache({ onError: onRequestError }),
  mutationCache: new MutationCache({ onError: onRequestError }),
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      // Retrying can't fix a 401/403/404, it only delays the error state.
      retry: (failures, error) =>
        failures < 1 && !(error instanceof ApiError && error.status >= 400 && error.status < 500),
    },
  },
});

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <ThemeProvider>
          <TooltipProvider delayDuration={350} skipDelayDuration={100}>
            <AuthProvider>
              <a
                href="#main"
                className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-[70] focus:rounded-[var(--radius-md)] focus:bg-inverse focus:px-3 focus:py-1.5 focus:text-sm focus:text-inverse-fg"
              >
                Skip to content
              </a>
              <UnsavedChangesProvider>
                <App />
              </UnsavedChangesProvider>
              <StepUpDialog />
              <Toaster />
            </AuthProvider>
          </TooltipProvider>
        </ThemeProvider>
      </BrowserRouter>
    </QueryClientProvider>
  </StrictMode>,
);
