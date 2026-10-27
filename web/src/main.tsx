import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";

import { App } from "./App";
import { ThemeProvider } from "./components/layout/ThemeProvider";
import { Toaster, TooltipProvider } from "./components/ui";
import { AuthProvider } from "./features/auth/AuthContext";
import { applyTheme, getStoredTheme } from "./lib/theme";
import "./styles/index.css";

// Apply before first paint to avoid a theme flash.
applyTheme(getStoredTheme());

const queryClient = new QueryClient({
  defaultOptions: { queries: { refetchOnWindowFocus: false, retry: 1 } },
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
              <App />
              <Toaster />
            </AuthProvider>
          </TooltipProvider>
        </ThemeProvider>
      </BrowserRouter>
    </QueryClientProvider>
  </StrictMode>,
);
