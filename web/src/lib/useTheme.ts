import { use } from "react";

import { ThemeContext, type ThemeValue } from "./theme";

export function useTheme(): ThemeValue {
  const ctx = use(ThemeContext);
  if (!ctx) throw new Error("useTheme must be used within ThemeProvider");
  return ctx;
}
