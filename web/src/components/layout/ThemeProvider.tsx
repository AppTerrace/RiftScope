import { useEffect, useState, type ReactNode } from "react";

import { applyTheme, getStoredTheme, ThemeContext, type Theme } from "@/lib/theme";

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [theme, setTheme] = useState<Theme>(getStoredTheme);
  useEffect(() => applyTheme(theme), [theme]);
  return <ThemeContext value={{ theme, setTheme }}>{children}</ThemeContext>;
}
