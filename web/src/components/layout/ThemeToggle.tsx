import { Monitor, Moon, Sun } from "lucide-react";
import { useEffect, useState } from "react";

import { Button } from "@/components/ui";
import { applyTheme, getStoredTheme, type Theme } from "@/lib/theme";

const order: Theme[] = ["system", "light", "dark"];
const icons = { system: Monitor, light: Sun, dark: Moon } as const;
const labels = { system: "System theme", light: "Light theme", dark: "Dark theme" } as const;

export function ThemeToggle() {
  const [theme, setTheme] = useState<Theme>(getStoredTheme);
  useEffect(() => applyTheme(theme), [theme]);
  const Icon = icons[theme];
  return (
    <Button
      variant="ghost"
      size="sm"
      aria-label={`${labels[theme]} (click to change)`}
      title={labels[theme]}
      onClick={() => setTheme(order[(order.indexOf(theme) + 1) % order.length]!)}
    >
      <Icon className="size-4" />
    </Button>
  );
}
