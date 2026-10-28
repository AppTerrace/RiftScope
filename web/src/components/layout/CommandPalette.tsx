import * as DialogPrimitive from "@radix-ui/react-dialog";
import type { LucideIcon } from "lucide-react";
import { ArrowRight, CornerDownLeft, LogOut, Monitor, Moon, Search, Sun } from "lucide-react";
import { useMemo, useState, type KeyboardEvent } from "react";
import { useNavigate } from "react-router-dom";

import { Kbd } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { cn } from "@/lib/cn";
import { score } from "@/lib/fuzzy";
import { NAV } from "@/lib/nav";
import { useTheme } from "@/lib/useTheme";

interface Command {
  id: string;
  group: string;
  label: string;
  hint?: string;
  icon: LucideIcon;
  keys?: string[];
  run: () => void;
}

export function CommandPalette({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const navigate = useNavigate();
  const { can, logout } = useAuth();
  const { setTheme } = useTheme();
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);

  const commands = useMemo<Command[]>(() => {
    const close = (fn: () => void) => () => {
      onOpenChange(false);
      fn();
    };
    return [
      ...NAV.filter((n) => !n.permission || can(n.permission)).map((n) => ({
        id: `go-${n.id}`,
        group: "Go to",
        label: n.label,
        hint: n.description,
        icon: n.icon,
        keys: ["G", n.key.toUpperCase()],
        run: close(() => navigate(n.to)),
      })),
      { id: "theme-light", group: "Appearance", label: "Light theme", icon: Sun, run: close(() => setTheme("light")) },
      { id: "theme-dark", group: "Appearance", label: "Dark theme", icon: Moon, run: close(() => setTheme("dark")) },
      { id: "theme-system", group: "Appearance", label: "Match system theme", icon: Monitor,
        run: close(() => setTheme("system")) },
      { id: "logout", group: "Account", label: "Sign out", icon: LogOut, run: close(() => void logout()) },
    ];
  }, [can, logout, navigate, onOpenChange, setTheme]);

  const results = useMemo(() => {
    if (!query) return commands;
    return commands
      .map((c) => ({ c, s: Math.max(score(query, c.label), score(query, c.hint ?? "") - 20) }))
      .filter((x) => x.s >= 0)
      .sort((a, b) => b.s - a.s)
      .map((x) => x.c);
  }, [commands, query]);

  const clamped = Math.min(active, Math.max(results.length - 1, 0));

  function onKeyDown(e: KeyboardEvent) {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setActive((clamped + 1) % Math.max(results.length, 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActive((clamped - 1 + results.length) % Math.max(results.length, 1));
    } else if (e.key === "Enter") {
      e.preventDefault();
      results[clamped]?.run();
    }
  }

  return (
    <DialogPrimitive.Root
      open={open}
      onOpenChange={(o) => {
        onOpenChange(o);
        if (!o) {
          setQuery("");
          setActive(0);
        }
      }}
    >
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="fixed inset-0 z-50 bg-[var(--overlay)] animate-[rs-fade-in_var(--dur-fast)_var(--ease-out)] data-[state=closed]:animate-[rs-fade-out_var(--dur-fast)_var(--ease-in)_forwards]" />
        <DialogPrimitive.Content
          aria-describedby={undefined}
          onKeyDown={onKeyDown}
          className="fixed top-[14vh] left-1/2 z-50 w-[calc(100vw-2rem)] max-w-[560px] -translate-x-1/2 overflow-hidden rounded-[var(--radius-lg)] border border-border bg-surface shadow-[var(--shadow-pop)] animate-[rs-drop-in_var(--dur-base)_var(--ease-out)] focus:outline-none data-[state=closed]:animate-[rs-drop-out_var(--dur-fast)_var(--ease-in)_forwards]"
        >
          <DialogPrimitive.Title className="sr-only">Command menu</DialogPrimitive.Title>
          <div className="flex h-12 items-center gap-2.5 border-b border-border px-3.5">
            <Search className="size-4 shrink-0 text-fg-subtle" aria-hidden />
            <input
              role="combobox"
              aria-expanded
              aria-controls="rs-command-list"
              aria-activedescendant={results[clamped] ? `cmd-${results[clamped].id}` : undefined}
              aria-label="Search commands"
              placeholder="Jump to a page, switch theme…"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setActive(0);
              }}
              className="h-full flex-1 bg-transparent text-base text-fg placeholder:text-fg-subtle focus:outline-none"
            />
            <Kbd>Esc</Kbd>
          </div>

          <div id="rs-command-list" role="listbox" aria-label="Commands" className="max-h-[360px] overflow-y-auto p-1.5">
            {results.length === 0 && (
              <p className="px-3 py-8 text-center text-sm text-fg-muted">
                No commands match <span className="font-mono text-fg">“{query}”</span>
              </p>
            )}
            {results.map((c, i) => {
              const header = i === 0 || results[i - 1]!.group !== c.group ? c.group : null;
              const Icon = c.icon;
              const selected = i === clamped;
              return (
                <div key={c.id}>
                  {header && <div className="label-mono px-2.5 pt-2.5 pb-1">{header}</div>}
                  {/* Keyboard is handled by the combobox input via aria-activedescendant. */}
                  {/* eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/interactive-supports-focus */}
                  <div
                    id={`cmd-${c.id}`}
                    role="option"
                    aria-selected={selected}
                    onMouseMove={() => setActive(i)}
                    onClick={c.run}
                    className={cn(
                      "flex h-9 cursor-default items-center gap-2.5 rounded-[var(--radius-md)] px-2.5 text-sm",
                      selected ? "bg-surface-active text-fg" : "text-fg-muted",
                    )}
                  >
                    <Icon className="size-4 shrink-0" aria-hidden />
                    <span className={cn(selected && "text-fg")}>{c.label}</span>
                    {c.hint && <span className="truncate text-xs text-fg-subtle">{c.hint}</span>}
                    <span className="ml-auto flex shrink-0 items-center gap-1">
                      {selected ? (
                        <CornerDownLeft className="size-3.5 text-fg-subtle" aria-hidden />
                      ) : (
                        c.keys?.map((k) => <Kbd key={k}>{k}</Kbd>)
                      )}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>

          <div className="flex h-9 items-center gap-4 border-t border-border bg-bg-subtle px-3.5 text-xs text-fg-subtle">
            <span className="flex items-center gap-1.5">
              <Kbd>↑</Kbd>
              <Kbd>↓</Kbd> navigate
            </span>
            <span className="flex items-center gap-1.5">
              <Kbd>↵</Kbd> run
            </span>
            <span className="ml-auto flex items-center gap-1.5">
              <ArrowRight className="size-3" aria-hidden /> {results.length} {results.length === 1 ? "command" : "commands"}
            </span>
          </div>
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  );
}
