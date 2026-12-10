/* Work on a page that is not saved yet: asked about before the page is
   left, and one Save within reach on a small screen.

   The app's router has no blocker of its own, so the provider stands in
   front of the navigator the links and `navigate` use: a move to another
   page (or another tab of this one, which unmounts the form) waits for an
   answer while something is unsaved. Closing or reloading the tab asks
   through the browser. The browser's Back button is not held: the browser
   has already moved. */
import { useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { UNSAFE_NavigationContext, useLocation, type Navigator, type To } from "react-router-dom";

import { Button, Dialog, DialogContent } from "@/components/ui";
import { useMediaQuery } from "@/lib/useMediaQuery";
import { UnsavedContext, type Registry, type Unsaved } from "./useUnsavedChanges";

/** Where a link or a `navigate` call leads, as a path and its query. */
function destination(to: To, from: { pathname: string; search: string }): { pathname: string; search: string } {
  if (typeof to === "string") {
    const url = new URL(to, `http://x${from.pathname}${from.search}`);
    return { pathname: url.pathname, search: url.search };
  }
  return { pathname: to.pathname ?? from.pathname, search: to.search ?? "" };
}

/** The same page and the same tab of it: the form stays mounted. */
function staysOnForm(
  from: { pathname: string; search: string },
  to: { pathname: string; search: string },
): boolean {
  const tab = (search: string) => new URLSearchParams(search).get("tab") ?? "";
  return from.pathname === to.pathname && tab(from.search) === tab(to.search);
}

export function UnsavedChangesProvider({ children }: { children: ReactNode }) {
  const [entries, setEntries] = useState<ReadonlyMap<symbol, Unsaved>>(new Map());
  const navigation = useContext(UNSAFE_NavigationContext);
  const location = useLocation();
  // A move that waits for the answer.
  const [held, setHeld] = useState<(() => void) | null>(null);
  const stay = useRef<HTMLButtonElement>(null);

  const registry = useMemo<Registry>(
    () => ({
      set: (id, entry) =>
        setEntries((current) => {
          if (!entry && !current.has(id)) return current;
          const next = new Map(current);
          if (entry) next.set(id, entry);
          else next.delete(id);
          return next;
        }),
    }),
    [],
  );

  const dirty = entries.size > 0;

  // The navigator the links use, with the question in front of it.
  const guarded = useMemo<Navigator>(() => {
    const real = navigation.navigator;
    if (!dirty) return real;
    const ask =
      <A extends [To, ...unknown[]]>(go: (...args: A) => void) =>
      (...args: A) => {
        if (staysOnForm(location, destination(args[0], location))) go(...args);
        else setHeld(() => () => go(...args));
      };
    return {
      ...real,
      createHref: real.createHref.bind(real),
      go: real.go.bind(real),
      push: ask(real.push.bind(real)),
      replace: ask(real.replace.bind(real)),
    };
  }, [navigation.navigator, dirty, location]);
  const value = useMemo(() => ({ ...navigation, navigator: guarded }), [navigation, guarded]);

  // Closing or reloading the tab: the browser asks, in its own words.
  useEffect(() => {
    if (!dirty) return;
    const warn = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [dirty]);

  const names = [...new Set([...entries.values()].map((e) => e.what))];
  // One Save within thumb reach on a small screen, where the form's own is a
  // long scroll away: the form changed last, where one press saves it.
  const small = useMediaQuery("(max-width: 767px)");
  const bar = small ? [...entries.values()].reverse().find((e) => e.onSave) : undefined;
  // The page keeps room for the bar, so its last lines are not under it (styles/index.css).
  const barShown = !!bar && !held;
  useEffect(() => {
    if (!barShown) return;
    document.documentElement.dataset.unsavedBar = "";
    return () => {
      delete document.documentElement.dataset.unsavedBar;
    };
  }, [barShown]);


  return (
    <UnsavedContext value={registry}>
      <UNSAFE_NavigationContext value={value}>{children}</UNSAFE_NavigationContext>
      {bar && barShown && (
        <div
          role="region"
          aria-label="Unsaved changes"
          className="fixed inset-x-0 bottom-0 z-40 flex items-center gap-2 border-t border-border bg-surface px-4 py-2 shadow-[var(--shadow-pop)]"
        >
          <span className="mr-auto min-w-0 truncate text-xs text-fg-muted">Not saved: {bar.what}</span>
          {bar.onDiscard && (
            <Button size="sm" variant="ghost" onClick={bar.onDiscard}>
              Discard
            </Button>
          )}
          <Button size="sm" variant="primary" loading={bar.saving} onClick={bar.onSave}>
            Save
          </Button>
        </div>
      )}
      {held && (
        <Dialog open onOpenChange={(o) => !o && setHeld(null)}>
          <DialogContent
            title="Leave without saving?"
            description={`Your changes to ${list(names)} are not saved.`}
            // The safe answer has the keyboard: Enter keeps what was typed.
            onOpenAutoFocus={(e) => {
              e.preventDefault();
              stay.current?.focus();
            }}
            footer={
              <>
                <Button
                  size="sm"
                  variant="danger"
                  onClick={() => {
                    const go = held;
                    // What was typed goes with the page: nothing is left to ask about.
                    setEntries(new Map());
                    setHeld(null);
                    go();
                  }}
                >
                  Leave without saving
                </Button>
                <Button ref={stay} size="sm" variant="primary" onClick={() => setHeld(null)}>
                  Stay
                </Button>
              </>
            }
          >
            <p className="text-sm text-fg-muted">Stay to save them first.</p>
          </DialogContent>
        </Dialog>
      )}
    </UnsavedContext>
  );
}

const list = (names: string[]) =>
  names.length <= 1 ? (names[0] ?? "this page") : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;
