import { useEffect, useLayoutEffect, useRef } from "react";

function isTyping(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target.isContentEditable;
}

export const isMac = typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform);
export const modKey = isMac ? "⌘" : "Ctrl";

/**
 * Global shortcuts:
 *  - mod+k        → onCommand
 *  - ?            → onHelp
 *  - [            → onToggleSidebar
 *  - g then <key> → onGo(key)   (chord window: 900ms)
 *  - n then <key> → onStart(key): start work (New scan, Add targets, …)
 * Single-key shortcuts are ignored while typing in a field.
 */
export function useHotkeys(handlers: {
  onCommand: () => void;
  onHelp: () => void;
  onToggleSidebar: () => void;
  onGo: (key: string) => void;
  onStart?: (key: string) => void;
}) {
  const ref = useRef(handlers);
  useLayoutEffect(() => {
    ref.current = handlers;
  });

  useEffect(() => {
    let chordUntil = 0;
    let chord: "g" | "n" = "g";
    function onKey(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        ref.current.onCommand();
        return;
      }
      if (e.metaKey || e.ctrlKey || e.altKey || isTyping(e.target)) return;
      if (document.querySelector("[role=dialog]")) return;

      const now = Date.now();
      if (now < chordUntil) {
        chordUntil = 0;
        if (chord === "n") ref.current.onStart?.(e.key.toLowerCase());
        else ref.current.onGo(e.key.toLowerCase());
        return;
      }
      if (e.key === "g" || e.key === "n") {
        chord = e.key;
        chordUntil = now + 900;
      } else if (e.key === "?") {
        e.preventDefault();
        ref.current.onHelp();
      } else if (e.key === "[") {
        e.preventDefault();
        ref.current.onToggleSidebar();
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
}
