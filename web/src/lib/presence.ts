/* Whether a person is at the page. A session ends when it goes unused
   (RS_SESSION_IDLE_MINUTES), and a list that refreshes itself is not use:
   a read the page makes with nobody at it says so to the server
   (X-RiftScope-Background, lib/api.ts), which then leaves the clock alone. */

/** A read this long after the last click, key or scroll is the page's own. */
export const ATTENDED_MS = 60_000;

// Opening the page is the person's doing.
let lastInput = Date.now();

export function noteInput(at: number = Date.now()): void {
  lastInput = at;
}

/** Nobody has touched the page for a while, or it is not the tab in view. */
export function unattended(now: number = Date.now()): boolean {
  if (typeof document !== "undefined" && document.visibilityState === "hidden") return true;
  return now - lastInput > ATTENDED_MS;
}

if (typeof window !== "undefined") {
  for (const type of ["pointerdown", "keydown", "wheel", "touchstart"]) {
    window.addEventListener(type, () => noteInput(), { capture: true, passive: true });
  }
}
