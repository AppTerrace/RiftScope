import { useEffect, useState } from "react";

/** The current time, re-read every `intervalMs` while `active` — for elapsed
 *  times that should move on the screen. When not active it does not tick. */
export function useNow(active = true, intervalMs = 1000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active) return;
    // Catch up at once, so a clock that was idle does not start a tick behind.
    const first = window.setTimeout(() => setNow(Date.now()), 0);
    const id = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => {
      window.clearTimeout(first);
      window.clearInterval(id);
    };
  }, [active, intervalMs]);
  return now;
}
