import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";

/** Filter state kept in the URL's query string, so a filtered list survives a
 *  reload, can be linked to (the Overview does), and can be shared.
 *
 *  `defaults` names every key this page owns and its resting value; a key at
 *  its default is left out of the URL. Updates replace the history entry, so
 *  Back leaves the page instead of undoing one filter at a time. Pass several
 *  keys in one `set` call rather than calling it twice in a row. */
export function useQueryState<S extends Record<string, string>>(
  defaults: S,
): [S, (patch: Partial<S>) => void] {
  const [params, setParams] = useSearchParams();

  const state = useMemo(() => {
    const out: Record<string, string> = {};
    for (const key of Object.keys(defaults)) out[key] = params.get(key) ?? defaults[key]!;
    return out as S;
    // `defaults` is a static literal per call site.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [params]);

  const set = useCallback(
    (patch: Partial<S>) => {
      setParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          for (const [key, value] of Object.entries(patch)) {
            if (value === undefined || value === "" || value === defaults[key]) next.delete(key);
            else next.set(key, value);
          }
          return next;
        },
        { replace: true },
      );
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [setParams],
  );

  return [state, set];
}

/** A URL value narrowed to the allowed set, so a hand-edited or stale link
 *  falls back to the default instead of filtering everything out. */
export function oneOf<T extends string>(value: string, allowed: readonly T[], fallback: T): T {
  return (allowed as readonly string[]).includes(value) ? (value as T) : fallback;
}

/** A search box whose text is mirrored into the URL. The field itself runs on
 *  local state, since router updates are transitions and a controlled input
 *  bound straight to the URL can drop keystrokes; the URL follows a beat later.
 *  Filter the list with the returned text, not the URL value. */
export function useUrlText(initial: string, commit: (value: string) => void, delay = 250) {
  const [text, setText] = useState(initial);
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  const set = (value: string) => {
    setText(value);
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => commit(value), delay);
  };
  return [text, set] as const;
}
