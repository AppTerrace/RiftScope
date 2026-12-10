import { useCallback, useState } from "react";

const PREFIX = "rs.draft.";

function read(key: string): string {
  try {
    return sessionStorage.getItem(PREFIX + key) ?? "";
  } catch {
    // Storage switched off: the text lives as long as the page does.
    return "";
  }
}

function write(key: string, value: string): void {
  try {
    if (value) sessionStorage.setItem(PREFIX + key, value);
    else sessionStorage.removeItem(PREFIX + key);
  } catch {
    // As above.
  }
}

/** Text someone is still typing, kept in this browser tab under `key` until
 *  it is sent or cleared: moving on and coming back finds it again. It goes
 *  with the tab, and at sign-out (`clearDrafts`). Never for a secret.
 *  Returns the text, its setter, and `clear` for once it was sent. */
export function useDraft(key: string): [string, (value: string) => void, () => void] {
  const [state, setState] = useState(() => ({ key, value: read(key) }));
  // Another key (the next finding): its own draft, not the last one's text.
  const value = state.key === key ? state.value : read(key);
  const set = useCallback(
    (next: string) => {
      setState({ key, value: next });
      write(key, next);
    },
    [key],
  );
  const clear = useCallback(() => set(""), [set]);
  return [value, set, clear];
}

/** Forgets every draft: at sign-out, so the next person at this browser
 *  finds none of the last one's text. */
export function clearDrafts(): void {
  try {
    for (const key of Object.keys(sessionStorage)) {
      if (key.startsWith(PREFIX)) sessionStorage.removeItem(key);
    }
  } catch {
    // Nothing was kept.
  }
}
