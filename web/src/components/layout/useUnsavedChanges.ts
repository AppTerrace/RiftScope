import { createContext, useCallback, useContext, useEffect, useLayoutEffect, useRef, useState } from "react";

export interface Unsaved {
  /** What is unsaved, as the question names it: "the scan settings". */
  what: string;
  /** Saves it, where one press can (the form is valid). */
  onSave?: () => void;
  onDiscard?: () => void;
  saving?: boolean;
}

export interface Registry {
  set: (id: symbol, entry: Unsaved | null) => void;
}

export const UnsavedContext = createContext<Registry | null>(null);

/** Marks a page form as holding unsaved work while `dirty`: leaving the page
 *  asks first, and on a small screen a bar at the foot of it offers `onSave`
 *  (leave it out while the form cannot be saved as it stands). Without the
 *  provider (a component rendered alone), it does nothing. */
export function useUnsavedChanges({
  dirty,
  what,
  onSave,
  onDiscard,
  saving = false,
}: Unsaved & { dirty: boolean }): void {
  const registry = useContext(UnsavedContext);
  const [id] = useState(() => Symbol(what));
  const actions = useRef({ onSave, onDiscard });
  useLayoutEffect(() => {
    actions.current = { onSave, onDiscard };
  });
  const save = useCallback(() => actions.current.onSave?.(), []);
  const discard = useCallback(() => actions.current.onDiscard?.(), []);
  const canSave = !!onSave;
  const canDiscard = !!onDiscard;
  useEffect(() => {
    if (!registry) return;
    registry.set(
      id,
      dirty ? { what, saving, onSave: canSave ? save : undefined, onDiscard: canDiscard ? discard : undefined } : null,
    );
  }, [registry, id, dirty, what, saving, canSave, canDiscard, save, discard]);
  useEffect(() => () => registry?.set(id, null), [registry, id]);
}
