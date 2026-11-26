/* Minimal toast store: call toast() from anywhere, <Toaster/> renders them. */
export type ToastTone = "default" | "success" | "error";

/** A link the toast offers: "Download" for what was just made. */
export interface ToastAction {
  label: string;
  href: string;
  /** Saved as a file rather than opened. */
  download?: boolean;
}

export interface ToastItem {
  id: number;
  title: string;
  description?: string;
  tone: ToastTone;
  action?: ToastAction;
}

type Listener = () => void;

let items: ToastItem[] = [];
let nextId = 1;
const listeners = new Set<Listener>();

function emit() {
  for (const l of listeners) l();
}

export function toast(
  title: string,
  opts: { description?: string; tone?: ToastTone; action?: ToastAction } = {},
) {
  items = [
    ...items,
    { id: nextId++, title, description: opts.description, tone: opts.tone ?? "default", action: opts.action },
  ];
  emit();
}

export function dismissToast(id: number) {
  items = items.filter((t) => t.id !== id);
  emit();
}

export const toastStore = {
  subscribe(l: Listener) {
    listeners.add(l);
    return () => listeners.delete(l);
  },
  getSnapshot: () => items,
};
