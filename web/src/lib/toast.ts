/* Minimal toast store: call toast() from anywhere, <Toaster/> renders them. */
export type ToastTone = "default" | "success" | "error";

export interface ToastItem {
  id: number;
  title: string;
  description?: string;
  tone: ToastTone;
}

type Listener = () => void;

let items: ToastItem[] = [];
let nextId = 1;
const listeners = new Set<Listener>();

function emit() {
  for (const l of listeners) l();
}

export function toast(title: string, opts: { description?: string; tone?: ToastTone } = {}) {
  items = [...items, { id: nextId++, title, description: opts.description, tone: opts.tone ?? "default" }];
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
