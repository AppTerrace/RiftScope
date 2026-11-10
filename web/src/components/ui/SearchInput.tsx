import { Search, X } from "lucide-react";
import { useRef } from "react";

import { useSearchHotkey } from "@/lib/useSearchHotkey";
import { Input } from "./Input";
import { Kbd } from "./Kbd";

/** A list's search field: "/" focuses it, Escape or the × clears it. */
export function SearchInput({
  value,
  onChange,
  label,
  placeholder,
  className,
}: {
  value: string;
  onChange: (value: string) => void;
  /** Accessible name, e.g. "Search findings". */
  label: string;
  placeholder?: string;
  className?: string;
}) {
  const ref = useRef<HTMLInputElement>(null);
  useSearchHotkey(ref);
  return (
    <Input
      ref={ref}
      type="search"
      aria-label={label}
      placeholder={placeholder}
      className={className}
      leading={<Search />}
      trailing={
        value ? (
          <button
            type="button"
            aria-label="Clear search"
            onClick={() => {
              onChange("");
              ref.current?.focus();
            }}
            className="grid size-6 place-items-center rounded-[var(--radius-sm)] text-fg-subtle hover:text-fg"
          >
            <X className="size-3.5" />
          </button>
        ) : (
          <Kbd className="mr-1.5">/</Kbd>
        )
      }
      value={value}
      onChange={(e) => onChange(e.target.value)}
      onKeyDown={(e) => {
        if (e.key === "Escape" && value) {
          e.preventDefault();
          onChange("");
        }
      }}
    />
  );
}
