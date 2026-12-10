import { Plus } from "lucide-react";
import { useId, useState } from "react";

import { Input } from "@/components/ui";
import { cn } from "@/lib/cn";
import type { Organization } from "@/lib/types";
import { sameOrganization } from "./organizationNames";

/** One box that finds an organization or names a new one: what is typed is
 *  the answer. A name that is listed is that organization; any other is a
 *  new one, for whoever may add one (`canCreate`), made with the project.
 *  `open` is whether its list shows, so the dialog can leave Escape to it. */
export function OrganizationBox({
  id,
  value,
  onChange,
  orgs,
  loading,
  canCreate,
  open,
  onOpenChange,
}: {
  id: string;
  value: string;
  onChange: (name: string) => void;
  orgs: readonly Organization[];
  loading: boolean;
  canCreate: boolean;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const listId = useId();
  const [active, setActive] = useState(-1);
  const typed = value.trim();
  const exact = sameOrganization(value, orgs);
  // The one that is chosen needs no narrowing: the whole list, to change it.
  const q = exact ? "" : typed.toLowerCase();
  const found = q ? orgs.filter((o) => o.name.toLowerCase().includes(q)) : orgs;
  const creates = canCreate && !!typed && !exact;
  const count = found.length + (creates ? 1 : 0);
  const shown = open && count > 0;
  const optionId = (i: number) => `${listId}-${i}`;

  function choose(i: number) {
    const org = found[i];
    if (org) onChange(org.name);
    // The last line names what is typed: it is already the answer.
    setActive(-1);
    onOpenChange(false);
  }

  return (
    <div className="relative">
      <Input
        id={id}
        role="combobox"
        aria-expanded={shown}
        aria-controls={listId}
        aria-autocomplete="list"
        aria-activedescendant={shown && active >= 0 ? optionId(active) : undefined}
        autoComplete="off"
        maxLength={200}
        placeholder={loading ? "Loading…" : canCreate ? "Find one, or name a new one" : "Find an organization"}
        value={value}
        onChange={(ev) => {
          onChange(ev.target.value);
          setActive(-1);
          onOpenChange(true);
        }}
        onFocus={() => onOpenChange(true)}
        onClick={() => onOpenChange(true)}
        onBlur={() => onOpenChange(false)}
        onKeyDown={(ev) => {
          if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
            ev.preventDefault();
            if (!shown) return onOpenChange(true);
            const step = ev.key === "ArrowDown" ? 1 : -1;
            setActive((i) => (i + step + count + (i < 0 && step < 0 ? 1 : 0)) % count);
          } else if (ev.key === "Enter" && shown && active >= 0) {
            // Chooses from the list; it does not create the project.
            ev.preventDefault();
            choose(active);
          }
        }}
      />
      <ul
        id={listId}
        role="listbox"
        aria-label="Organizations"
        hidden={!shown}
        className={cn(
          "absolute top-full right-0 left-0 z-10 mt-1 max-h-48 overflow-y-auto py-1",
          "rounded-[var(--radius-md)] border border-border bg-surface shadow-[var(--shadow-pop)]",
        )}
      >
        {shown &&
          found.map((o, i) => (
            <Option key={o.id} id={optionId(i)} active={i === active} selected={o.id === exact?.id} onChoose={() => choose(i)}>
              {o.name}
            </Option>
          ))}
        {shown && creates && (
          <Option
            id={optionId(found.length)}
            active={active === found.length}
            selected={false}
            onChoose={() => choose(found.length)}
          >
            <Plus aria-hidden className="size-3.5 shrink-0 text-fg-muted" />
            <span>New organization “{typed}”</span>
          </Option>
        )}
      </ul>
    </div>
  );
}

function Option({
  id,
  active,
  selected,
  onChoose,
  children,
}: {
  id: string;
  active: boolean;
  selected: boolean;
  onChoose: () => void;
  children: React.ReactNode;
}) {
  return (
    // The box keeps the keyboard: an option is reached with the arrow keys
    // from it (aria-activedescendant), and with the pointer here.
    // eslint-disable-next-line jsx-a11y/click-events-have-key-events
    <li
      id={id}
      role="option"
      aria-selected={selected}
      // The box keeps focus, so choosing does not first close the list.
      onMouseDown={(ev) => ev.preventDefault()}
      onClick={onChoose}
      className={cn(
        "flex min-h-8 cursor-default items-center gap-1.5 px-3 py-1.5 text-sm text-fg [overflow-wrap:anywhere] pointer-coarse:min-h-11",
        "hover:bg-surface-hover",
        active && "bg-surface-hover",
        selected && "font-medium",
      )}
    >
      {children}
    </li>
  );
}
