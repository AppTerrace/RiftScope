import { Dialog, DialogContent, Kbd } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { ADMIN_ENTRY, ADMIN_NAV, NAV, START_ACTIONS, canSee } from "@/lib/nav";
import { modKey } from "@/lib/useHotkeys";

function Row({ keys, label }: { keys: string[]; label: string }) {
  return (
    <div className="flex h-8 items-center justify-between border-b border-border text-sm last:border-0">
      <span className="text-fg-muted">{label}</span>
      <span className="flex items-center gap-1">
        {keys.map((k, i) => (
          <Kbd key={i}>{k}</Kbd>
        ))}
      </span>
    </div>
  );
}

export function ShortcutsDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const { can } = useAuth();
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent title="Keyboard shortcuts">
        <div className="label-mono mb-1">General</div>
        <Row keys={[modKey, "K"]} label="Open command menu" />
        <Row keys={["?"]} label="Show this help" />
        <Row keys={["["]} label="Collapse or expand the sidebar" />
        <Row keys={["/"]} label="Search the current list" />
        {can("findings:read") && (
          <>
            <div className="label-mono mt-4 mb-1">On a finding</div>
            <Row keys={["J"]} label="Next finding in the list" />
            <Row keys={["K"]} label="Previous finding in the list" />
          </>
        )}
        <div className="label-mono mt-4 mb-1">Go to</div>
        {[...NAV, ADMIN_ENTRY, ...ADMIN_NAV.slice(1)].filter((n) => canSee(n, can)).map((n) => (
          <Row
            key={n.id}
            keys={["G", n.key.toUpperCase()]}
            label={n.group === "Admin" && n.id !== ADMIN_ENTRY.id ? `Admin · ${n.label}` : n.label}
          />
        ))}
        {START_ACTIONS.some((a) => can(a.permission)) && <div className="label-mono mt-4 mb-1">Start</div>}
        {START_ACTIONS.filter((a) => can(a.permission)).map((a) => (
          <Row key={a.id} keys={["N", a.key.toUpperCase()]} label={a.label.replace("…", "")} />
        ))}
      </DialogContent>
    </Dialog>
  );
}
