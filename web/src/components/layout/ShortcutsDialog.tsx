import { Dialog, DialogContent, Kbd } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { ADMIN_NAV, NAV, canSee } from "@/lib/nav";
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
      <DialogContent title="Keyboard shortcuts" description="Everything in RiftScope is reachable without a mouse.">
        <div className="label-mono mb-1">General</div>
        <Row keys={[modKey, "K"]} label="Open command menu" />
        <Row keys={["?"]} label="Show this help" />
        <Row keys={["["]} label="Collapse or expand the sidebar" />
        <Row keys={["/"]} label="Search the current list" />
        <div className="label-mono mt-4 mb-1">Go to</div>
        {[...NAV, ...ADMIN_NAV.slice(1)].filter((n) => canSee(n, can)).map((n) => (
          <Row
            key={n.id}
            keys={["G", n.key.toUpperCase()]}
            label={n.group === "Admin" ? `Admin · ${n.label}` : n.label}
          />
        ))}
      </DialogContent>
    </Dialog>
  );
}
