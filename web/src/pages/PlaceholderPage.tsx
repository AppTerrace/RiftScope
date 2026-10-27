import type { LucideIcon } from "lucide-react";

import { PageHeader } from "@/components/layout/PageHeader";
import { EmptyState } from "@/components/ui";

export function PlaceholderPage({
  title,
  description,
  icon,
  phase,
}: {
  title: string;
  description: string;
  icon: LucideIcon;
  phase: string;
}) {
  return (
    <div>
      <PageHeader title={title} description={description} />
      <div className="p-6">
        <EmptyState
          icon={icon}
          title={`${title} arrives in ${phase}`}
          description="This module is scaffolded but not yet implemented. Foundation and routing are in place."
        />
      </div>
    </div>
  );
}
