import { Badge } from "@/components/ui";
import { cn } from "@/lib/cn";

/** The mark of the sample project and its practice target, wherever either is named. */
export function SampleBadge({ className }: { className?: string }) {
  return (
    <Badge tone="outline" className={cn("shrink-0", className)}>
      Sample
    </Badge>
  );
}
