import { Check, Copy } from "lucide-react";
import { useState } from "react";

import { cn } from "@/lib/cn";
import { Button } from "./Button";
import { Tooltip } from "./Tooltip";

/** A machine value to copy: a DNS record, a file's contents, an id. `wrap`
 *  shows a long one (an activation request) whole, over several lines. */
export function CopyField({ value, label, wrap }: { value: string; label: string; wrap?: boolean }) {
  const [copied, setCopied] = useState(false);
  return (
    <div>
      <div className="label-mono mb-1">{label}</div>
      <div className="flex items-stretch gap-1.5">
        <code
          className={cn(
            "min-w-0 flex-1 rounded-[var(--radius-md)] border border-border bg-bg-subtle px-2.5 py-1.5 font-mono text-xs text-fg",
            wrap ? "leading-5 whitespace-normal wrap-anywhere" : "overflow-x-auto whitespace-nowrap",
          )}
        >
          {value}
        </code>
        <Tooltip content={copied ? "Copied" : "Copy"}>
          <Button
            variant="secondary"
            size="icon"
            aria-label={`Copy ${label}`}
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(value);
                setCopied(true);
                setTimeout(() => setCopied(false), 1200);
              } catch {
                /* clipboard may be blocked */
              }
            }}
          >
            {copied ? <Check className="text-accent-text" /> : <Copy />}
          </Button>
        </Tooltip>
      </div>
    </div>
  );
}
