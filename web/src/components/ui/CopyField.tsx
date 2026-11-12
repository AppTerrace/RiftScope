import { Check, Copy } from "lucide-react";
import { useState } from "react";

import { Button } from "./Button";
import { Tooltip } from "./Tooltip";

/** A machine value to copy: a DNS record, a file's contents, an id. */
export function CopyField({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div>
      <div className="label-mono mb-1">{label}</div>
      <div className="flex items-stretch gap-1.5">
        <code className="min-w-0 flex-1 overflow-x-auto rounded-[var(--radius-md)] border border-border bg-bg-subtle px-2.5 py-1.5 font-mono text-xs whitespace-nowrap text-fg">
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
