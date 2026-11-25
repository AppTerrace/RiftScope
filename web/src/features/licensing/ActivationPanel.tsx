import { AlertTriangle, Download, Hourglass, Wifi } from "lucide-react";
import type { ReactNode } from "react";

import { Button, CopyField, InfoTip, Panel, PanelBody, PanelHeader, Skeleton } from "@/components/ui";
import { downloadText } from "@/lib/csv";
import type { LicenseStatus } from "@/lib/types_ext";
import { days } from "./editions";
import { LicenseKeyField } from "./InstallLicense";
import {
  ACTIVATION_REQUEST_FILE,
  activationRequestText,
  useActivateOnline,
  useActivation,
  useLicenseKey,
} from "./license";

/** Activate: binds a license that requires it to this installation, with no
 *  network on either side. The request goes to the vendor; the activation key
 *  that comes back installs like any license key (docs/licensing.md §8.2).
 *  Shown while activation is pending or overdue. */
export function ActivationPanel({ license }: { license: LicenseStatus }) {
  const query = useActivation();
  const a = query.data;
  const overdue = (a?.status ?? license.activation) === "overdue";
  const left = a?.days_left ?? license.activation_days_left;
  const form = useLicenseKey({ activating: true });
  const online = useActivateOnline();

  return (
    <Panel>
      <PanelHeader eyebrow={a?.online ? "Activation" : "Offline activation"} title="Activate" />
      <PanelBody className="space-y-4">
        <p className="flex items-start gap-2 text-sm text-fg">
          {overdue ? (
            <AlertTriangle className="mt-0.5 size-4 shrink-0 text-danger" aria-hidden />
          ) : (
            <Hourglass className="mt-0.5 size-4 shrink-0 text-fg-muted" aria-hidden />
          )}
          <span>
            {overdue
              ? "Not activated: running as Community until activated. Nothing is lost meanwhile."
              : left != null
                ? `${days(left)} left to activate. Then RiftScope runs as Community until activated.`
                : "This license needs activating on this installation."}
          </span>
        </p>

        {a?.online && (
          <div className="space-y-2 border-b border-border pb-4">
            <div className="flex flex-wrap items-center gap-2">
              <Button variant="primary" onClick={() => online.mutate()} loading={online.isPending}>
                <Wifi /> Activate online
              </Button>
              <InfoTip label="About Activate online" side="right">
                Sends the license, this installation&rsquo;s ID and the RiftScope version to your vendor&rsquo;s server.
                Nothing about targets, scans or findings.
              </InfoTip>
            </div>
            {online.isError && (
              <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
                {online.error.message}
              </p>
            )}
            <p className="text-xs text-fg-subtle">Or activate without a connection:</p>
          </div>
        )}

        <ol className="space-y-4">
          <Step n={1} text="Send this request to your vendor.">
            {query.isPending ? (
              <Skeleton className="h-14 w-full" />
            ) : query.isError ? (
              <div
                role="alert"
                className="flex flex-wrap items-center gap-2 border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg"
              >
                <span className="min-w-0 flex-1">{query.error.message}</span>
                <Button size="sm" onClick={() => void query.refetch()}>
                  Retry
                </Button>
              </div>
            ) : a?.request ? (
              <>
                <CopyField label="Activation request" value={a.request} wrap />
                <Button
                  size="sm"
                  onClick={() =>
                    downloadText(ACTIVATION_REQUEST_FILE, activationRequestText(a), "text/plain;charset=utf-8")
                  }
                >
                  <Download /> Download
                </Button>
              </>
            ) : null}
          </Step>
          <Step n={2} text="They send back an activation key." />
          <Step n={3} text="Paste it here.">
            <form onSubmit={form.submit} className="space-y-2">
              <LicenseKeyField id="activation-key" label="Activation key" form={form} />
              <div className="flex justify-end">
                <Button
                  type="submit"
                  size="sm"
                  variant="primary"
                  loading={form.install.isPending}
                  disabled={!form.ready}
                >
                  Install
                </Button>
              </div>
            </form>
          </Step>
        </ol>
      </PanelBody>
    </Panel>
  );
}

function Step({ n, text, children }: { n: number; text: string; children?: ReactNode }) {
  return (
    <li className="flex gap-3">
      <span className="grid size-5 shrink-0 place-items-center rounded-full border border-border-strong font-mono text-2xs text-fg-muted tabular-nums">
        {n}
      </span>
      <div className="min-w-0 flex-1 space-y-2">
        <p className="text-sm leading-5 text-fg">{text}</p>
        {children}
      </div>
    </li>
  );
}
