import { Link } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import { Panel } from "@/components/ui";

/** What used to sit in the sidebar for everyone: the version, and the design
 *  system's page, which only people building RiftScope need. */
export function AboutPage() {
  return (
    <>
      <PageHeader title="About" description="This installation of RiftScope." />
      <PageBody>
        <Panel className="max-w-xl">
          <dl className="divide-y divide-border text-sm">
            <div className="flex items-center justify-between gap-4 px-4 py-3">
              <dt className="text-fg-muted">Version</dt>
              <dd className="font-mono text-fg">0.1</dd>
            </div>
            <div className="flex items-center justify-between gap-4 px-4 py-3">
              <dt className="text-fg-muted">Design system</dt>
              <dd>
                <Link to="/gallery" className="font-medium text-accent-text hover:underline">
                  Tokens and base components
                </Link>
              </dd>
            </div>
          </dl>
        </Panel>
      </PageBody>
    </>
  );
}
