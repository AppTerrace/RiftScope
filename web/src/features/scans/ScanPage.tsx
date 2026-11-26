import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import { Button, ErrorState, LoadingState } from "@/components/ui";
import { api, type ApiError } from "@/lib/api";
import { scanLabel } from "@/lib/labels";
import { targetPath } from "@/lib/nav";
import type { ScanRow } from "@/lib/types";

/** One scan, at its own address (/scans/:id). */
export function ScanPage() {
  const { scanId = "" } = useParams();
  const query = useQuery({
    queryKey: ["scan", scanId],
    queryFn: () => api.get<ScanRow>(`/scans/${scanId}`),
  });
  if (query.isPending) return <LoadingState />;
  if (query.isError || !query.data) {
    return (
      <PageBody>
        <ErrorState title="Scan not found" message={(query.error as ApiError | null)?.message} />
        <div className="mt-4 text-center">
          <Button asChild variant="secondary" size="sm">
            <Link to="/scans">Back to Scans</Link>
          </Button>
        </div>
      </PageBody>
    );
  }
  const scan = query.data;
  return (
    <div>
      <PageHeader
        title={scanLabel(scan)}
        actions={
          <Button asChild variant="secondary" size="sm">
            <Link to={targetPath("", scan.target_id)}>Open the target</Link>
          </Button>
        }
      />
    </div>
  );
}
