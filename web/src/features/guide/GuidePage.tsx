import { useQuery } from "@tanstack/react-query";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import { ErrorState, Panel, PanelHeader, Skeleton } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api } from "@/lib/api";
import type { RoleInfo } from "@/lib/types";
import { RoleMatrix, YourAccess } from "./access";

/** Where a new team member or a client starts: how the workspace works and
 *  who may do what. */
export function GuidePage() {
  const { user, can } = useAuth();
  // The full matrix comes from /roles, which the API serves to users:read only.
  const canRoles = can("users:read");
  const roles = useQuery({ queryKey: ["roles"], queryFn: () => api.get<RoleInfo[]>("/roles"), enabled: canRoles });

  if (!user) return null;

  return (
    <div>
      <PageHeader
        eyebrow="Workspace"
        title="User guide"
        description="How RiftScope works and who can do what. Start here if you are new to the workspace."
      />
      <PageBody className="space-y-5">
        {canRoles ? (
          <>
            {/* The matrix needs the width; on a phone the viewer's own column is listed instead. */}
            <YourAccess role={user.role} permissions={user.permissions} className="sm:hidden" />
            {roles.data ? (
              <RoleMatrix roles={roles.data} current={user.role} className="hidden sm:block" />
            ) : roles.isError ? (
              <Panel className="hidden sm:block">
                <PanelHeader eyebrow="RBAC" title="Role matrix" />
                <ErrorState
                  title="Couldn't load the role matrix"
                  message={(roles.error as Error).message}
                  onRetry={() => void roles.refetch()}
                />
              </Panel>
            ) : (
              <Panel className="hidden space-y-3 p-4 sm:block" aria-busy>
                <Skeleton className="w-40" />
                <Skeleton className="w-full" />
                <Skeleton className="w-3/4" />
              </Panel>
            )}
          </>
        ) : (
          <YourAccess role={user.role} permissions={user.permissions} />
        )}
      </PageBody>
    </div>
  );
}
