import { Navigate, Route, Routes, useLocation, useParams } from "react-router-dom";

import { AppShell } from "@/components/layout/AppShell";
import { ApiTokensPage } from "@/features/account/ApiTokensPage";
import { MobileAppsPage } from "@/features/apk/MobileAppsPage";
import { AuditPage } from "@/features/audit/AuditPage";
import { LoginPage } from "@/features/auth/LoginPage";
import { useAuth } from "@/features/auth/useAuth";
import { ProjectDetailPage } from "@/features/projects/ProjectDetailPage";
import { ProjectsPage } from "@/features/projects/ProjectsPage";
import { FindingsPage } from "@/features/findings/FindingsPage";
import { ResolutionLibraryPage } from "@/features/findings/ResolutionLibraryPage";
import { SuppressionRulesPage } from "@/features/findings/SuppressionRulesPage";
import { ScansDashboardPage } from "@/features/scans/ScansDashboardPage";
import { AiConsolePage } from "@/features/ai/AiConsolePage";
import { OrganizationsPage } from "@/features/organizations/OrganizationsPage";
import { NotificationsPage } from "@/features/system/NotificationsPage";
import { OfflinePage } from "@/features/system/OfflinePage";
import { ScanConfigurationPage } from "@/features/system/ScanConfigurationPage";
import { TargetPage } from "@/features/targets/TargetPage";
import { TargetsPage } from "@/features/targets/TargetsPage";
import { UsersPage } from "@/features/users/UsersPage";
import { GalleryPage } from "@/pages/GalleryPage";
import { NotFoundPage } from "@/pages/NotFoundPage";
import { OverviewPage } from "@/pages/OverviewPage";
import { returnPath } from "@/lib/nav";
import { BootScreen, ProtectedRoute } from "@/routes/ProtectedRoute";

export function App() {
  const { user, isLoading } = useAuth();

  return (
    <Routes>
      <Route
        path="/login"
        element={isLoading ? <BootScreen /> : user ? <SignedInRedirect /> : <LoginPage />}
      />
      <Route
        element={
          <ProtectedRoute>
            <AppShell />
          </ProtectedRoute>
        }
      >
        <Route index element={<OverviewPage />} />
        <Route
          path="projects"
          element={
            <ProtectedRoute permission="projects:read">
              <ProjectsPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="projects/:projectId/targets/:targetId"
          element={
            <ProtectedRoute permission="targets:read">
              <TargetPage />
            </ProtectedRoute>
          }
        />
        {/* Projects were called engagements; keep old links and bookmarks working. */}
        <Route path="engagements" element={<Navigate to="/projects" replace />} />
        <Route path="engagements/:id" element={<LegacyProjectRedirect />} />
        <Route
          path="projects/:id"
          element={
            <ProtectedRoute permission="projects:read">
              <ProjectDetailPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="targets"
          element={
            <ProtectedRoute permission="targets:read">
              <TargetsPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="findings"
          element={
            <ProtectedRoute permission="findings:read">
              <FindingsPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="scans"
          element={
            <ProtectedRoute permission="targets:read">
              <ScansDashboardPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="resolutions"
          element={
            <ProtectedRoute permission="findings:read">
              <ResolutionLibraryPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="suppressions"
          element={
            <ProtectedRoute permission="findings:triage">
              <SuppressionRulesPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="organizations"
          element={
            <ProtectedRoute permission="orgs:manage">
              <OrganizationsPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="audit"
          element={
            <ProtectedRoute permission="audit:read">
              <AuditPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="users"
          element={
            <ProtectedRoute permission="users:read">
              <UsersPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="system/offline"
          element={
            <ProtectedRoute permission="system:manage">
              <OfflinePage />
            </ProtectedRoute>
          }
        />
        {/* The whole APK feature is this one route (and one nav entry). */}
        <Route
          path="mobile"
          element={
            <ProtectedRoute permission="targets:read">
              <MobileAppsPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="system/notifications"
          element={
            <ProtectedRoute permission="system:manage">
              <NotificationsPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="system/scan-configuration"
          element={
            <ProtectedRoute permission="scans:run">
              <ScanConfigurationPage />
            </ProtectedRoute>
          }
        />
        {/* Old path kept so existing links/bookmarks still resolve. */}
        <Route
          path="system/scan-tuning"
          element={<Navigate to="/system/scan-configuration" replace />}
        />
        <Route
          path="system/ai"
          element={
            <ProtectedRoute permission="ai:propose">
              <AiConsolePage />
            </ProtectedRoute>
          }
        />
        <Route path="account/tokens" element={<ApiTokensPage />} />
        <Route path="gallery" element={<GalleryPage />} />
      </Route>
      <Route path="*" element={<NotFoundPage />} />
    </Routes>
  );
}

/** Signed in on /login: go back to the page that asked for the sign-in. */
function SignedInRedirect() {
  const location = useLocation();
  return <Navigate to={returnPath(location.state)} replace />;
}

function LegacyProjectRedirect() {
  const { id = "" } = useParams();
  return <Navigate to={`/projects/${id}`} replace />;
}
