import { Navigate, Route, Routes, useLocation, useParams } from "react-router-dom";

import { AppShell } from "@/components/layout/AppShell";
import { LoginPage } from "@/features/auth/LoginPage";
import { useAuth } from "@/features/auth/useAuth";
import { useSsoReturn } from "@/features/auth/useSsoReturn";
import { ProjectDetailPage } from "@/features/projects/ProjectDetailPage";
import { ProjectsPage } from "@/features/projects/ProjectsPage";
import { FindingsPage } from "@/features/findings/FindingsPage";
import { HomePage } from "@/features/home/HomePage";
import { ScansDashboardPage } from "@/features/scans/ScansDashboardPage";
import { TargetPage } from "@/features/targets/TargetPage";
import { TargetsPage } from "@/features/targets/TargetsPage";
import { NotFoundPage } from "@/pages/NotFoundPage";
import { lazyPage } from "@/lib/lazyPage";
import { ADMIN_PERMISSIONS, returnPath } from "@/lib/nav";
import { BootScreen, ProtectedRoute } from "@/routes/ProtectedRoute";

// Pages no everyday workflow passes through (administration, settings, the
// design system) are fetched when first opened, not with the first load. The
// shell shows them under its Suspense (components/layout/AppShell.tsx).
const ApiTokensPage = lazyPage(() => import("@/features/account/ApiTokensPage").then((m) => m.ApiTokensPage));
const SessionsPage = lazyPage(() => import("@/features/account/SessionsPage").then((m) => m.SessionsPage));
const SecondFactorPage = lazyPage(() =>
  import("@/features/account/SecondFactorPage").then((m) => m.SecondFactorPage),
);
const SignInSettingsPage = lazyPage(() =>
  import("@/features/auth/SignInSettingsPage").then((m) => m.SignInSettingsPage),
);
const AuditPage = lazyPage(() => import("@/features/audit/AuditPage").then((m) => m.AuditPage));
const SuppressionRulesPage = lazyPage(() =>
  import("@/features/findings/SuppressionRulesPage").then((m) => m.SuppressionRulesPage),
);
const AiConsolePage = lazyPage(() => import("@/features/ai/AiConsolePage").then((m) => m.AiConsolePage));
const AiSettingsPage = lazyPage(() => import("@/features/ai/AiSettingsPage").then((m) => m.AiSettingsPage));
const OrganizationsPage = lazyPage(() =>
  import("@/features/organizations/OrganizationsPage").then((m) => m.OrganizationsPage),
);
const NotificationsPage = lazyPage(() => import("@/features/system/NotificationsPage").then((m) => m.NotificationsPage));
const OfflinePage = lazyPage(() => import("@/features/system/OfflinePage").then((m) => m.OfflinePage));
const ReportIdentityPage = lazyPage(() =>
  import("@/features/reports/ReportIdentityPage").then((m) => m.ReportIdentityPage),
);
const AgentAccessPage = lazyPage(() =>
  import("@/features/system/AgentAccessPage").then((m) => m.AgentAccessPage),
);
const RetentionPage = lazyPage(() =>
  import("@/features/system/RetentionPage").then((m) => m.RetentionPage),
);
const SystemCheckPage = lazyPage(() =>
  import("@/features/system/SystemCheckPage").then((m) => m.SystemCheckPage),
);
const ScanConfigurationPage = lazyPage(() =>
  import("@/features/system/ScanConfigurationPage").then((m) => m.ScanConfigurationPage),
);
// A finding's own page is opened from a list: fetched the first time one is.
const FindingPage = lazyPage(() => import("@/features/findings/FindingPage").then((m) => m.FindingPage));
const ApprovalsPage = lazyPage(() => import("@/features/approvals/ApprovalsPage").then((m) => m.ApprovalsPage));
const ReportsPage = lazyPage(() => import("@/features/reports/ReportsPage").then((m) => m.ReportsPage));
const UsersPage = lazyPage(() => import("@/features/users/UsersPage").then((m) => m.UsersPage));
const AdminLayout = lazyPage(() => import("@/features/admin/AdminLayout").then((m) => m.AdminLayout));
const AdminOverviewPage = lazyPage(() =>
  import("@/features/admin/AdminOverviewPage").then((m) => m.AdminOverviewPage),
);
const AboutPage = lazyPage(() => import("@/features/admin/AboutPage").then((m) => m.AboutPage));
const GalleryPage = lazyPage(() => import("@/pages/GalleryPage").then((m) => m.GalleryPage));
const ScanPage = lazyPage(() => import("@/features/scans/ScanPage").then((m) => m.ScanPage));

export function App() {
  const { user, isLoading } = useAuth();
  useSsoReturn(user?.id);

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
        <Route index element={<HomePage />} />
        <Route
          path="projects"
          element={
            <ProtectedRoute permission="projects:read">
              <ProjectsPage />
            </ProtectedRoute>
          }
        />
        {/* A target's page is in the Targets section; its old address inside
            its project leads there with the same tab. */}
        <Route
          path="targets/:targetId"
          element={
            <ProtectedRoute permission="targets:read">
              <TargetPage />
            </ProtectedRoute>
          }
        />
        <Route path="projects/:projectId/targets/:targetId" element={<LegacyTargetRedirect />} />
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
          path="findings/rules"
          element={
            <ProtectedRoute permission="findings:triage">
              <SuppressionRulesPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="findings/:findingId"
          element={
            <ProtectedRoute permission="findings:read">
              <FindingPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="approvals"
          element={
            <ProtectedRoute anyOf={["scans:run", "ai:approve", "targets:verify"]}>
              <ApprovalsPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="reports"
          element={
            <ProtectedRoute permission="reports:read">
              <ReportsPage />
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
          path="scans/:scanId"
          element={
            <ProtectedRoute permission="targets:read">
              <ScanPage />
            </ProtectedRoute>
          }
        />
        <Route path="suppressions" element={<Moved to="/findings/rules" />} />
        {/* The Admin area: one menu entry, its own side menu. The old addresses lead to it. */}
        <Route
          path="admin"
          element={
            <ProtectedRoute anyOf={ADMIN_PERMISSIONS}>
              <AdminLayout />
            </ProtectedRoute>
          }
        >
          <Route index element={<AdminOverviewPage />} />
          <Route
            path="organizations"
            element={
              <ProtectedRoute permission="orgs:manage">
                <OrganizationsPage />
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
            path="sign-in"
            element={
              <ProtectedRoute permission="users:manage">
                <SignInSettingsPage />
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
            path="scan-configuration"
            element={
              <ProtectedRoute permission="projects:manage">
                <ScanConfigurationPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="ai"
            element={
              <ProtectedRoute permission="ai:approve">
                <AiConsolePage />
              </ProtectedRoute>
            }
          />
          <Route
            path="ai-settings"
            element={
              <ProtectedRoute permission="system:manage">
                <AiSettingsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="notifications"
            element={
              <ProtectedRoute permission="system:manage">
                <NotificationsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="report-identity"
            element={
              <ProtectedRoute permission="system:manage">
                <ReportIdentityPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="agent-access"
            element={
              <ProtectedRoute permission="system:manage">
                <AgentAccessPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="retention"
            element={
              <ProtectedRoute permission="system:manage">
                <RetentionPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="licensing"
            element={
              <ProtectedRoute permission="system:manage">
                <OfflinePage />
              </ProtectedRoute>
            }
          />
          <Route
            path="system-check"
            element={
              <ProtectedRoute permission="system:manage">
                <SystemCheckPage />
              </ProtectedRoute>
            }
          />
          <Route path="about" element={<Moved to="/about" />} />
        </Route>
        <Route path="about" element={<AboutPage />} />
        <Route path="organizations" element={<Moved to="/admin/organizations" />} />
        <Route path="users" element={<Moved to="/admin/users" />} />
        <Route path="audit" element={<Moved to="/admin/audit" />} />
        <Route path="system/offline" element={<Moved to="/admin/licensing" />} />
        <Route path="system/notifications" element={<Moved to="/admin/notifications" />} />
        <Route path="system/scan-configuration" element={<Moved to="/admin/scan-configuration" />} />
        <Route path="system/scan-tuning" element={<Moved to="/admin/scan-configuration" />} />
        <Route path="system/ai" element={<Moved to="/admin/ai" />} />
        {/* A mobile app is a target: its builds are on its own page. The page
            that listed them across projects is gone; its address leads here. */}
        <Route path="mobile" element={<Navigate to="/targets" replace />} />
        <Route path="account/tokens" element={<ApiTokensPage />} />
        <Route path="account/second-factor" element={<SecondFactorPage />} />
        <Route path="account/sessions" element={<SessionsPage />} />
        <Route
          path="gallery"
          element={
            <ProtectedRoute permission="system:manage">
              <GalleryPage />
            </ProtectedRoute>
          }
        />
        {/* Inside the app, with its menu and search: an address that maps to nothing. */}
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}

/** Signed in on /login: go back to the page that asked for the sign-in. */
function SignedInRedirect() {
  const location = useLocation();
  return <Navigate to={returnPath(location.state)} replace />;
}

/** An old address of a page that moved: the same query and fragment, at its new place. */
function Moved({ to }: { to: string }) {
  const { search, hash } = useLocation();
  return <Navigate to={`${to}${search}${hash}`} replace />;
}

function LegacyTargetRedirect() {
  const { targetId = "" } = useParams();
  const { search, hash } = useLocation();
  return <Navigate to={`/targets/${targetId}${search}${hash}`} replace />;
}

function LegacyProjectRedirect() {
  const { id = "" } = useParams();
  return <Navigate to={`/projects/${id}`} replace />;
}
