import { Building2, ClipboardList, ScrollText, Target } from "lucide-react";
import { Navigate, Route, Routes } from "react-router-dom";

import { AppShell } from "@/components/layout/AppShell";
import { useAuth } from "@/features/auth/useAuth";
import { LoginPage } from "@/features/auth/LoginPage";
import { UsersPage } from "@/features/users/UsersPage";
import { GalleryPage } from "@/pages/GalleryPage";
import { NotFoundPage } from "@/pages/NotFoundPage";
import { OverviewPage } from "@/pages/OverviewPage";
import { PlaceholderPage } from "@/pages/PlaceholderPage";
import { ProtectedRoute } from "@/routes/ProtectedRoute";

export function App() {
  const { user, isLoading } = useAuth();

  return (
    <Routes>
      <Route
        path="/login"
        element={isLoading ? null : user ? <Navigate to="/" replace /> : <LoginPage />}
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
          path="engagements"
          element={
            <ProtectedRoute permission="engagements:read">
              <PlaceholderPage
                title="Engagements"
                description="Scoped assessments with signed Rules of Engagement."
                icon={ClipboardList}
                phase="Phase 1"
              />
            </ProtectedRoute>
          }
        />
        <Route
          path="targets"
          element={
            <ProtectedRoute permission="targets:read">
              <PlaceholderPage
                title="Targets"
                description="Verified assets inside an engagement's authorization window."
                icon={Target}
                phase="Phase 1"
              />
            </ProtectedRoute>
          }
        />
        <Route
          path="organizations"
          element={
            <ProtectedRoute permission="orgs:manage">
              <PlaceholderPage
                title="Organizations"
                description="Client organizations you run engagements for."
                icon={Building2}
                phase="Phase 1"
              />
            </ProtectedRoute>
          }
        />
        <Route
          path="audit"
          element={
            <ProtectedRoute permission="audit:read">
              <PlaceholderPage
                title="Audit log"
                description="Append-only record of every privileged action."
                icon={ScrollText}
                phase="Phase 1"
              />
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
        <Route path="gallery" element={<GalleryPage />} />
      </Route>
      <Route path="*" element={<NotFoundPage />} />
    </Routes>
  );
}
