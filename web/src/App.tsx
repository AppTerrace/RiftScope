import { Building2, Crosshair, FolderKanban, ScrollText } from "lucide-react";
import { Navigate, Route, Routes } from "react-router-dom";

import { AppShell } from "@/components/layout/AppShell";
import { LoginPage } from "@/features/auth/LoginPage";
import { useAuth } from "@/features/auth/useAuth";
import { UsersPage } from "@/features/users/UsersPage";
import { GalleryPage } from "@/pages/GalleryPage";
import { NotFoundPage } from "@/pages/NotFoundPage";
import { OverviewPage } from "@/pages/OverviewPage";
import { PlaceholderPage } from "@/pages/PlaceholderPage";
import { BootScreen, ProtectedRoute } from "@/routes/ProtectedRoute";

export function App() {
  const { user, isLoading } = useAuth();

  return (
    <Routes>
      <Route path="/login" element={isLoading ? <BootScreen /> : user ? <Navigate to="/" replace /> : <LoginPage />} />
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
                group="Assess"
                title="Engagements"
                description="Scoped assessments under a signed Rules of Engagement."
                icon={FolderKanban}
                phase="Phase 1"
                planned={[
                  "Create an engagement for a client organization",
                  "Upload the signed Rules of Engagement (stored, hashed, immutable)",
                  "Set the authorization window — nothing runs outside it",
                  "Record asset criticality to drive testing intensity",
                ]}
              />
            </ProtectedRoute>
          }
        />
        <Route
          path="targets"
          element={
            <ProtectedRoute permission="targets:read">
              <PlaceholderPage
                group="Assess"
                title="Targets"
                description="Assets you have proven you're allowed to test."
                icon={Crosshair}
                phase="Phase 1"
                planned={[
                  "Register web apps, APIs and hosts by type and base URL",
                  "Prove ownership with a DNS TXT record, a /.well-known token, or a signed letter",
                  "Targets reach 'ready' only once verified",
                  "A data-layer gate blocks anything unverified or outside its window",
                ]}
              />
            </ProtectedRoute>
          }
        />
        <Route
          path="organizations"
          element={
            <ProtectedRoute permission="orgs:manage">
              <PlaceholderPage
                group="Govern"
                title="Organizations"
                description="The clients you run engagements for."
                icon={Building2}
                phase="Phase 1"
                planned={[
                  "Create and manage client organizations",
                  "Scope client viewers to their own organization",
                  "See every engagement for an organization in one place",
                ]}
              />
            </ProtectedRoute>
          }
        />
        <Route
          path="audit"
          element={
            <ProtectedRoute permission="audit:read">
              <PlaceholderPage
                group="Govern"
                title="Audit log"
                description="Append-only record of every privileged action."
                icon={ScrollText}
                phase="Phase 1"
                planned={[
                  "Every sign-in, role change, verification and approval recorded",
                  "Append-only at the database level — rows can't be edited or deleted",
                  "Filter by actor, engagement, target and action",
                ]}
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
