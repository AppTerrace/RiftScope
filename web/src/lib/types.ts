export type Role = "Admin" | "Lead" | "Tester" | "Developer" | "ClientViewer";

export interface User {
  id: string;
  email: string;
  name: string;
  role: Role;
  is_active: boolean;
  has_password: boolean;
  sso_linked: boolean;
  last_login_at: string | null;
  created_at: string;
}

export interface Me extends User {
  permissions: string[];
}

export interface AuthConfig {
  password_login_enabled: boolean;
  oidc_enabled: boolean;
  oidc_provider_name: string;
}

export interface RoleInfo {
  role: Role;
  permissions: string[];
}
