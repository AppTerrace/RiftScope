// Types for the platform features: API tokens, notifications, scan
// configuration history, false-positive rules and issue-tracker sync.

export type ApiTokenStatus = "active" | "expired" | "revoked";

export interface ApiToken {
  id: string;
  name: string;
  /** The first characters of the token — enough to tell tokens apart. */
  prefix: string;
  read_only: boolean;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
  last_used_at: string | null;
  status: ApiTokenStatus;
  user_id: string;
  user_email: string;
  user_name: string;
}

/** Returned once, by the create call only. */
export interface ApiTokenCreated extends ApiToken {
  token: string;
}
