/** What the API returns (see openapi.yaml). Only the fields the app uses. */
export interface User {
  id: string;
  username: string;
  email: string;
  display_name: string;
  email_verified: boolean;
  is_admin: boolean;
}

export interface Namespace {
  id: string;
  name: string;
}

export interface Repo {
  id: string;
  namespace_id: string;
  name: string;
  description?: string;
  public: boolean;
  size_bytes: number;
  last_push_at?: string;
  created_at: string;
  updated_at: string;
}

export interface Page<T> {
  items: T[];
  nextCursor?: string;
  hasMore: boolean;
}

export interface LoginSession {
  token_id: string;
  current: boolean;
  created_at: string;
  expires_at?: string;
  last_used_at?: string;
  user_agent?: string;
  ip?: string;
}
