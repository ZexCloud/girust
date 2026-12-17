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

export interface Ref {
  name: string;
  type: 'branch' | 'tag';
  commit_sha: string;
  is_default: boolean;
}

export interface TreeEntry {
  name: string;
  path: string;
  type: 'dir' | 'file' | 'commit';
  size?: number;
  last_commit?: LastCommit;
}

export interface Blob {
  /** Sanitised HTML made by the server for Markdown files (asked for with `render=html`). */
  html?: string;
  size: number;
  content: string;
  is_binary: boolean;
  is_truncated: boolean;
}

export interface Readme {
  /** Sanitised HTML made by the server (asked for with `render=html`). */
  html?: string;
  filename: string;
  content: string;
  is_binary: boolean;
  is_truncated: boolean;
}

export interface Signature {
  name: string;
  email: string;
  date: string;
}

export interface Commit {
  sha: string;
  message: string;
  author: Signature;
  parent_shas: string[];
  stats?: { files_changed: number; additions: number; deletions: number };
}

export interface Diff {
  stats?: { files_changed: number; additions: number; deletions: number };
  patch: string;
}

export interface AdminUser extends User {
  is_active: boolean;
  created_at: string;
  locked_until?: string;
}

export interface AuditEntry {
  id: number;
  at: string;
  actor_name: string;
  method: string;
  path: string;
  status: number;
}

export interface Owner {
  name: string;
  display_name: string;
  is_user: boolean;
}

/** What `GET /lookup/{owner}/{name}` returns. */
export interface Lookup {
  repo: Repo;
  owner: Owner;
  viewer: { can_read: boolean; can_write: boolean; can_admin: boolean };
  empty: boolean;
  default_branch?: string;
  branches: number;
  tags: number;
}

export type ExploreItem = Repo & { owner: string };

export interface Profile extends Owner {
  created_at: string;
  repos: Repo[];
  next_cursor?: string;
  has_more: boolean;
}

export interface LastCommit {
  sha: string;
  message: string;
  author_name: string;
  date: string;
}

/** One language's share of a repository's code. */
export interface Language {
  name: string;
  color: string;
  bytes: number;
  percent: number;
}
