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
  /** An administrator has switched it off. */
  taken_down?: boolean;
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
  open_issues: number;
  open_pulls: number;
  forked_from?: { owner: string; name: string };
  /** Public forks. */
  forks: number;
  /** Set (for the owner and the administrators only) when the repository has been switched off. */
  takedown?: Takedown;
}

export interface Takedown {
  repo_id: string;
  reason: string;
  /** Only administrators are told who. */
  taken_by?: string;
  taken_at: string;
  /** `owner/name`, in the administrators' list. */
  repo: string;
}

export interface Report {
  id: string;
  kind: 'repo' | 'issue' | 'user';
  repo_id?: string;
  user_id?: string;
  label: string;
  path: string;
  reason: string;
  details: string;
  status: 'open' | 'actioned' | 'dismissed';
  note: string;
  reporter: string;
  resolved_by?: string;
  created_at: string;
  resolved_at?: string;
}

export interface Fork {
  id: string;
  name: string;
  owner: string;
  description?: string | null;
  public: boolean;
  created_at: string;
  /** The viewer may push to it, so can propose changes from it. */
  can_write: boolean;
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

// issues and pull requests
export type ThreadState = 'open' | 'closed' | 'merged';

export interface LabelRef {
  name: string;
  color: string;
  description: string;
}

export interface Label extends LabelRef {
  id: string;
  /** Open issues and pull requests carrying it. */
  open: number;
}

export interface IssueSummary {
  number: number;
  title: string;
  state: ThreadState;
  author: string;
  comments: number;
  created_at: string;
  updated_at: string;
  closed_at?: string | null;
  base_ref?: string | null;
  head_ref?: string | null;
  labels: LabelRef[];
  assignees: string[];
}

export interface IssueList {
  items: IssueSummary[];
  counts: { open: number; closed: number };
  page: number;
  has_more: boolean;
}

export interface TimelineEntry {
  id: string;
  event: 'comment' | 'closed' | 'reopened' | 'merged' | 'review';
  author: string;
  body: string;
  /** Sanitised by the server (src/markdown.rs); the only text ever put into a page as HTML. */
  body_html: string;
  created_at: string;
  updated_at: string;
  can_edit: boolean;
  review_state?: 'approved' | 'changes_requested' | 'commented';
  /** A review of an older head than the one now. */
  outdated?: boolean;
  line_comments?: LineComment[];
}

export interface LineComment {
  id: string;
  path: string;
  side: 'old' | 'new';
  line: number;
  /** Sanitised by the server. */
  body_html: string;
  author: string;
  created_at: string;
  outdated: boolean;
}

/** A line comment not sent yet: it goes out with the review. */
export interface DraftLineComment {
  path: string;
  side: 'old' | 'new';
  line: number;
  body: string;
}

export interface PullInfo {
  base_exists: boolean;
  head_exists: boolean;
  base_sha?: string | null;
  head_sha?: string | null;
  ahead: number;
  behind: number;
  mergeable?: boolean | null;
  /** `owner/name` of the fork the head branch is in. */
  head_repo?: string;
}

export interface Thread extends IssueSummary {
  kind: 'issue' | 'pull';
  body: string;
  body_html: string;
  merge_sha?: string | null;
  merged_by?: string | null;
  timeline: TimelineEntry[];
  rights: { signed_in: boolean; can_comment: boolean; can_edit: boolean; can_close: boolean; can_merge: boolean; can_triage: boolean; can_label: boolean };
  pull?: PullInfo;
  reviews?: { approved_by: string[]; changes_requested_by: string[] };
  merge_gate?: MergeGate;
  line_comments?: LineComment[];
}

export interface PullCommits {
  commits: Commit[];
  truncated: boolean;
}

export interface NotificationItem {
  id: string;
  reason: 'mention' | 'assigned' | 'author' | 'participating' | 'owner';
  summary: string;
  actor: string;
  updated_at: string;
  read: boolean;
  kind: 'issue' | 'pull';
  number: number;
  title: string;
  state: 'open' | 'closed' | 'merged';
  owner: string;
  repo: string;
}

export interface NotificationList {
  items: NotificationItem[];
  unread: number;
  has_more: boolean;
}

/** What branch protection still asks of an open pull request. */
export interface MergeGate {
  required_approvals: number;
  approvals: number;
  outdated_approvals: number;
  changes_requested_by: string[];
  blocked?: string;
  can_bypass: boolean;
}

export interface BranchRule {
  id: string;
  pattern: string;
  restrict_pushes: boolean;
  block_force_push: boolean;
  block_deletion: boolean;
  required_approvals: number;
  dismiss_stale: boolean;
  block_changes_requested: boolean;
  enforce_admins: boolean;
}
