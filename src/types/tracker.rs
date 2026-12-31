//! Issues and pull requests (one numbered sequence per repository) and their timelines.

use jiff::Timestamp;
use serde::Serialize;

/// An issue or a pull request. Pull requests carry the branch fields.
#[derive(Debug, Clone, Serialize)]
pub struct Issue {
    pub id: String,
    pub repo_id: String,
    pub number: i64,
    /// `issue` or `pull`.
    pub kind: String,
    pub title: String,
    pub body: String,
    /// `open`, `closed`, or (pull requests only) `merged`.
    pub state: String,
    #[serde(skip)]
    pub author_id: String,
    /// Username of the author, or `ghost` when the account no longer exists.
    pub author: String,
    pub base_ref: Option<String>,
    pub head_ref: Option<String>,
    /// The commits the pull request stood at when it stopped being open.
    pub base_sha: Option<String>,
    pub head_sha: Option<String>,
    pub merge_sha: Option<String>,
    pub merged_by: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub closed_at: Option<Timestamp>,
    /// Number of comments (not counting events such as "closed").
    pub comments: i64,
    pub labels: Vec<LabelRef>,
    /// Usernames.
    pub assignees: Vec<String>,
    /// Pull requests from a fork: the fork's repository id (`None`: a branch of this repository).
    #[serde(skip)]
    pub head_repo_id: Option<String>,
}

/// One entry of the timeline: a comment, or an event (`closed`, `reopened`, `merged`).
#[derive(Debug, Clone, Serialize)]
pub struct IssueComment {
    pub id: String,
    pub issue_id: String,
    pub event: String,
    #[serde(skip)]
    pub author_id: String,
    pub author: String,
    pub body: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

pub struct NewIssue {
    pub repo_id: String,
    pub kind: String,
    pub title: String,
    pub body: String,
    pub author_id: String,
    pub base_ref: Option<String>,
    pub head_ref: Option<String>,
    pub head_repo_id: Option<String>,
}

/// What to list. `state` of `None` lists everything; `closed` includes merged pull requests.
#[derive(Debug, Clone, Default)]
pub struct IssueFilter {
    pub kind: String,
    /// Only issues carrying the label with this name.
    pub label: Option<String>,
    pub assignee_id: Option<String>,
    pub state: Option<String>,
    pub query: String,
    pub author_id: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct IssueCounts {
    pub open: i64,
    /// Closed, and merged for pull requests.
    pub closed: i64,
}

/// A change of state, recorded in the timeline.
pub struct StateChange {
    pub from: String,
    pub to: String,
    pub actor_id: String,
    /// Pull requests: the commits to remember (`Some` on close and merge, `None` clears them on reopen).
    pub base_sha: Option<String>,
    pub head_sha: Option<String>,
    pub merge_sha: Option<String>,
}

/// A label as the repository defines it.
#[derive(Debug, Clone, Serialize)]
pub struct Label {
    pub id: String,
    #[serde(skip)]
    pub repo_id: String,
    pub name: String,
    /// `#rrggbb`.
    pub color: String,
    pub description: String,
    /// Open issues and pull requests carrying it (filled in by listings).
    pub open: i64,
}

/// A label as it appears on an issue.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LabelRef {
    pub name: String,
    pub color: String,
    pub description: String,
}

/// Something to tell a person about a thread.
#[derive(Debug, Clone)]
pub struct NewNotification {
    pub user_id: String,
    pub issue_id: String,
    /// `mention`, `assigned`, `author`, `participating` or `owner`.
    pub reason: String,
    pub actor_id: String,
    /// What happened, in a few words ("commented", "closed this").
    pub summary: String,
}

/// A notification as the list shows it.
#[derive(Debug, Clone, Serialize)]
pub struct NotificationView {
    pub id: String,
    pub reason: String,
    pub summary: String,
    /// Who did it (`ghost` if the account is gone).
    pub actor: String,
    pub updated_at: Timestamp,
    pub read: bool,
    pub kind: String,
    pub number: i64,
    pub title: String,
    pub state: String,
    pub owner: String,
    pub repo: String,
    #[serde(skip)]
    pub repo_id: String,
}

/// A comment on one line of a pull request, made as part of a review.
#[derive(Debug, Clone, Serialize)]
pub struct LineComment {
    pub id: String,
    pub path: String,
    /// `new` (an added or unchanged line) or `old` (a removed line).
    pub side: String,
    pub line: i64,
    pub body: String,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone)]
pub struct NewLineComment {
    pub path: String,
    pub side: String,
    pub line: i64,
    pub body: String,
}

#[derive(Debug, Clone)]
pub struct NewReview {
    pub issue_id: String,
    pub author_id: String,
    /// `approved`, `changes_requested` or `commented`.
    pub state: String,
    pub body: String,
    pub head_sha: Option<String>,
    pub comments: Vec<NewLineComment>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Review {
    pub id: String,
    pub issue_id: String,
    #[serde(skip)]
    pub author_id: String,
    pub author: String,
    pub state: String,
    pub body: String,
    pub head_sha: Option<String>,
    pub created_at: Timestamp,
    pub comments: Vec<LineComment>,
}

/// Events a webhook can ask for.
pub const WEBHOOK_EVENTS: &[&str] = &[
    "push",
    "issues",
    "pull_request",
    "issue_comment",
    "pull_request_review",
];

#[derive(Debug, Clone)]
pub struct Webhook {
    pub id: String,
    pub repo_id: String,
    pub url: String,
    /// Sealed (see `auth::secretbox`); empty for no signature. Never sent to a client.
    pub secret: String,
    pub events: Vec<String>,
    pub active: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, Serialize)]
pub struct WebhookDelivery {
    pub id: String,
    #[serde(skip)]
    pub hook_id: String,
    pub event: String,
    /// The response status, absent if there was no response.
    pub status: Option<i64>,
    pub error: String,
    pub duration_ms: i64,
    pub created_at: Timestamp,
}

/// A report about content or a person, as shown in the administrators' queue.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub id: String,
    #[serde(skip)]
    pub reporter_id: String,
    /// The reporter's username (only administrators see reports).
    #[serde(default)]
    pub reporter: String,
    /// `repo`, `user` or `issue`.
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(skip)]
    pub issue_id: Option<String>,
    /// What was reported, in words: `alice/site`, `@alice`, `alice/site#4`.
    pub label: String,
    /// Where to look at it in the web app.
    pub path: String,
    pub reason: String,
    pub details: String,
    /// `open`, `actioned` or `dismissed`.
    pub status: String,
    pub note: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<String>,
    pub created_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<Timestamp>,
}

/// A repository an administrator has switched off.
#[derive(Debug, Clone, Serialize)]
pub struct Takedown {
    pub repo_id: String,
    pub reason: String,
    /// Username of the administrator, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub taken_by: Option<String>,
    pub taken_at: Timestamp,
    /// `owner/name`, filled in for the administrators' list.
    #[serde(default)]
    pub repo: String,
}

/// Rules for the branches of a repository whose names match `pattern`.
#[derive(Debug, Clone, Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct BranchProtection {
    pub id: String,
    pub repo_id: String,
    pub pattern: String,
    pub restrict_pushes: bool,
    pub block_force_push: bool,
    pub block_deletion: bool,
    pub required_approvals: u32,
    pub dismiss_stale: bool,
    pub block_changes_requested: bool,
    pub enforce_admins: bool,
    pub created_at: Timestamp,
}
