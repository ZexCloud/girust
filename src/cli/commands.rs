use clap::Subcommand;

#[derive(Subcommand)]
pub enum AdminCommands {
    /// Initialize the server (create database and admin token)
    Init {
        /// Data directory for database and repositories
        #[arg(long, default_value = "./data")]
        data_dir: String,

        /// Skip interactive prompts
        #[arg(long)]
        non_interactive: bool,
    },

    /// Manage user accounts (list, make or remove an administrator, unlock, reset two-factor)
    User {
        #[command(subcommand)]
        command: UserCommands,
    },

    /// Manage principals
    Principal {
        #[command(subcommand)]
        command: PrincipalCommands,
    },

    /// Manage access tokens
    Token {
        #[command(subcommand)]
        command: TokenCommands,
    },

    /// Manage namespaces
    Namespace {
        #[command(subcommand)]
        command: NamespaceCommands,
    },

    /// Manage permissions
    Permission {
        #[command(subcommand)]
        command: PermissionCommands,
    },

    /// Send a test email with the configured delivery (SMTP or outbox) to check the setup
    TestMail {
        /// Address to send the test message to
        #[arg(long)]
        to: String,

        /// Config file path (default: ./server.toml or /etc/girust/server.toml)
        #[arg(long, short)]
        config: Option<String>,
    },

    /// Replace the key that protects stored secrets, keeping the old one until it is not needed.
    /// Run with the server stopped (or restart it afterwards).
    RotateSecretKey {
        /// Data directory for database and repositories
        #[arg(long, default_value = "./data")]
        data_dir: String,
    },

    /// Seal every stored secret with the current key, then remove the previous key
    ResealSecrets {
        /// Data directory for database and repositories
        #[arg(long, default_value = "./data")]
        data_dir: String,
    },

    /// Write a backup of the data directory (database, repositories, LFS, keys) to one file.
    /// Safe while the server runs. The file contains secrets: keep it private.
    Backup {
        /// Data directory for database and repositories
        #[arg(long, default_value = "./data")]
        data_dir: String,

        /// The backup file to create (a .tar.gz; an existing file is never overwritten)
        #[arg(long)]
        out: String,

        /// Leave LFS objects out (they can be large)
        #[arg(long)]
        no_lfs: bool,
    },

    /// Restore a backup into a new (or empty) data directory. Never overwrites an existing one.
    Restore {
        /// The backup file
        #[arg(long = "in")]
        input: String,

        /// The data directory to create
        #[arg(long)]
        data_dir: String,
    },

    /// Check the data directory: database integrity, repository files, permissions
    Check {
        /// Data directory for database and repositories
        #[arg(long, default_value = "./data")]
        data_dir: String,

        /// Also run `git fsck` on every repository (slow on big repositories)
        #[arg(long)]
        git: bool,
    },

    /// Show server status information
    Info {
        /// Data directory for database and repositories
        #[arg(long, default_value = "./data")]
        data_dir: String,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum UserCommands {
    /// List user accounts
    List {
        /// Data directory for database and repositories
        #[arg(long, default_value = "./data")]
        data_dir: String,

        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// Make a user an administrator
    Promote {
        #[arg(long, default_value = "./data")]
        data_dir: String,
        /// The user's name
        username: String,
    },

    /// Remove a user's administrator rights
    Demote {
        #[arg(long, default_value = "./data")]
        data_dir: String,
        /// The user's name
        username: String,
    },

    /// Clear a lockout caused by failed logins
    Unlock {
        #[arg(long, default_value = "./data")]
        data_dir: String,
        /// The user's name
        username: String,
    },

    /// Switch off a user's two-factor authentication (lost device and recovery codes)
    ResetTwoFactor {
        #[arg(long, default_value = "./data")]
        data_dir: String,
        /// The user's name
        username: String,
    },
}

#[derive(Subcommand)]
pub enum PrincipalCommands {
    /// Add a new principal with namespace and optional token
    Add {
        /// Data directory for database and repositories
        #[arg(long, default_value = "./data")]
        data_dir: String,

        /// Username for the new principal
        #[arg(long)]
        username: Option<String>,

        /// Create a token for the new principal
        #[arg(long)]
        create_token: bool,

        /// Skip interactive prompts (requires --username)
        #[arg(long)]
        non_interactive: bool,
    },

    /// Remove a principal
    Remove {
        /// Data directory for database and repositories
        #[arg(long, default_value = "./data")]
        data_dir: String,

        /// Principal ID to remove
        #[arg(long)]
        principal_id: Option<String>,

        /// Skip interactive prompts (requires --principal-id)
        #[arg(long)]
        non_interactive: bool,

        /// Skip confirmation prompt
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

#[derive(Subcommand)]
pub enum TokenCommands {
    /// Create a new access token
    Create {
        /// Data directory for database and repositories
        #[arg(long, default_value = "./data")]
        data_dir: String,

        /// Principal ID for the token
        #[arg(long)]
        principal_id: Option<String>,

        /// Token expiration in days (omit for no expiration)
        #[arg(long)]
        expires_days: Option<i64>,

        /// Skip interactive prompts (requires --principal-id)
        #[arg(long)]
        non_interactive: bool,
    },

    /// Revoke an access token
    Revoke {
        /// Data directory for database and repositories
        #[arg(long, default_value = "./data")]
        data_dir: String,

        /// Token ID to revoke
        #[arg(long)]
        token_id: Option<String>,

        /// Skip interactive prompts (requires --token-id)
        #[arg(long)]
        non_interactive: bool,

        /// Skip confirmation prompt
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

#[derive(Subcommand)]
pub enum NamespaceCommands {
    /// Add a new shared namespace
    Add {
        /// Data directory for database and repositories
        #[arg(long, default_value = "./data")]
        data_dir: String,

        /// Name for the new namespace
        #[arg(long)]
        name: Option<String>,

        /// Skip interactive prompts (requires --name)
        #[arg(long)]
        non_interactive: bool,
    },

    /// Remove a shared namespace
    Remove {
        /// Data directory for database and repositories
        #[arg(long, default_value = "./data")]
        data_dir: String,

        /// Namespace ID to remove
        #[arg(long)]
        namespace_id: Option<String>,

        /// Skip interactive prompts (requires --namespace-id)
        #[arg(long)]
        non_interactive: bool,

        /// Skip confirmation prompt
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

#[derive(Subcommand)]
pub enum PermissionCommands {
    /// Grant permissions to a principal on a namespace
    Grant {
        /// Data directory for database and repositories
        #[arg(long, default_value = "./data")]
        data_dir: String,

        /// Principal ID to grant permissions to
        #[arg(long)]
        principal_id: Option<String>,

        /// Namespace ID to grant access to
        #[arg(long)]
        namespace_id: Option<String>,

        /// Permissions to grant (comma-separated: repo:read,repo:write,repo:admin,namespace:read,namespace:write,namespace:admin)
        #[arg(long)]
        permissions: Option<String>,

        /// Skip interactive prompts (requires --principal-id, --namespace-id, --permissions)
        #[arg(long)]
        non_interactive: bool,
    },

    /// Revoke a principal's permissions on a namespace
    Revoke {
        /// Data directory for database and repositories
        #[arg(long, default_value = "./data")]
        data_dir: String,

        /// Principal ID to revoke permissions from
        #[arg(long)]
        principal_id: Option<String>,

        /// Namespace ID to revoke access from
        #[arg(long)]
        namespace_id: Option<String>,

        /// Skip interactive prompts (requires --principal-id and --namespace-id)
        #[arg(long)]
        non_interactive: bool,

        /// Skip confirmation prompt
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Grant permissions to a principal on a specific repository
    RepoGrant {
        /// Data directory for database and repositories
        #[arg(long, default_value = "./data")]
        data_dir: String,

        /// Principal ID to grant permissions to
        #[arg(long)]
        principal_id: Option<String>,

        /// Repository ID to grant access to
        #[arg(long)]
        repo_id: Option<String>,

        /// Permissions to grant (comma-separated: repo:read,repo:write,repo:admin)
        #[arg(long)]
        permissions: Option<String>,

        /// Skip interactive prompts (requires --principal-id, --repo-id, --permissions)
        #[arg(long)]
        non_interactive: bool,
    },

    /// Revoke a principal's permissions on a specific repository
    RepoRevoke {
        /// Data directory for database and repositories
        #[arg(long, default_value = "./data")]
        data_dir: String,

        /// Principal ID to revoke permissions from
        #[arg(long)]
        principal_id: Option<String>,

        /// Repository ID to revoke access from
        #[arg(long)]
        repo_id: Option<String>,

        /// Skip interactive prompts (requires --principal-id and --repo-id)
        #[arg(long)]
        non_interactive: bool,

        /// Skip confirmation prompt
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

#[derive(Subcommand)]
pub enum AuthCommands {
    /// Configure server URL and authentication token
    Login {
        /// Server URL
        #[arg(long)]
        server: Option<String>,

        /// Authentication token
        #[arg(long)]
        token: Option<String>,

        /// Skip interactive prompts
        #[arg(long)]
        non_interactive: bool,
    },

    /// Clear stored credentials
    Logout,
}

#[derive(Subcommand)]
pub enum RepoCommands {
    /// Delete a repository
    Delete {
        /// Repository (format: namespace/repo or just repo for primary namespace)
        repo: Option<String>,

        /// Skip interactive prompts
        #[arg(long)]
        non_interactive: bool,

        /// Skip confirmation
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Clone a repository
    Clone {
        /// Repository (format: namespace/repo or just repo for primary namespace)
        repo: Option<String>,

        /// Skip interactive prompts
        #[arg(long)]
        non_interactive: bool,
    },

    /// Set tags on a repository
    Tag {
        /// Repository (format: namespace/repo or just repo for primary namespace)
        repo: Option<String>,

        /// Tag IDs to set (comma-separated, replaces all existing tags)
        #[arg(long)]
        tags: Option<String>,

        /// Skip interactive prompts
        #[arg(long)]
        non_interactive: bool,
    },

    /// Move a repository to a folder
    Move {
        /// Repository (format: namespace/repo or just repo for primary namespace)
        repo: Option<String>,

        /// Folder path (use empty string "" to move to root)
        #[arg(long)]
        folder: String,

        /// Skip interactive prompts
        #[arg(long)]
        non_interactive: bool,
    },
}

#[derive(Subcommand)]
pub enum CredentialCommands {
    /// Output credentials for git (reads from stdin)
    Get,
    /// No-op (use 'girust auth login' instead)
    Store,
    /// Clear credentials if host matches
    Erase,
}

#[derive(Subcommand)]
pub enum TagCommands {
    /// Create a new tag
    Create {
        /// Tag name
        #[arg(long)]
        name: Option<String>,

        /// Tag color (hex, e.g., "ff0000")
        #[arg(long)]
        color: Option<String>,

        /// Namespace (default: primary)
        #[arg(short, long)]
        namespace: Option<String>,

        /// Skip interactive prompts
        #[arg(long)]
        non_interactive: bool,
    },

    /// Delete a tag
    Delete {
        /// Tag ID to delete
        #[arg(long)]
        tag_id: Option<String>,

        /// Namespace filter
        #[arg(short, long)]
        namespace: Option<String>,

        /// Skip interactive prompts
        #[arg(long)]
        non_interactive: bool,

        /// Skip confirmation
        #[arg(long, short = 'y')]
        yes: bool,

        /// Force delete even if tag has repos
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
pub enum FolderCommands {
    /// Create a new folder
    Create {
        /// Folder path (e.g., /engineering/backend)
        path: Option<String>,

        /// Namespace (default: primary)
        #[arg(short, long)]
        namespace: Option<String>,

        /// Skip interactive prompts
        #[arg(long)]
        non_interactive: bool,
    },

    /// List all folders
    List {
        /// Namespace (default: primary)
        #[arg(short, long)]
        namespace: Option<String>,

        /// Skip interactive prompts
        #[arg(long)]
        non_interactive: bool,
    },

    /// Delete a folder (cascades to subfolders, moves repos to root)
    Delete {
        /// Folder path to delete
        path: Option<String>,

        /// Namespace (default: primary)
        #[arg(short, long)]
        namespace: Option<String>,

        /// Skip interactive prompts
        #[arg(long)]
        non_interactive: bool,

        /// Skip confirmation
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Move/rename a folder
    Move {
        /// Current folder path
        old_path: Option<String>,

        /// New folder path
        new_path: Option<String>,

        /// Namespace (default: primary)
        #[arg(short, long)]
        namespace: Option<String>,

        /// Skip interactive prompts
        #[arg(long)]
        non_interactive: bool,
    },
}
