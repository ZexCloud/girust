use std::fs;
use std::sync::Arc;

use anyhow::{Context as _, bail};
use clap::{Parser, Subcommand};
use jiff::Timestamp;
use tracing::info;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

use girust::auth::TokenGenerator;
use girust::cli::{
    AdminCommands, AuthCommands, CredentialCommands, FolderCommands, NamespaceCommands,
    PermissionCommands, PrincipalCommands, RepoCommands, TagCommands, TokenCommands, UserCommands,
    print_credential_help, run_auth_login, run_auth_logout, run_credential_erase,
    run_credential_get, run_credential_store, run_folder_create, run_folder_delete,
    run_folder_list, run_folder_move, run_info, run_namespace_add, run_namespace_remove, run_new,
    run_permission_grant, run_permission_repo_grant, run_permission_repo_revoke,
    run_permission_revoke, run_principal_add, run_principal_remove, run_repo_clone,
    run_repo_delete, run_repo_move, run_repo_tag, run_reseal_secrets, run_rotate_secret_key,
    run_tag_create, run_tag_delete, run_token_create, run_token_revoke, run_user_list,
    run_user_reset_two_factor, run_user_set_admin, run_user_unlock,
};
use girust::config::{ServerConfig, ServerConfigOverrides};
use girust::server::{AppState, create_router};
use girust::store::{BlockingStore, SqliteStore};
use girust::types::{Namespace, Principal, Token};

fn create_token(
    generator: &TokenGenerator,
    is_admin: bool,
    principal_id: Option<String>,
) -> anyhow::Result<(Token, String)> {
    let (raw_token, lookup, hash) = generator.generate()?;
    let token = Token {
        id: Uuid::new_v4().to_string(),
        token_hash: hash,
        token_lookup: lookup,
        is_admin,
        principal_id,
        created_at: Timestamp::now(),
        expires_at: None,
        last_used_at: None,
        scope_repo_id: None,
        scope: None,
    };
    Ok((token, raw_token))
}

#[cfg(unix)]
fn set_restrictive_permissions(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Err(e) = fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
        tracing::warn!("Failed to set permissions on {}: {e}", path.display());
    }
}

#[derive(Parser)]
#[command(name = "girust")]
#[command(about = "A Git hosting server", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Administrative commands (requires direct database access)
    Admin {
        #[command(subcommand)]
        command: AdminCommands,
    },

    /// Start the server
    Serve {
        /// Config file path (default: ./server.toml or /etc/girust/server.toml)
        #[arg(long, short)]
        config: Option<String>,

        /// Host to bind to (default: 0.0.0.0, every address)
        #[arg(long)]
        host: Option<String>,

        /// Port to bind to (default: 3000)
        #[arg(long, short)]
        port: Option<u16>,

        /// Data directory for database and repositories (default: ./data)
        #[arg(long)]
        data_dir: Option<String>,

        /// Public base URL for external access (e.g., "https://git.example.com").
        /// Used for generating LFS action URLs. If not set, URLs are derived from request headers.
        #[arg(long)]
        public_base_url: Option<String>,

        /// Port for the SSH git server (SSH is disabled unless this is set)
        #[arg(long)]
        ssh_port: Option<u16>,

        /// Address for the SSH server to bind to (default: same as --host)
        #[arg(long)]
        ssh_host: Option<String>,

        /// Reverse proxy (IP or CIDR) whose X-Forwarded-For header is trusted for per-client
        /// rate limiting; repeat for several. Leave unset unless running behind a proxy.
        #[arg(long = "trusted-proxy")]
        trusted_proxies: Vec<String>,

        /// Serve the web app from this directory instead of the copy embedded in the binary
        #[arg(long)]
        web_dir: Option<String>,

        /// Directory that receives every outgoing email as a file (verification and password
        /// reset need it; there is no SMTP delivery yet)
        #[arg(long)]
        mail_outbox_dir: Option<String>,

        /// Who may create an account: "closed" (administrators only, the default) or "open"
        /// (anyone can register with a username, email and password)
        #[arg(long)]
        signup: Option<String>,

        /// What to do about email addresses: "off" (default), "optional" (send a confirmation
        /// link) or "required" (new accounts cannot sign in until confirmed; admins exempt).
        /// Anything but "off" needs [smtp] in the config file (or --mail-outbox-dir for testing)
        #[arg(long)]
        email_verification: Option<String>,

        /// Ask search engines not to index this server (X-Robots-Tag and /robots.txt)
        #[arg(long)]
        noindex: bool,

        /// Serve HTTPS from this PEM certificate chain (with --tls-key). Needs a https
        /// public_base_url. Certificates are reloaded when the file changes or on SIGHUP.
        #[arg(long)]
        tls_cert: Option<String>,

        /// The PEM private key for --tls-cert
        #[arg(long)]
        tls_key: Option<String>,

        /// With TLS, also listen on this plain-HTTP port (usually 80) and redirect to https
        #[arg(long)]
        http_redirect_port: Option<u16>,
    },

    /// Authentication commands
    Auth {
        #[command(subcommand)]
        command: AuthCommands,
    },

    /// Create a new repository
    New {
        /// Repository (format: namespace/repo or just repo for primary namespace)
        name: Option<String>,

        /// Git remote name (default: origin)
        #[arg(short, long, default_value = "origin")]
        remote: String,
    },

    /// Repository management
    Repo {
        #[command(subcommand)]
        command: RepoCommands,
    },

    /// Runs as a git hook (called by git itself, not by people)
    #[command(hide = true)]
    Hook {
        /// The hook: pre-receive
        name: String,
    },

    /// Tag management
    Tag {
        #[command(subcommand)]
        command: TagCommands,
    },

    /// Git credential helper (use: git config credential.helper "girust credential")
    Credential {
        #[command(subcommand)]
        command: Option<CredentialCommands>,
    },

    /// Folder management
    Folder {
        #[command(subcommand)]
        command: FolderCommands,
    },
}

fn run_init(data_dir: String, non_interactive: bool) -> anyhow::Result<()> {
    let data_path: std::path::PathBuf = data_dir.into();
    fs::create_dir_all(&data_path)?;

    let db_path = data_path.join("girust.db");
    let store = SqliteStore::new(&db_path)?;
    store.initialize()?;

    let token_file = data_path.join(".admin_token");

    if store.has_admin_token()? {
        bail!(
            "Server already initialized. Admin token exists at: {}",
            token_file.display()
        );
    }

    let generator = TokenGenerator::new();
    let (token, raw_token) = create_token(&generator, true, None)?;

    store.create_token(&token)?;
    fs::write(&token_file, &raw_token)?;

    #[cfg(unix)]
    set_restrictive_permissions(&token_file);

    println!();
    println!("========================================");
    println!("Admin token (save this, it won't be shown again):");
    println!();
    println!("  {raw_token}");
    println!();
    println!("Token also written to: {}", token_file.display());
    println!("========================================");
    println!();

    if !non_interactive {
        create_default_principal_prompt(&store, &generator)?;
    }

    Ok(())
}

fn create_default_principal_prompt(
    store: &SqliteStore,
    generator: &TokenGenerator,
) -> anyhow::Result<()> {
    let create_principal = inquire::Confirm::new("Would you like to create a default principal?")
        .with_default(false)
        .prompt()?;

    if !create_principal {
        return Ok(());
    }

    let username = inquire::Text::new("Username:")
        .with_validator(|input: &str| {
            if input.trim().is_empty() {
                Err("Username cannot be empty".into())
            } else if input.contains(char::is_whitespace) {
                Err("Username cannot contain whitespace".into())
            } else {
                Ok(inquire::validator::Validation::Valid)
            }
        })
        .prompt()?;

    let now = Timestamp::now();
    let namespace_id = Uuid::new_v4().to_string();
    let principal_id = Uuid::new_v4().to_string();

    let namespace = Namespace {
        id: namespace_id.clone(),
        name: username.clone(),
        created_at: now,
        repo_limit: None,
        storage_limit_bytes: None,
        external_id: None,
    };

    let principal = Principal {
        id: principal_id.clone(),
        primary_namespace_id: namespace_id,
        created_at: now,
        updated_at: now,
    };

    store.create_namespace(&namespace)?;
    store.create_principal(&principal)?;

    let (principal_token, raw_token) = create_token(generator, false, Some(principal_id))?;
    store.create_token(&principal_token)?;

    println!();
    println!("========================================");
    println!("Created principal '{username}' with token:");
    println!();
    println!("  {raw_token}");
    println!();
    println!("========================================");
    println!();

    Ok(())
}

fn main() -> anyhow::Result<()> {
    // a git hook: no logging set-up, and nothing printed but what the pusher should read
    {
        let mut args = std::env::args().skip(1);
        if args.next().as_deref() == Some("hook") {
            match args.next().as_deref() {
                Some("pre-receive") => std::process::exit(girust::hook::pre_receive()),
                _ => {
                    eprintln!("girust: unknown hook");
                    std::process::exit(1)
                }
            }
        }
    }
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("girust=info".parse()?))
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Hook { .. } => unreachable!("handled above"),
        Commands::Admin { command } => match command {
            AdminCommands::Init {
                data_dir,
                non_interactive,
            } => {
                run_init(data_dir, non_interactive)?;
            }
            AdminCommands::User { command } => match command {
                UserCommands::List { data_dir, json } => run_user_list(data_dir, json)?,
                UserCommands::Promote { data_dir, username } => {
                    run_user_set_admin(data_dir, username, true)?;
                }
                UserCommands::Demote { data_dir, username } => {
                    run_user_set_admin(data_dir, username, false)?;
                }
                UserCommands::Unlock { data_dir, username } => run_user_unlock(data_dir, username)?,
                UserCommands::ResetTwoFactor { data_dir, username } => {
                    run_user_reset_two_factor(data_dir, username)?;
                }
            },
            AdminCommands::Principal { command } => match command {
                PrincipalCommands::Add {
                    data_dir,
                    username,
                    create_token,
                    non_interactive,
                } => {
                    run_principal_add(data_dir, username, create_token, non_interactive)?;
                }
                PrincipalCommands::Remove {
                    data_dir,
                    principal_id,
                    non_interactive,
                    yes,
                } => {
                    run_principal_remove(data_dir, principal_id, non_interactive, yes)?;
                }
            },
            AdminCommands::Token { command } => match command {
                TokenCommands::Create {
                    data_dir,
                    principal_id,
                    expires_days,
                    non_interactive,
                } => {
                    run_token_create(data_dir, principal_id, expires_days, non_interactive)?;
                }
                TokenCommands::Revoke {
                    data_dir,
                    token_id,
                    non_interactive,
                    yes,
                } => {
                    run_token_revoke(data_dir, token_id, non_interactive, yes)?;
                }
            },
            AdminCommands::Namespace { command } => match command {
                NamespaceCommands::Add {
                    data_dir,
                    name,
                    non_interactive,
                } => {
                    run_namespace_add(data_dir, name, non_interactive)?;
                }
                NamespaceCommands::Remove {
                    data_dir,
                    namespace_id,
                    non_interactive,
                    yes,
                } => {
                    run_namespace_remove(data_dir, namespace_id, non_interactive, yes)?;
                }
            },
            AdminCommands::Permission { command } => match command {
                PermissionCommands::Grant {
                    data_dir,
                    principal_id,
                    namespace_id,
                    permissions,
                    non_interactive,
                } => {
                    run_permission_grant(
                        data_dir,
                        principal_id,
                        namespace_id,
                        permissions,
                        non_interactive,
                    )?;
                }
                PermissionCommands::Revoke {
                    data_dir,
                    principal_id,
                    namespace_id,
                    non_interactive,
                    yes,
                } => {
                    run_permission_revoke(
                        data_dir,
                        principal_id,
                        namespace_id,
                        non_interactive,
                        yes,
                    )?;
                }
                PermissionCommands::RepoGrant {
                    data_dir,
                    principal_id,
                    repo_id,
                    permissions,
                    non_interactive,
                } => {
                    run_permission_repo_grant(
                        data_dir,
                        principal_id,
                        repo_id,
                        permissions,
                        non_interactive,
                    )?;
                }
                PermissionCommands::RepoRevoke {
                    data_dir,
                    principal_id,
                    repo_id,
                    non_interactive,
                    yes,
                } => {
                    run_permission_repo_revoke(
                        data_dir,
                        principal_id,
                        repo_id,
                        non_interactive,
                        yes,
                    )?;
                }
            },
            AdminCommands::RotateSecretKey { data_dir } => run_rotate_secret_key(data_dir)?,
            AdminCommands::ResealSecrets { data_dir } => run_reseal_secrets(data_dir)?,
            AdminCommands::TestMail { to, config } => {
                run_test_mail(config, to)?;
            }
            AdminCommands::Backup {
                data_dir,
                out,
                no_lfs,
            } => {
                girust::cli::run_backup(data_dir, out, no_lfs)?;
            }
            AdminCommands::Restore { input, data_dir } => {
                girust::cli::run_restore(input, data_dir)?;
            }
            AdminCommands::Check { data_dir, git } => {
                girust::cli::run_check(data_dir, git)?;
            }
            AdminCommands::Info { data_dir, json } => {
                run_info(data_dir, json)?;
            }
        },
        Commands::Serve {
            config,
            host,
            port,
            data_dir,
            public_base_url,
            ssh_port,
            ssh_host,
            trusted_proxies,
            mail_outbox_dir,
            web_dir,
            signup,
            email_verification,
            noindex,
            tls_cert,
            tls_key,
            http_redirect_port,
        } => {
            let email_verification = email_verification
                .map(|v| v.parse::<girust::config::EmailVerification>())
                .transpose()
                .map_err(|e| anyhow::anyhow!("--email-verification: {e}"))?;
            let signup = signup
                .map(|v| v.parse::<girust::config::SignupMode>())
                .transpose()
                .map_err(|e| anyhow::anyhow!("--signup: {e}"))?;
            let overrides = ServerConfigOverrides {
                signup,
                email_verification,
                noindex,
                tls_cert: tls_cert.map(Into::into),
                tls_key: tls_key.map(Into::into),
                http_redirect_port,
                host,
                port,
                data_dir: data_dir.map(Into::into),
                public_base_url,
                ssh_port,
                ssh_host,
                trusted_proxies,
                mail_outbox_dir: mail_outbox_dir.map(Into::into),
                web_dir: web_dir.map(Into::into),
            };
            let config_path = config.as_ref().map(std::path::Path::new);
            let server_config = ServerConfig::load_with_overrides(config_path, overrides)?;
            run_server(server_config)?;
        }
        Commands::Auth { command } => match command {
            AuthCommands::Login {
                server,
                token,
                non_interactive,
            } => {
                run_auth_login(server, token, non_interactive)?;
            }
            AuthCommands::Logout => {
                run_auth_logout()?;
            }
        },
        Commands::New { name, remote } => {
            run_new(name, remote)?;
        }
        Commands::Repo { command } => match command {
            RepoCommands::Delete {
                repo,
                non_interactive,
                yes,
            } => {
                run_repo_delete(repo, non_interactive, yes)?;
            }
            RepoCommands::Clone {
                repo,
                non_interactive,
            } => {
                run_repo_clone(repo, non_interactive)?;
            }
            RepoCommands::Tag {
                repo,
                tags,
                non_interactive,
            } => {
                run_repo_tag(repo, tags, non_interactive)?;
            }
            RepoCommands::Move {
                repo,
                folder,
                non_interactive,
            } => {
                run_repo_move(repo, folder, non_interactive)?;
            }
        },
        Commands::Tag { command } => match command {
            TagCommands::Create {
                name,
                color,
                namespace,
                non_interactive,
            } => {
                run_tag_create(name, color, namespace, non_interactive)?;
            }
            TagCommands::Delete {
                tag_id,
                namespace,
                non_interactive,
                yes,
                force,
            } => {
                run_tag_delete(tag_id, namespace, non_interactive, yes, force)?;
            }
        },
        Commands::Credential { command } => match command {
            Some(CredentialCommands::Get) => {
                run_credential_get()?;
            }
            Some(CredentialCommands::Store) => {
                run_credential_store()?;
            }
            Some(CredentialCommands::Erase) => {
                run_credential_erase()?;
            }
            None => {
                print_credential_help();
            }
        },
        Commands::Folder { command } => match command {
            FolderCommands::Create {
                path,
                namespace,
                non_interactive,
            } => {
                run_folder_create(path, namespace, non_interactive)?;
            }
            FolderCommands::List {
                namespace,
                non_interactive,
            } => {
                run_folder_list(namespace, non_interactive)?;
            }
            FolderCommands::Delete {
                path,
                namespace,
                non_interactive,
                yes,
            } => {
                run_folder_delete(path, namespace, non_interactive, yes)?;
            }
            FolderCommands::Move {
                old_path,
                new_path,
                namespace,
                non_interactive,
            } => {
                run_folder_move(old_path, new_path, namespace, non_interactive)?;
            }
        },
    }

    Ok(())
}

/// The configured way of sending email, if any.
fn build_mailer(config: &ServerConfig) -> anyhow::Result<Option<Arc<dyn girust::mail::Mailer>>> {
    if let Some(smtp) = &config.smtp {
        let m = girust::mail::smtp::SmtpMailer::new(smtp).map_err(|e| anyhow::anyhow!(e))?;
        info!(
            "Outgoing email goes through SMTP at {}:{} ({:?})",
            smtp.host,
            smtp.port(),
            smtp.tls
        );
        return Ok(Some(Arc::new(m)));
    }
    if let Some(dir) = &config.mail_outbox_dir {
        info!("Outgoing email is written to {}", dir.display());
        return Ok(Some(Arc::new(girust::mail::FileMailer::new(dir))));
    }
    Ok(None)
}

fn run_test_mail(config: Option<String>, to: String) -> anyhow::Result<()> {
    let cfg = ServerConfig::load_with_overrides(
        config.as_deref().map(std::path::Path::new),
        ServerConfigOverrides::default(),
    )?;
    let mailer = build_mailer(&cfg)?
        .context("no email delivery is configured (set [smtp] or mail_outbox_dir)")?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(mailer.send(girust::mail::Mail {
            to: to.clone(),
            subject: "girust test message".into(),
            body: "If you can read this, girust can send email.".into(),
        }))
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    println!("Test message sent to {to}");
    Ok(())
}

#[tokio::main]
async fn run_server(config: ServerConfig) -> anyhow::Result<()> {
    let token_file = config.data_dir.join(".admin_token");
    if !token_file.exists() {
        // first start: make the database and the bootstrap admin token ourselves, so that
        // `girust serve` alone is enough and the web app can walk through the setup
        info!(
            "First start: creating the database in {}",
            config.data_dir.display()
        );
        run_init(config.data_dir.to_string_lossy().into_owned(), true)?;
    }

    let store = match config.limits.db_pool_size {
        Some(n) => SqliteStore::with_pool_size(config.db_path(), n)?,
        None => SqliteStore::new(config.db_path())?,
    };
    store.initialize()?;
    if !store.has_admin_token()? {
        bail!(
            "Server not initialized. Run 'girust admin init' first to create the database and admin token."
        );
    }

    info!("Admin token available at {}", token_file.display());

    let mut state = AppState::new(
        Arc::new(store),
        config.data_dir.clone(),
        config.public_base_url.clone(),
    )
    .with_limits(config.limits.clone())
    .with_signup(config.signup.is_open())
    .with_email_verification(config.email_verification)
    .with_noindex(config.noindex)
    .with_trusted_proxies(config.trusted_proxy_nets()?);
    info!("Email verification: {}", config.email_verification.as_str());
    info!(
        "Sign-up is {}",
        if config.signup.is_open() {
            "OPEN: anyone can register"
        } else {
            "closed: administrators create accounts"
        }
    );
    {
        use girust::auth::secretbox::{KEY_ENV, KeySource, SecretBox};
        let env_key = std::env::var(KEY_ENV).ok();
        let env_previous = std::env::var(girust::auth::secretbox::PREVIOUS_KEY_ENV).ok();
        let (secrets, source) = SecretBox::resolve(
            &config.data_dir,
            env_key.as_deref(),
            env_previous.as_deref(),
        )
        .with_context(|| "cannot load the key that protects stored secrets")?;
        match source {
            KeySource::Env => info!("Stored secrets are sealed with the key from {KEY_ENV}"),
            KeySource::File(p) => {
                info!("Stored secrets are sealed with the key in {}", p.display())
            }
            KeySource::CreatedFile(p) => info!(
                "Created {} (the key that seals stored secrets). Back it up with the database: without it, two-factor secrets cannot be recovered.",
                p.display()
            ),
        }
        if secrets.has_previous() {
            info!(
                "A previous secret key is configured: secrets sealed with it are re-sealed when used. Run `girust admin reseal-secrets` to finish the rotation."
            );
        }
        state = state.with_secret_box(Arc::new(secrets));
    }
    if let Some(dir) = &config.web_dir {
        info!("Serving the web app from {}", dir.display());
        state = state.with_web_dir(dir.clone());
    }
    match &config.public_base_url {
        Some(url) => {
            match girust::server::passkeys::build_webauthn(url, config.webauthn_rp_id.as_deref()) {
                Ok(wa) => {
                    info!("Passkeys are enabled for {url}");
                    state = state.with_webauthn(wa);
                }
                Err(e) => tracing::warn!("Passkeys are disabled: {e}"),
            }
        }
        None => info!("Passkeys are disabled (set public_base_url to the server's https address)"),
    }
    if let Some(mailer) = build_mailer(&config)? {
        state = state.with_mailer(mailer);
    }
    // choices made in the web app (first-run setup, Admin page) win over server.toml
    girust::server::setup::apply_saved(&state).await;
    if !state.store.has_any_user().await? {
        state
            .account_exists
            .store(false, std::sync::atomic::Ordering::Relaxed);
        let url = config.public_base_url.clone().unwrap_or_else(|| {
            format!(
                "http://{}",
                config
                    .socket_addr()
                    .map_or_else(|_| "localhost".into(), |a| a.to_string())
            )
        });
        info!("No accounts yet. Open {url} in a browser to finish the setup.");
        info!(
            "The setup asks for the admin token, which is in {}",
            token_file.display()
        );
    }
    let state = Arc::new(state);

    girust::server::maintenance::spawn(Arc::clone(&state));

    let app = create_router(Arc::clone(&state));
    let addr = config.socket_addr()?;

    info!("Starting server on {}", addr);

    // SIGTERM / Ctrl-C: stop accepting, let in-flight requests finish, and give up after a grace
    // period so a stuck client cannot keep the process alive forever.
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        shutdown_signal().await;
        info!(
            "Shutting down (waiting up to {}s for requests in flight)",
            SHUTDOWN_GRACE.as_secs()
        );
        let _ = stop_tx.send(true);
    });

    // behind a reverse proxy every visitor looks like the proxy unless it is declared as trusted,
    // and then the per-client limits would apply to everybody together
    if config.tls.is_none()
        && config.trusted_proxies.is_empty()
        && config
            .public_base_url
            .as_deref()
            .is_some_and(|u| u.starts_with("https://"))
    {
        tracing::warn!(
            "public_base_url is https but TLS is not served here and no trusted_proxies are set: if a reverse proxy sits in front, set trusted_proxies (or every visitor shares one rate-limit allowance)"
        );
    }
    let limits = girust::server::listener::ListenerLimits {
        header_read_timeout: std::time::Duration::from_secs(config.limits.header_read_timeout_secs),
        max_connections: config.limits.max_connections,
    };
    // a certificate that cannot be read stops the server here, not at the first visitor
    let tls = match &config.tls {
        Some(t) => Some(girust::server::listener::TlsState::load(
            girust::server::listener::TlsFiles {
                cert: t.cert_file.clone(),
                key: t.key_file.clone(),
            },
        )?),
        None => None,
    };
    let listener = tokio::net::TcpListener::bind(addr).await?;
    match &tls {
        Some(_) => info!("Serving HTTPS on {addr}"),
        None => info!("Serving plain HTTP on {addr} (use [tls] or a reverse proxy for https)"),
    }
    if let (Some(t), Some(state)) = (&config.tls, &tls) {
        tokio::spawn(Arc::clone(state).watch(
            std::time::Duration::from_secs(t.reload_check_secs),
            stop_rx.clone(),
        ));
    }
    let http = girust::server::listener::serve(listener, app, tls, limits, stop_rx.clone());

    // with TLS, an optional plain-HTTP port that only redirects to the https address
    let redirect_stop = stop_rx.clone();
    let redirect = async {
        match config.tls.as_ref().and_then(|t| t.http_redirect_port) {
            Some(port) => {
                let target = config.public_base_url.clone().unwrap_or_default();
                let l = tokio::net::TcpListener::bind((config.host.as_str(), port))
                    .await
                    .with_context(|| format!("cannot listen on port {port} for the redirect"))?;
                info!("Redirecting http on port {port} to {target}");
                girust::server::listener::serve_redirect(l, target, limits, redirect_stop).await
            }
            None => std::future::pending().await,
        }
    };

    // SSH is opt-in. If it is enabled but fails (e.g. the port is taken) the whole server
    // stops with an error instead of silently running without it.
    let ssh = async {
        match config.ssh_socket_addr()? {
            Some(addr) => {
                girust::ssh::serve(
                    state,
                    girust::ssh::SshConfig {
                        addr,
                        host_key_path: config.ssh_host_key_path(),
                    },
                )
                .await
            }
            None => std::future::pending().await,
        }
    };

    let mut stop = stop_rx;
    let force = async move {
        let _ = stop.wait_for(|stopped| *stopped).await;
        tokio::time::sleep(SHUTDOWN_GRACE).await;
    };

    tokio::select! {
        r = http => r,
        r = redirect => r,
        r = ssh => r,
        () = force => {
            tracing::warn!("Grace period over, exiting with requests still in flight");
            Ok(())
        }
    }
}

/// How long in-flight requests get to finish after a shutdown signal.
const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(30);

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}
