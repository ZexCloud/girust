//! `girust admin user ...`: managing accounts straight from the database, for the operator who
//! is locked out of the API (the bootstrap admin token can do the same over HTTP).
//!
//! Every change is also written to the admin audit log with the actor `cli`, so what an operator
//! did on the machine shows up next to what administrators did through the API.

use jiff::Timestamp;

use crate::store::BlockingStore;
use crate::types::{AuditEntry, User};

use super::init_store;

const ACTOR: &str = "cli";

fn find_user(store: &impl BlockingStore, username: &str) -> anyhow::Result<User> {
    store
        .get_user_by_username(&username.trim().to_lowercase())?
        .ok_or_else(|| anyhow::anyhow!("No user account named '{username}'"))
}

fn audit(store: &impl BlockingStore, action: &str, user: &User) {
    let entry = AuditEntry {
        id: 0,
        at: Timestamp::now(),
        actor_user_id: None,
        actor_name: ACTOR.into(),
        token_id: ACTOR.into(),
        method: "CLI".into(),
        path: format!("{action} {}", user.username),
        status: 200,
        ip: None,
    };
    if let Err(e) = store.record_audit(&entry) {
        // the change itself has been made; say so rather than pretend it did not happen
        eprintln!("warning: could not write the audit log entry: {e}");
    }
}

pub fn run_user_list(data_dir: String, json: bool) -> anyhow::Result<()> {
    let store = init_store(&data_dir)?;
    let mut users = Vec::new();
    let mut cursor = String::new();
    loop {
        let page = store.list_users(&cursor, 500)?;
        let Some(last) = page.last() else { break };
        cursor = last.id.clone();
        users.extend(page);
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&users)?);
        return Ok(());
    }
    if users.is_empty() {
        println!("No user accounts.");
    }
    for u in &users {
        let mut flags = Vec::new();
        if u.is_admin {
            flags.push("admin");
        }
        if !u.is_active {
            flags.push("disabled");
        }
        if u.locked_until.is_some_and(|t| t > Timestamp::now()) {
            flags.push("locked");
        }
        if store.get_totp(&u.id)?.is_some_and(|c| c.confirmed) {
            flags.push("2fa");
        }
        println!(
            "{:<24} {:<32} {}",
            u.username,
            u.email,
            if flags.is_empty() {
                String::new()
            } else {
                format!("[{}]", flags.join(", "))
            }
        );
    }
    Ok(())
}

pub fn run_user_set_admin(data_dir: String, username: String, admin: bool) -> anyhow::Result<()> {
    let store = init_store(&data_dir)?;
    let mut user = find_user(&store, &username)?;
    if user.is_admin == admin {
        println!(
            "{} is already {}.",
            user.username,
            if admin {
                "an administrator"
            } else {
                "not an administrator"
            }
        );
        return Ok(());
    }
    user.is_admin = admin;
    store.update_user(&user)?;
    audit(&store, if admin { "promote" } else { "demote" }, &user);
    println!(
        "{} is {} an administrator.",
        user.username,
        if admin { "now" } else { "no longer" }
    );
    Ok(())
}

/// Clears a lockout caused by failed logins.
pub fn run_user_unlock(data_dir: String, username: String) -> anyhow::Result<()> {
    let store = init_store(&data_dir)?;
    let mut user = find_user(&store, &username)?;
    user.locked_until = None;
    user.failed_login_count = 0;
    store.update_user(&user)?;
    audit(&store, "unlock", &user);
    println!("{} is unlocked.", user.username);
    Ok(())
}

/// Switches off two-factor authentication for a user who lost their device and recovery codes
/// (passkeys, recovery codes and the token policy go with it).
pub fn run_user_reset_two_factor(data_dir: String, username: String) -> anyhow::Result<()> {
    let store = init_store(&data_dir)?;
    let user = find_user(&store, &username)?;
    if store.disable_totp(&user.id)? {
        audit(&store, "reset-two-factor", &user);
        println!(
            "Two-factor authentication is switched off for {}.",
            user.username
        );
    } else {
        println!("{} has no two-factor authentication set up.", user.username);
    }
    Ok(())
}
