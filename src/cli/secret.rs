//! `girust admin rotate-secret-key` and `girust admin reseal-secrets`.
//!
//! Stored secrets (two-factor) are sealed with the server's secret key (see
//! `auth::secretbox`). Rotation installs a new key, keeps the old one as the *previous* key so
//! that nothing becomes unreadable, and seals every stored secret again with the new one.
//!
//! Run them with the server stopped, or restart it afterwards: a running server holds the old key
//! in memory and would keep sealing new secrets with it. `reseal-secrets` is safe to run again
//! after the restart, and only then removes the previous key.

use std::path::Path;

use crate::auth::secretbox::{
    KEY_ENV, KEY_FILE, PREVIOUS_KEY_ENV, PREVIOUS_KEY_FILE, SecretBox, rotate_key_files,
};
use crate::server::two_factor::secret_context;
use crate::store::BlockingStore;

use super::init_store;

#[derive(Debug, Default)]
pub struct ResealReport {
    pub total: usize,
    /// Already sealed with the current key.
    pub current: usize,
    /// Opened with the previous key and sealed again with the current one.
    pub resealed: usize,
    /// Were stored in the clear (from before secrets were sealed) and are now sealed.
    pub sealed_from_plaintext: usize,
    /// Could not be opened with either key (user ids; never the secrets).
    pub unreadable: Vec<String>,
}

/// Brings every stored secret under the current key.
pub fn reseal_all(store: &impl BlockingStore, secrets: &SecretBox) -> anyhow::Result<ResealReport> {
    let mut r = ResealReport::default();
    for (user_id, stored) in store.list_totp_secrets()? {
        r.total += 1;
        let ctx = secret_context(&user_id);
        if !SecretBox::is_sealed(&stored) {
            store.update_totp_secret(&user_id, &secrets.seal(&stored, &ctx))?;
            r.sealed_from_plaintext += 1;
            continue;
        }
        match secrets.open_tracked(&stored, &ctx) {
            Ok((_, false)) => r.current += 1,
            Ok((plain, true)) => {
                store.update_totp_secret(&user_id, &secrets.seal(&plain, &ctx))?;
                r.resealed += 1;
            }
            Err(_) => r.unreadable.push(user_id),
        }
    }
    // webhook secrets are sealed under the same key
    for (hook_id, stored) in store.list_webhook_secrets()? {
        r.total += 1;
        let ctx = crate::server::webhooks::secret_context(&hook_id);
        match secrets.open_tracked(&stored, &ctx) {
            Ok((_, false)) => r.current += 1,
            Ok((plain, true)) => {
                store.update_webhook_secret(&hook_id, &secrets.seal(&plain, &ctx))?;
                r.resealed += 1;
            }
            Err(_) => r.unreadable.push(hook_id),
        }
    }
    Ok(r)
}

fn load_box(data_dir: &Path) -> anyhow::Result<SecretBox> {
    let env_key = std::env::var(KEY_ENV).ok();
    let env_prev = std::env::var(PREVIOUS_KEY_ENV).ok();
    let (sb, _) = SecretBox::resolve(data_dir, env_key.as_deref(), env_prev.as_deref())?;
    Ok(sb)
}

fn print_report(r: &ResealReport) {
    println!(
        "{} stored secret(s): {} already under the current key, {} sealed again, {} sealed from plain text, {} unreadable.",
        r.total,
        r.current,
        r.resealed,
        r.sealed_from_plaintext,
        r.unreadable.len()
    );
}

fn fail_unreadable(r: &ResealReport) -> anyhow::Error {
    anyhow::anyhow!(
        "{} secret(s) could not be opened with the current or the previous key (users: {}). \
         The previous key was kept. Their two-factor setup needs `girust admin user reset-two-factor`.",
        r.unreadable.len(),
        r.unreadable.join(", ")
    )
}

pub fn run_rotate_secret_key(data_dir: String) -> anyhow::Result<()> {
    let dir = Path::new(&data_dir);
    if std::env::var(KEY_ENV).is_ok_and(|v| !v.trim().is_empty()) {
        anyhow::bail!(
            "The key comes from {KEY_ENV}, which this command cannot change. To rotate it: make a \
             new key (`openssl rand -hex 32`), set {PREVIOUS_KEY_ENV} to the old value and \
             {KEY_ENV} to the new one, then run `girust admin reseal-secrets`."
        );
    }
    if !dir.join(KEY_FILE).exists() {
        anyhow::bail!(
            "There is no {KEY_FILE} in {data_dir}: no key has been created yet, so there is nothing to rotate."
        );
    }
    let store = init_store(&data_dir)?;
    rotate_key_files(dir)?;
    println!("Installed a new {KEY_FILE}; the old key is kept as {PREVIOUS_KEY_FILE}.");

    let report = reseal_all(&store, &load_box(dir)?)?;
    print_report(&report);
    if !report.unreadable.is_empty() {
        return Err(fail_unreadable(&report));
    }
    println!(
        "Done. Restart the server if it was running (it still holds the old key in memory), then run \
         `girust admin reseal-secrets` once more to catch anything it wrote in between; that also \
         removes {PREVIOUS_KEY_FILE}."
    );
    Ok(())
}

pub fn run_reseal_secrets(data_dir: String) -> anyhow::Result<()> {
    let dir = Path::new(&data_dir);
    let store = init_store(&data_dir)?;
    let env_prev_set = std::env::var(PREVIOUS_KEY_ENV).is_ok_and(|v| !v.trim().is_empty());
    let secrets = load_box(dir)?;

    let report = reseal_all(&store, &secrets)?;
    print_report(&report);
    if !report.unreadable.is_empty() {
        return Err(fail_unreadable(&report));
    }
    // everything now opens with the current key alone, so the previous key can go
    let prev_file = dir.join(PREVIOUS_KEY_FILE);
    if !env_prev_set && prev_file.exists() {
        std::fs::remove_file(&prev_file)?;
        println!(
            "Removed {PREVIOUS_KEY_FILE}: nothing depends on the old key any more. If the server \
             was running before the rotation, restart it so it does not keep sealing with the old key."
        );
    } else if env_prev_set {
        println!("Everything is under the current key: unset {PREVIOUS_KEY_ENV}.");
    }
    Ok(())
}
