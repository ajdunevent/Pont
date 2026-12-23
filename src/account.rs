//! Saving a finished sign-in and removing an account.

use crate::api;
use crate::daemon;
use crate::login::SignedIn;
use crate::secrets::{self, Saved};
use anyhow::{Result, anyhow};
use std::io;

/// The session to save after a sign-in, under `number`, new or kept from
/// `previous`. A new sign-in keeps the previous IMAP password, so mail
/// clients need no change.
pub fn session(
    signed_in: &SignedIn,
    username: &str,
    number: u32,
    previous: Option<Saved>,
) -> Result<Saved> {
    let tokens = signed_in
        .client
        .tokens()
        .ok_or_else(|| anyhow!("the sign-in left no session"))?;
    let mut saved = Saved {
        number,
        username: username.to_owned(),
        tokens,
        cookies: signed_in.client.cookies().save(),
        key_secret: Saved::encode_key_secret(&signed_in.key_secret),
        imap_password: String::new(),
        // From the sign-in, so the names are known before the first
        // connection to Proton.
        logins: crate::identity::login_names(
            &signed_in.user,
            &signed_in.addresses,
            &[username.to_owned()],
        ),
        paused: false,
    };
    saved.imap_password = match previous {
        Some(p) => p.imap_password,
        None => secrets::new_imap_password()?,
    };
    Ok(saved)
}

/// Revokes the session with Proton, then removes the saved session, the
/// message list and, with the last account, the certificate. Local removal
/// goes ahead when Proton cannot be reached.
pub async fn remove(saved: Saved, last: bool) -> Result<()> {
    let number = saved.number;
    let cookies = std::sync::Arc::new(api::Cookies::load(&saved.cookies)?);
    let mut client = api::Client::new(crate::app_version(), cookies)?;
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    client.resume(saved.tokens, tx);
    if let Err(e) = client.logout().await {
        crate::log!(
            "Proton did not confirm the sign-out of account {number} ({e:#}); removing it here anyway."
        );
    }
    secrets::delete(number).await?;
    if last {
        secrets::delete_certificate().await?;
    }
    let store = daemon::store_path(number);
    for suffix in ["", "-wal", "-shm"] {
        let path = format!("{}{suffix}", store.display());
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => crate::log!("Could not remove {path}: {e}"),
        }
    }
    Ok(())
}
