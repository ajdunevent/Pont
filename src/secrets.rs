//! Each account's saved session and Pont's certificate live in the Secret
//! Service (or the portal's file keyring inside a sandbox), one item each,
//! holding JSON.

use crate::api::Tokens;
use anyhow::{Context, Result, anyhow};
use base64::Engine;
use serde::{Deserialize, Serialize};

const ATTRIBUTES: [(&str, &str); 2] = [("application", "pont"), ("kind", "session")];

#[derive(Clone, Serialize, Deserialize)]
pub struct Saved {
    /// The account's number: given when it is added, never reused, and
    /// used in logs, D-Bus paths and file names instead of the address.
    pub number: u32,
    /// What the user signed in with; the IMAP login accepts it.
    pub username: String,
    pub tokens: Tokens,
    /// cookie_store JSON.
    pub cookies: String,
    /// Base64.
    pub key_secret: String,
    pub imap_password: String,
    /// The account's addresses and names, as last heard from Proton, so
    /// an account that is switched off still recognises them at login.
    pub logins: Vec<String>,
    /// Signed in, but not serving or contacting Proton.
    pub paused: bool,
}

/// The self-signed certificate and key, as PEM, that Pont's servers use
/// for STARTTLS. It belongs to Pont rather than to an account, so mail
/// clients keep trusting it while any account remains; it goes with the
/// last account.
#[derive(Clone, Serialize, Deserialize)]
pub struct Certificate {
    pub cert: String,
    pub key: String,
}

const CERTIFICATE: [(&str, &str); 2] = [("application", "pont"), ("kind", "certificate")];

/// The saved certificate, or a new one, saved.
pub async fn certificate() -> Result<Certificate> {
    let keyring = keyring().await?;
    let items = keyring
        .search_items(&CERTIFICATE)
        .await
        .context("searching the keyring")?;
    if let Some(item) = items.first() {
        item.unlock().await.context("unlocking the certificate")?;
        let secret = item.secret().await.context("reading the certificate")?;
        return serde_json::from_slice(secret.as_bytes())
            .map_err(|e| anyhow!("the saved certificate is unreadable: {e}"));
    }
    let (cert, key) = crate::tls::new_certificate()?;
    let made = Certificate { cert, key };
    keyring
        .create_item(
            "Pont: certificate for local mail connections",
            &CERTIFICATE,
            serde_json::to_string(&made)?,
            true,
        )
        .await
        .context("saving the certificate in the keyring")?;
    Ok(made)
}

pub async fn delete_certificate() -> Result<()> {
    keyring()
        .await?
        .delete(&CERTIFICATE)
        .await
        .context("removing the certificate")
}

impl Saved {
    pub fn key_secret(&self) -> Result<Vec<u8>> {
        base64::engine::general_purpose::STANDARD
            .decode(&self.key_secret)
            .context("reading the saved key passphrase")
    }

    pub fn encode_key_secret(bytes: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }
}

async fn keyring() -> Result<oo7::Keyring> {
    let keyring = oo7::Keyring::new()
        .await
        .context("opening the keyring (Secret Service)")?;
    keyring.unlock().await.context("unlocking the keyring")?;
    Ok(keyring)
}

/// One account's item: the shared attributes plus its number.
fn account_attributes(number: u32) -> Vec<(&'static str, String)> {
    let mut attributes: Vec<(&str, String)> = ATTRIBUTES
        .iter()
        .map(|(k, v)| (*k, (*v).to_owned()))
        .collect();
    attributes.push(("account", number.to_string()));
    attributes
}

/// Every saved account, in the order they were added.
pub async fn load_all() -> Result<Vec<Saved>> {
    let keyring = keyring().await?;
    let items = keyring
        .search_items(&ATTRIBUTES)
        .await
        .context("searching the keyring")?;
    let mut all = Vec::new();
    for item in items {
        item.unlock().await.context("unlocking a saved session")?;
        let secret = item.secret().await.context("reading a saved session")?;
        let saved: Saved = serde_json::from_slice(secret.as_bytes())
            .map_err(|e| anyhow!("a saved session is unreadable: {e}"))?;
        all.push(saved);
    }
    all.sort_by_key(|s| s.number);
    Ok(all)
}

pub async fn save(saved: &Saved) -> Result<()> {
    let keyring = keyring().await?;
    let json = serde_json::to_string(saved)?;
    let attributes = account_attributes(saved.number);
    let attributes: Vec<(&str, &str)> = attributes.iter().map(|(k, v)| (*k, v.as_str())).collect();
    keyring
        .create_item(
            &format!("Pont: Proton session for account {}", saved.number),
            &attributes,
            json,
            true,
        )
        .await
        .context("saving the session in the keyring")
}

pub async fn delete(number: u32) -> Result<()> {
    let attributes = account_attributes(number);
    let attributes: Vec<(&str, &str)> = attributes.iter().map(|(k, v)| (*k, v.as_str())).collect();
    keyring()
        .await?
        .delete(&attributes)
        .await
        .context("removing the saved session")
}

/// 24 characters from a URL-safe alphabet.
pub fn new_imap_password() -> Result<String> {
    let mut bytes = [0u8; 18];
    getrandom::fill(&mut bytes).map_err(|e| anyhow!("random password: {e}"))?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}
