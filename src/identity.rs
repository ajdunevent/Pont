//! The account's user, addresses and unlocked keys, kept current from
//! Proton's user, address and refresh events (Bridge's useridentity
//! service).
//!
//! Bridge unlocks keys again for every operation; Pont unlocks once per
//! change, since unlocking RSA and post-quantum keys for every fetch costs a
//! phone noticeable CPU.

use crate::api::{self, Address, AddressEvent, Client, User};
use crate::keys::{self, Crypto, Split};
use anyhow::Result;
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::watch;

/// Names the IMAP and SMTP logins accept, compared without case.
#[derive(Clone)]
pub struct LoginNames(Arc<watch::Sender<Vec<String>>>);

impl Default for LoginNames {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl LoginNames {
    pub fn new(names: Vec<String>) -> Self {
        Self(Arc::new(watch::Sender::new(names)))
    }

    pub fn accepts(&self, name: &str) -> bool {
        self.0.borrow().iter().any(|n| n.eq_ignore_ascii_case(name))
    }

    /// Sees each change, so the account can save the names.
    pub fn watch(&self) -> watch::Receiver<Vec<String>> {
        self.0.subscribe()
    }

    fn set(&self, names: Vec<String>) {
        self.0.send_if_modified(|current| {
            let changed = *current != names;
            *current = names;
            changed
        });
    }
}

/// Address status 1 is enabled; only enabled addresses are accepted as
/// login names.
const ADDRESS_ENABLED: u8 = 1;

/// The enabled addresses, `extra`, and the account name.
pub fn login_names(user: &User, addresses: &[Address], extra: &[String]) -> Vec<String> {
    let mut names: Vec<String> = addresses
        .iter()
        .filter(|a| a.status == ADDRESS_ENABLED)
        .map(|a| a.email.clone())
        .collect();
    names.extend(extra.iter().cloned());
    names.push(user.name.clone());
    names
}

struct State {
    user: User,
    addresses: Vec<Address>,
    keys: Arc<dyn Crypto>,
}

pub struct Identity {
    key_secret: Vec<u8>,
    /// The name the user signed in with, accepted besides the addresses and
    /// the account name.
    extra_names: Vec<String>,
    logins: LoginNames,
    state: RwLock<State>,
    /// Serialises updates, so two pollers cannot interleave.
    updating: Mutex<()>,
}

impl Identity {
    pub fn new(
        user: User,
        addresses: Vec<Address>,
        key_secret: Vec<u8>,
        extra_names: Vec<String>,
    ) -> Result<Self> {
        let keys = keys::unlock(&user, &addresses, &key_secret)?;
        let identity = Self {
            key_secret,
            extra_names,
            logins: LoginNames::default(),
            state: RwLock::new(State {
                user,
                addresses,
                keys,
            }),
            updating: Mutex::new(()),
        };
        identity.refresh_logins();
        Ok(identity)
    }

    pub fn keys(&self) -> Arc<dyn Crypto> {
        self.state.read().expect("identity lock").keys.clone()
    }

    pub fn addresses(&self) -> Vec<Address> {
        self.state.read().expect("identity lock").addresses.clone()
    }

    pub fn logins(&self) -> LoginNames {
        self.logins.clone()
    }

    fn refresh_logins(&self) {
        let state = self.state.read().expect("identity lock");
        self.logins.set(login_names(
            &state.user,
            &state.addresses,
            &self.extra_names,
        ));
    }

    /// Applies an event's user and address changes, then unlocks the keys
    /// again. Keys that no longer unlock leave the previous keys in place.
    pub fn apply(&self, user: Option<User>, events: &[AddressEvent]) {
        if user.is_none() && events.is_empty() {
            return;
        }
        let _guard = self.updating.lock().expect("identity update lock");
        let (user, mut addresses) = {
            let state = self.state.read().expect("identity lock");
            (
                user.unwrap_or_else(|| state.user.clone()),
                state.addresses.clone(),
            )
        };
        for event in events {
            match (&event.address, event.action) {
                (_, api::EVENT_DELETE) | (None, _) => addresses.retain(|a| a.id != event.id),
                (Some(address), _) => match addresses.iter_mut().find(|a| a.id == event.id) {
                    Some(existing) => *existing = address.clone(),
                    None => addresses.push(address.clone()),
                },
            }
        }
        self.replace(user, addresses);
    }

    /// Bridge's `OnRefreshEvent`: the user and addresses are fetched again.
    pub async fn reload(&self, client: &Client) -> Result<()> {
        let user = client.user(None).await?;
        let addresses = client.addresses().await?;
        let _guard = self.updating.lock().expect("identity update lock");
        self.replace(user, addresses);
        Ok(())
    }

    fn replace(&self, user: User, addresses: Vec<Address>) {
        let unlocked = keys::unlock(&user, &addresses, &self.key_secret);
        {
            let mut state = self.state.write().expect("identity lock");
            match unlocked {
                Ok(keys) => state.keys = keys,
                Err(e) => crate::log!(
                    "The account's keys changed and no longer unlock with the saved passphrase ({e:#}); \
                     keeping the previous keys. Signing in again picks up the new ones."
                ),
            }
            state.user = user;
            state.addresses = addresses;
        }
        self.refresh_logins();
        crate::log!("Account keys and addresses updated");
    }
}

/// Delegates to the current keys, so holders of an `Arc<dyn Crypto>` see
/// key changes.
impl Crypto for Identity {
    fn decrypt(&self, address_id: &str, data: &[u8], armored: bool) -> Result<Vec<u8>> {
        self.keys().decrypt(address_id, data, armored)
    }
    fn encrypt_armored(&self, address_id: &str, data: &[u8], sign: bool) -> Result<String> {
        self.keys().encrypt_armored(address_id, data, sign)
    }
    fn encrypt_split(&self, address_id: &str, data: &[u8], sign: bool) -> Result<Split> {
        self.keys().encrypt_split(address_id, data, sign)
    }
    fn sign_detached(&self, address_id: &str, data: &[u8]) -> Result<Vec<u8>> {
        self.keys().sign_detached(address_id, data)
    }
    fn primary_public_key(&self, address_id: &str) -> Result<(String, String)> {
        self.keys().primary_public_key(address_id)
    }
    fn verify_with_user_keys(&self, data: &[u8], signature: &[u8]) -> bool {
        self.keys().verify_with_user_keys(data, signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proton_crypto::crypto::{
        DataEncoding, Encryptor, EncryptorSync, KeyGenerator, KeyGeneratorSync, PGPMessage,
        PGPProviderSync,
    };
    use proton_crypto::new_pgp_provider;
    use serde_json::json;

    const SECRET: &[u8] = b"key passphrase";

    /// A locked key as the API lists it, and its armored public key.
    fn locked(id: &str, primary: bool) -> (serde_json::Value, String) {
        let pgp = new_pgp_provider();
        let key = pgp
            .new_key_generator()
            .with_user_id("Test", "test@example.com")
            .generate()
            .unwrap();
        let private = pgp
            .private_key_export(&key, SECRET, DataEncoding::Armor)
            .unwrap();
        let public = pgp.private_key_to_public_key(&key).unwrap();
        let public = pgp.public_key_export(&public, DataEncoding::Armor).unwrap();
        (
            json!({
                "ID": id, "Version": 3, "Primary": u8::from(primary), "Active": 1, "Flags": 3,
                "PrivateKey": String::from_utf8(private.as_ref().to_vec()).unwrap(),
            }),
            String::from_utf8(public.as_ref().to_vec()).unwrap(),
        )
    }

    fn encrypt_to(public: &str) -> String {
        let pgp = new_pgp_provider();
        let key = pgp
            .public_key_import(public.as_bytes(), DataEncoding::Armor)
            .unwrap();
        let message = pgp
            .new_encryptor()
            .with_encryption_key(&key)
            .encrypt(b"hello")
            .unwrap();
        String::from_utf8(message.armor().unwrap()).unwrap()
    }

    fn address(id: &str, email: &str, status: u8, keys: Vec<serde_json::Value>) -> Address {
        serde_json::from_value(json!({"ID": id, "Email": email, "Status": status, "Keys": keys}))
            .unwrap()
    }

    #[test]
    fn follows_key_and_address_changes() {
        let (user_key, _) = locked("u1", true);
        let user: User =
            serde_json::from_value(json!({"Name": "aj", "Keys": [user_key], "Subscribed": 1}))
                .unwrap();
        let (k1, _) = locked("k1", true);
        let (k2, k2_public) = locked("k2", false);
        let identity = Identity::new(
            user,
            vec![address("a1", "aj@example.com", 1, vec![k1.clone()])],
            SECRET.to_vec(),
            vec!["signed-in-name".into()],
        )
        .unwrap();
        let mail = encrypt_to(&k2_public);
        assert!(identity.decrypt("a1", mail.as_bytes(), true).is_err());
        assert!(identity.logins().accepts("AJ@example.com"));
        assert!(identity.logins().accepts("signed-in-name"));
        assert!(!identity.logins().accepts("new@example.com"));

        // A key added to the address, as Proton's address event carries it.
        identity.apply(
            None,
            &[
                serde_json::from_value(json!({
                    "ID": "a1", "Action": 2,
                    "Address": {"ID": "a1", "Email": "aj@example.com", "Status": 1, "Keys": [k1, k2]},
                }))
                .unwrap(),
                serde_json::from_value(json!({
                    "ID": "a2", "Action": 1,
                    "Address": {"ID": "a2", "Email": "new@example.com", "Status": 1, "Keys": []},
                }))
                .unwrap(),
            ],
        );
        assert_eq!(
            identity.decrypt("a1", mail.as_bytes(), true).unwrap(),
            b"hello"
        );
        assert!(identity.logins().accepts("new@example.com"));

        // Disabled, then deleted.
        identity.apply(
            None,
            &[serde_json::from_value(json!({
                "ID": "a2", "Action": 2,
                "Address": {"ID": "a2", "Email": "new@example.com", "Status": 0, "Keys": []},
            }))
            .unwrap()],
        );
        assert!(!identity.logins().accepts("new@example.com"));
        identity.apply(
            None,
            &[serde_json::from_value(json!({"ID": "a2", "Action": 0})).unwrap()],
        );
        assert_eq!(identity.addresses().len(), 1);
    }
}
