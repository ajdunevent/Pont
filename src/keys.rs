use crate::api;
use anyhow::{Result, anyhow, bail};
use proton_crypto::crypto::{
    AccessKeyInfo, DataEncoding, Decryptor, DecryptorSync, Encryptor, EncryptorSync, PGPMessage,
    PGPProviderSync, SessionKeyAlgorithm, Signer, SignerSync, VerifiedData, Verifier, VerifierSync,
};
use proton_crypto::new_pgp_provider;
use proton_crypto_account::keys::{AddressKeys, LockedKey, UnlockedAddressKey, UserKeys};
use proton_crypto_account::salts::KeySecret;
use std::collections::HashMap;
use std::sync::Arc;

/// A session key as Proton's send API carries it: the raw key and
/// gopenpgp's algorithm name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionKey {
    pub key: Vec<u8>,
    pub algorithm: String,
}

/// An `OpenPGP` message split into its key packets and data packet, as
/// Proton stores attachments and sends bodies.
#[derive(Debug, Clone)]
pub struct Split {
    pub session_key: SessionKey,
    pub key_packets: Vec<u8>,
    pub data_packet: Vec<u8>,
}

/// What Pont does with the account's keys. The provider type stays behind
/// this trait so callers need no crypto generics; public keys travel as
/// bytes.
pub trait Crypto: Send + Sync {
    fn decrypt(&self, address_id: &str, data: &[u8], armored: bool) -> Result<Vec<u8>>;
    /// To the address's primary key, armored. `sign` adds an inline
    /// signature by the same key.
    fn encrypt_armored(&self, address_id: &str, data: &[u8], sign: bool) -> Result<String>;
    /// Encrypts with a new session key to the address's primary key,
    /// signed by it when `sign` is set.
    fn encrypt_split(&self, address_id: &str, data: &[u8], sign: bool) -> Result<Split>;
    /// Binary detached signature by the address's primary key.
    fn sign_detached(&self, address_id: &str, data: &[u8]) -> Result<Vec<u8>>;
    /// The address's primary public key, armored, with its fingerprint.
    fn primary_public_key(&self, address_id: &str) -> Result<(String, String)>;
    /// Whether `signature` (armored) by one of the user keys signs `data`.
    fn verify_with_user_keys(&self, data: &[u8], signature: &[u8]) -> bool;
}

/// Operations on someone else's public key; no account keys involved.
pub trait PublicKeys: Send + Sync {
    /// The key's fingerprint, if it imports.
    fn fingerprint(&self, key: &[u8], armored: bool) -> Option<String>;
    fn encrypt_session_key(
        &self,
        session_key: &SessionKey,
        key: &[u8],
        armored: bool,
    ) -> Result<Vec<u8>>;
}

struct Keys<P: PGPProviderSync> {
    pgp: P,
    by_address: HashMap<String, Vec<UnlockedAddressKey<P>>>,
    user_public: Vec<P::PublicKey>,
}

fn algorithm_name(a: SessionKeyAlgorithm) -> &'static str {
    match a {
        SessionKeyAlgorithm::Aes128 => "aes128",
        _ => "aes256",
    }
}

fn encoding(armored: bool) -> DataEncoding {
    if armored {
        DataEncoding::Armor
    } else {
        DataEncoding::Bytes
    }
}

impl<P: PGPProviderSync> Keys<P> {
    fn address(&self, address_id: &str) -> Result<&[UnlockedAddressKey<P>]> {
        self.by_address
            .get(address_id)
            .filter(|k| !k.is_empty())
            .map(Vec::as_slice)
            .ok_or_else(|| anyhow!("no unlocked key for address {address_id}"))
    }

    /// The primary key; go-proton-api sends with the address keyring's
    /// first key, which is the primary one.
    fn primary(&self, address_id: &str) -> Result<&UnlockedAddressKey<P>> {
        let keys = self.address(address_id)?;
        Ok(keys.iter().find(|k| k.primary).unwrap_or(&keys[0]))
    }
}

impl<P> Crypto for Keys<P>
where
    P: PGPProviderSync + Send + Sync,
    UnlockedAddressKey<P>: Send + Sync,
{
    fn decrypt(&self, address_id: &str, data: &[u8], armored: bool) -> Result<Vec<u8>> {
        let keys = self.address(address_id)?;
        let plain = self
            .pgp
            .new_decryptor()
            .with_decryption_key_refs(keys)
            .decrypt(data, encoding(armored))
            .map_err(|e| anyhow!("decrypting: {e}"))?;
        Ok(plain.as_bytes().to_vec())
    }

    fn encrypt_armored(&self, address_id: &str, data: &[u8], sign: bool) -> Result<String> {
        let key = self.primary(address_id)?;
        let mut encryptor = self
            .pgp
            .new_encryptor()
            .with_encryption_key(&key.public_key);
        if sign {
            encryptor = encryptor.with_signing_key(&key.private_key);
        }
        let message = encryptor
            .encrypt(data)
            .map_err(|e| anyhow!("encrypting: {e}"))?;
        let armored = message.armor().map_err(|e| anyhow!("armoring: {e}"))?;
        Ok(String::from_utf8(armored)?)
    }

    fn encrypt_split(&self, address_id: &str, data: &[u8], sign: bool) -> Result<Split> {
        let key = self.primary(address_id)?;
        let session = self
            .pgp
            .session_key_generate(SessionKeyAlgorithm::Aes256)
            .map_err(|e| anyhow!("making a session key: {e}"))?;
        let mut encryptor = self
            .pgp
            .new_encryptor()
            .with_encryption_key(&key.public_key)
            .with_session_key_ref(&session);
        if sign {
            encryptor = encryptor.with_signing_key(&key.private_key);
        }
        let message = encryptor
            .encrypt(data)
            .map_err(|e| anyhow!("encrypting: {e}"))?;
        let (raw, algorithm) = self
            .pgp
            .session_key_export(&session)
            .map_err(|e| anyhow!("exporting the session key: {e}"))?;
        Ok(Split {
            session_key: SessionKey {
                key: raw.as_ref().to_vec(),
                algorithm: algorithm_name(algorithm).to_owned(),
            },
            key_packets: message.as_key_packets().to_vec(),
            data_packet: message.as_data_packet().to_vec(),
        })
    }

    fn sign_detached(&self, address_id: &str, data: &[u8]) -> Result<Vec<u8>> {
        let key = self.primary(address_id)?;
        self.pgp
            .new_signer()
            .with_signing_key(&key.private_key)
            .sign_detached(data, DataEncoding::Bytes)
            .map_err(|e| anyhow!("signing: {e}"))
    }

    fn primary_public_key(&self, address_id: &str) -> Result<(String, String)> {
        let key = self.primary(address_id)?;
        let armored = self
            .pgp
            .public_key_export(&key.public_key, DataEncoding::Armor)
            .map_err(|e| anyhow!("exporting the public key: {e}"))?;
        Ok((
            String::from_utf8(armored.as_ref().to_vec())?,
            key.public_key.key_fingerprint().to_string(),
        ))
    }

    fn verify_with_user_keys(&self, data: &[u8], signature: &[u8]) -> bool {
        self.pgp
            .new_verifier()
            .with_verification_keys(&self.user_public)
            .verify_detached(data, signature, DataEncoding::Armor)
            .is_ok()
    }
}

struct Public<P: PGPProviderSync> {
    pgp: P,
}

impl<P: PGPProviderSync + Send + Sync> PublicKeys for Public<P> {
    fn fingerprint(&self, key: &[u8], armored: bool) -> Option<String> {
        let key = self.pgp.public_key_import(key, encoding(armored)).ok()?;
        Some(key.key_fingerprint().to_string())
    }

    fn encrypt_session_key(
        &self,
        session_key: &SessionKey,
        key: &[u8],
        armored: bool,
    ) -> Result<Vec<u8>> {
        let algorithm = if session_key.algorithm == "aes128" {
            SessionKeyAlgorithm::Aes128
        } else {
            SessionKeyAlgorithm::Aes256
        };
        let session = self
            .pgp
            .session_key_import(&session_key.key, algorithm)
            .map_err(|e| anyhow!("importing the session key: {e}"))?;
        let key = self
            .pgp
            .public_key_import(key, encoding(armored))
            .map_err(|e| anyhow!("reading a recipient's key: {e}"))?;
        let packets = self
            .pgp
            .new_encryptor()
            .with_encryption_key(&key)
            .encrypt_session_key(&session)
            .map_err(|e| anyhow!("encrypting the session key: {e}"))?;
        Ok(packets)
    }
}

pub fn public_keys() -> Arc<dyn PublicKeys> {
    Arc::new(Public {
        pgp: new_pgp_provider(),
    })
}

/// The key secret is what the mailbox password derives (`salt_for_key`);
/// saving it lets the daemon unlock the keys without the password, as
/// Bridge's vault does.
pub fn unlock(
    user: &api::User,
    addresses: &[api::Address],
    key_secret: &[u8],
) -> Result<Arc<dyn Crypto>> {
    let pgp = new_pgp_provider();
    let secret = KeySecret::new(key_secret.to_vec());
    // go-proton-api's `Keys.Unlock` skips inactive keys.
    let active = |keys: &[LockedKey]| -> Vec<LockedKey> {
        keys.iter().filter(|k| k.active).cloned().collect()
    };
    let user_keys = UserKeys::new(active(&user.keys)).unlock(&pgp, &secret);
    if user_keys.unlocked_keys.is_empty() {
        bail!("the mailbox password does not unlock the account's keys");
    }
    let user_public = user_keys
        .unlocked_keys
        .iter()
        .map(|k| k.public_key.clone())
        .collect();
    let mut by_address = HashMap::new();
    for address in addresses {
        // Address keys without a token are locked with the key passphrase
        // itself, as go-proton-api's `Key.Unlock` handles them.
        let result = AddressKeys::new(active(&address.keys)).unlock(
            &pgp,
            &user_keys.unlocked_keys,
            Some(&secret),
        );
        if result.unlocked_keys.is_empty() && !address.keys.is_empty() {
            crate::log!("Warning: no key unlocked for {}", address.email);
        }
        by_address.insert(address.id.clone(), result.unlocked_keys);
    }
    Ok(Arc::new(Keys {
        pgp,
        by_address,
        user_public,
    }))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use proton_crypto::crypto::{KeyGenerator, KeyGeneratorSync};
    use proton_crypto_account::keys::DecryptedAddressKey;

    /// An account with one address, "addr", and freshly made keys.
    pub fn made_up() -> Arc<dyn Crypto> {
        let pgp = new_pgp_provider();
        let private = pgp
            .new_key_generator()
            .with_user_id("Test", "test@example.com")
            .generate()
            .unwrap();
        let public = pgp.private_key_to_public_key(&private).unwrap();
        let key = DecryptedAddressKey {
            id: "k1".into(),
            flags: 3u32.into(),
            primary: true,
            is_v6: false,
            private_key: private,
            public_key: public.clone(),
        };
        Arc::new(Keys {
            pgp,
            by_address: HashMap::from([("addr".to_owned(), vec![key])]),
            user_public: vec![public],
        })
    }

    #[test]
    fn round_trips() {
        let keys = made_up();
        let armored = keys.encrypt_armored("addr", b"draft body", false).unwrap();
        assert!(armored.starts_with("-----BEGIN PGP MESSAGE-----"));
        assert_eq!(
            keys.decrypt("addr", armored.as_bytes(), true).unwrap(),
            b"draft body"
        );

        // A split message decrypts once its key packets are put back.
        let split = keys.encrypt_split("addr", b"attachment", true).unwrap();
        let mut whole = split.key_packets.clone();
        whole.extend(&split.data_packet);
        assert_eq!(keys.decrypt("addr", &whole, false).unwrap(), b"attachment");
        assert_eq!(split.session_key.algorithm, "aes256");
        assert_eq!(split.session_key.key.len(), 32);

        // The session key, encrypted to a recipient's key, opens the same
        // data packet.
        let (public, fingerprint) = keys.primary_public_key("addr").unwrap();
        let others = public_keys();
        assert_eq!(
            others.fingerprint(public.as_bytes(), true).as_deref(),
            Some(fingerprint.as_str())
        );
        let packets = others
            .encrypt_session_key(&split.session_key, public.as_bytes(), true)
            .unwrap();
        let mut resent = packets;
        resent.extend(&split.data_packet);
        assert_eq!(keys.decrypt("addr", &resent, false).unwrap(), b"attachment");

        assert!(keys.sign_detached("addr", b"x").is_ok());
        assert!(keys.decrypt("nobody", armored.as_bytes(), true).is_err());
    }
}
