//! Who gets what: encryption, signing, scheme and format per recipient. A
//! port of Bridge's internal/services/smtp/smtp_prefs.go, with its tests;
//! keep it in step with Bridge rather than redesigning it.

use crate::api::{self, MailSettings};
use crate::keys::PublicKeys;
use anyhow::{Result, bail};

const PGP_INLINE: &str = "pgp-inline";
const PGP_MIME: &str = "pgp-mime";
const PM_INTERNAL: &str = "internal";

/// A public key as it arrived: contact keys are binary, API keys armored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub data: Vec<u8>,
    pub armored: bool,
}

/// A contact's settings from its signed vCard (Bridge's `contactSettings`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContactSettings {
    /// Binary keys pinned on the contact.
    pub keys: Vec<Vec<u8>>,
    /// "pgp-mime", "pgp-inline" or empty.
    pub scheme: String,
    pub sign: bool,
    pub sign_is_set: bool,
    pub encrypt: bool,
    /// True without a contact.
    pub encrypt_untrusted: bool,
    pub mime_type: String,
}

impl ContactSettings {
    /// Settings for a recipient with no contact (Bridge's
    /// `newContactSettings` of empty API settings).
    pub fn none() -> Self {
        Self {
            encrypt_untrusted: true,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendPreferences {
    pub encrypt: bool,
    pub public_key: Option<Key>,
    /// Detached signature (go-proton-api's `DetachedSignature`) or none.
    pub sign: bool,
    /// `api::SCHEME_*`.
    pub scheme: u32,
    pub mime_type: String,
}

#[derive(Default)]
struct Builder {
    internal: bool,
    encrypt: Option<bool>,
    sign: Option<bool>,
    scheme: Option<String>,
    mime_type: Option<String>,
    public_key: Option<Key>,
}

impl Builder {
    fn should_encrypt(&self) -> bool {
        self.encrypt.unwrap_or(false)
    }

    fn should_sign(&self) -> bool {
        self.sign.unwrap_or(false)
    }

    fn scheme(&self) -> &str {
        self.scheme.as_deref().unwrap_or("")
    }

    fn mime_type(&self) -> String {
        self.mime_type.clone().unwrap_or_default()
    }

    fn build(self) -> SendPreferences {
        let encrypt = self.should_encrypt();
        let sign = self.should_sign();
        let scheme = if self.internal {
            api::SCHEME_INTERNAL
        } else if sign && encrypt {
            if self.scheme() == PGP_INLINE {
                api::SCHEME_PGP_INLINE
            } else {
                api::SCHEME_PGP_MIME
            }
        } else if sign {
            if self.scheme() == PGP_INLINE {
                api::SCHEME_CLEAR
            } else {
                api::SCHEME_CLEAR_MIME
            }
        } else {
            api::SCHEME_CLEAR
        };
        SendPreferences {
            encrypt,
            mime_type: self.mime_type(),
            public_key: self.public_key,
            sign,
            scheme,
        }
    }

    fn set_pgp_settings(
        &mut self,
        contact: &ContactSettings,
        api_keys: &[api::PublicKey],
        internal: bool,
        keys: &dyn PublicKeys,
    ) -> Result<()> {
        if internal {
            self.internal = true;
            return self.set_internal(contact, api_keys, keys);
        }
        // WKD keys come from outside sources; ones the crypto library cannot
        // read are dropped (Bridge's `filterUsableWKDKeys`).
        let usable: Vec<api::PublicKey> = api_keys
            .iter()
            .filter(|k| keys.fingerprint(k.public_key.as_bytes(), true).is_some())
            .cloned()
            .collect();
        if !usable.is_empty() {
            return self.set_external_with_wkd(contact, &usable, keys);
        }
        self.set_external_without_wkd(contact);
        Ok(())
    }

    fn set_internal(
        &mut self,
        contact: &ContactSettings,
        api_keys: &[api::PublicKey],
        keys: &dyn PublicKeys,
    ) -> Result<()> {
        if api_keys.is_empty() {
            bail!("an API key is necessary but wasn't provided");
        }
        self.encrypt = Some(true);
        self.sign = Some(true);
        self.scheme = Some(PM_INTERNAL.into());
        if !contact.mime_type.is_empty() {
            self.mime_type = Some(contact.mime_type.clone());
        }
        self.public_key = Some(pick_sending_key(contact, api_keys, keys)?);
        Ok(())
    }

    fn set_external_with_wkd(
        &mut self,
        contact: &ContactSettings,
        api_keys: &[api::PublicKey],
        keys: &dyn PublicKeys,
    ) -> Result<()> {
        self.encrypt = Some(contact.encrypt_untrusted);
        if contact.encrypt_untrusted {
            self.sign = Some(true);
        } else if contact.sign_is_set {
            self.sign = Some(contact.sign);
        }
        if !contact.scheme.is_empty() {
            self.scheme = Some(contact.scheme.clone());
        }
        match contact.scheme.as_str() {
            PGP_MIME => self.mime_type = None,
            PGP_INLINE => self.mime_type = Some("text/plain".into()),
            _ => {}
        }
        self.public_key = Some(pick_sending_key(contact, api_keys, keys)?);
        Ok(())
    }

    fn set_external_without_wkd(&mut self, contact: &ContactSettings) {
        self.encrypt = Some(contact.encrypt);
        if contact.sign_is_set {
            self.sign = Some(contact.sign);
        }
        if contact.encrypt {
            self.sign = Some(true);
        }
        if !contact.scheme.is_empty() {
            self.scheme = Some(contact.scheme.clone());
        }
        if contact.sign {
            match contact.scheme.as_str() {
                PGP_MIME => self.mime_type = None,
                PGP_INLINE => self.mime_type = Some("text/plain".into()),
                _ => {}
            }
        } else if !contact.mime_type.is_empty() {
            self.mime_type = Some(contact.mime_type.clone());
        }
        if let Some(key) = contact.keys.first() {
            self.public_key = Some(Key {
                data: key.clone(),
                armored: false,
            });
        }
    }

    fn set_encryption_preferences(&mut self, settings: &MailSettings) {
        if self.encrypt.is_none() {
            self.encrypt = Some(false);
        }
        if settings.sign > 0 && self.sign.is_none() {
            self.sign = Some(true);
        }
        if self.should_encrypt() {
            self.sign = Some(true);
        }
        let default_scheme = match settings.pgp_scheme {
            api::SCHEME_PGP_INLINE => Some(PGP_INLINE),
            api::SCHEME_PGP_MIME => Some(PGP_MIME),
            _ => None,
        };
        if let Some(scheme) = default_scheme
            && self.scheme.is_none()
        {
            self.scheme = Some(scheme.into());
        }
        if self.should_sign() && self.scheme() == PGP_INLINE {
            self.mime_type = Some("text/plain".into());
        } else if self.mime_type.is_none() {
            self.mime_type = Some(settings.draft_mime_type.clone());
        }
    }

    fn set_mime_preferences(&mut self, composer_mime_type: &str) {
        if !self.internal && self.should_sign() {
            self.mime_type = Some(if self.scheme() == PGP_INLINE {
                "text/plain".into()
            } else {
                "multipart/mixed".into()
            });
        } else if composer_mime_type == "text/plain" {
            self.mime_type = Some("text/plain".into());
        }
    }
}

/// Bridge's `pickSendingKey`: a pinned key the API also serves, else the
/// first API key; Bridge notes that a pinned key the API does not serve
/// should prompt trusting the API key, but neither Bridge nor this asks.
/// Unlike Bridge, keys Proton flags as obsolete or compromised are skipped,
/// as in Proton's own clients, since Proton keeps serving a replaced key so
/// old signatures still verify.
fn pick_sending_key(
    contact: &ContactSettings,
    api_keys: &[api::PublicKey],
    keys: &dyn PublicKeys,
) -> Result<Key> {
    let mut pinned = Vec::new();
    for key in &contact.keys {
        match keys.fingerprint(key, false) {
            Some(f) => pinned.push(f),
            None => bail!("a key pinned on the contact cannot be read"),
        }
    }
    let mut first = None;
    let mut skipped = 0;
    for key in api_keys {
        let flags = proton_crypto_account::keys::KeyFlag::from(key.flags);
        if flags.is_obsolete() || flags.is_compromised() {
            skipped += 1;
            continue;
        }
        let Some(fingerprint) = keys.fingerprint(key.public_key.as_bytes(), true) else {
            bail!("a key served by Proton cannot be read");
        };
        let candidate = Key {
            data: key.public_key.clone().into_bytes(),
            armored: true,
        };
        if pinned.contains(&fingerprint) {
            return Ok(candidate);
        }
        first.get_or_insert(candidate);
    }
    if first.is_none() && skipped > 0 {
        bail!("every key Proton has for this recipient is marked obsolete or compromised");
    }
    first.ok_or_else(|| anyhow::anyhow!("no key to send with"))
}

/// Bridge's `buildSendPrefs`.
pub fn build(
    contact: &ContactSettings,
    settings: &MailSettings,
    api_keys: &[api::PublicKey],
    composer_mime_type: &str,
    internal: bool,
    keys: &dyn PublicKeys,
) -> Result<SendPreferences> {
    let mut builder = Builder::default();
    builder.set_pgp_settings(contact, api_keys, internal, keys)?;
    builder.set_encryption_preferences(settings);
    builder.set_mime_preferences(composer_mime_type);
    Ok(builder.build())
}

#[cfg(test)]
mod tests {
    //! Bridge's TestPreferencesBuilder cases. Keys are stand-ins whose
    //! fingerprint is their text; "unusable" does not import, as
    //! Bridge's testUnusablePublicKey.

    use super::*;
    use crate::keys::SessionKey;

    struct FakeKeys;

    impl PublicKeys for FakeKeys {
        fn fingerprint(&self, key: &[u8], _armored: bool) -> Option<String> {
            let text = String::from_utf8_lossy(key).into_owned();
            (text != "unusable").then_some(text)
        }
        fn encrypt_session_key(&self, _: &SessionKey, _: &[u8], _: bool) -> Result<Vec<u8>> {
            unreachable!()
        }
    }

    const KEY: &str = "key";
    const OTHER: &str = "other";

    fn api_key(text: &str) -> api::PublicKey {
        api::PublicKey {
            flags: 3,
            public_key: text.into(),
        }
    }

    fn flagged(text: &str, flags: u32) -> api::PublicKey {
        api::PublicKey {
            flags,
            public_key: text.into(),
        }
    }

    #[test]
    fn obsolete_and_compromised_keys_are_skipped() {
        let c = ContactSettings::default();
        let picked = |keys: &[api::PublicKey]| {
            pick_sending_key(&c, keys, &FakeKeys).map(|k| String::from_utf8(k.data).unwrap())
        };
        // Compromised (bit 0 clear) or obsolete (bit 1 clear) first keys.
        assert_eq!(picked(&[flagged(OTHER, 2), api_key(KEY)]).unwrap(), KEY);
        assert_eq!(picked(&[flagged(OTHER, 1), api_key(KEY)]).unwrap(), KEY);
        // A pinned key Proton flags is not used either.
        let pinned_other = ContactSettings {
            keys: pinned(OTHER),
            ..ContactSettings::default()
        };
        let key = pick_sending_key(&pinned_other, &[flagged(OTHER, 0), api_key(KEY)], &FakeKeys);
        assert_eq!(key.unwrap().data, KEY.as_bytes());
        // Every key flagged: the send is refused.
        let error = picked(&[flagged(KEY, 0), flagged(OTHER, 1)]).unwrap_err();
        assert!(
            error.to_string().contains("obsolete or compromised"),
            "{error}"
        );
        // Flags absent from Proton's reply count as usable.
        let parsed: api::PublicKey =
            serde_json::from_value(serde_json::json!({"PublicKey": KEY})).unwrap();
        assert_eq!(picked(&[parsed]).unwrap(), KEY);
    }

    fn settings(scheme: u32, mime: &str) -> MailSettings {
        MailSettings {
            pgp_scheme: scheme,
            draft_mime_type: mime.into(),
            ..Default::default()
        }
    }

    struct Case {
        name: &'static str,
        contact: ContactSettings,
        received: Vec<api::PublicKey>,
        internal: bool,
        settings: MailSettings,
        composer: &'static str,
        encrypt: bool,
        sign: bool,
        scheme: u32,
        mime: &'static str,
        key: Option<&'static str>,
    }

    fn pinned(text: &str) -> Vec<Vec<u8>> {
        vec![text.as_bytes().to_vec()]
    }

    #[test]
    fn bridge_cases() {
        use api::{
            SCHEME_CLEAR as CLEAR, SCHEME_CLEAR_MIME as CLEAR_MIME, SCHEME_INTERNAL as INTERNAL,
            SCHEME_PGP_INLINE as INLINE, SCHEME_PGP_MIME as MIME,
        };
        let c = ContactSettings::default;
        let untrusted = || ContactSettings {
            encrypt_untrusted: true,
            ..c()
        };
        let mime_html = settings(MIME, "text/html");
        let cases = vec![
            Case {
                name: "internal",
                contact: c(),
                received: vec![api_key(KEY)],
                internal: true,
                settings: mime_html.clone(),
                composer: "",
                encrypt: true,
                sign: true,
                scheme: INTERNAL,
                mime: "text/html",
                key: Some(KEY),
            },
            Case {
                name: "internal with contact-specific email format",
                contact: ContactSettings {
                    mime_type: "text/plain".into(),
                    ..c()
                },
                received: vec![api_key(KEY)],
                internal: true,
                settings: mime_html.clone(),
                composer: "",
                encrypt: true,
                sign: true,
                scheme: INTERNAL,
                mime: "text/plain",
                key: Some(KEY),
            },
            Case {
                name: "internal with pinned contact public key",
                contact: ContactSettings {
                    keys: pinned(KEY),
                    ..c()
                },
                received: vec![api_key(KEY)],
                internal: true,
                settings: mime_html.clone(),
                composer: "",
                encrypt: true,
                sign: true,
                scheme: INTERNAL,
                mime: "text/html",
                key: Some(KEY),
            },
            Case {
                name: "internal with conflicting contact public key",
                contact: ContactSettings {
                    keys: pinned(OTHER),
                    ..c()
                },
                received: vec![api_key(KEY)],
                internal: true,
                settings: mime_html.clone(),
                composer: "",
                encrypt: true,
                sign: true,
                scheme: INTERNAL,
                mime: "text/html",
                key: Some(KEY),
            },
            Case {
                name: "wkd-external",
                contact: untrusted(),
                received: vec![api_key(KEY)],
                internal: false,
                settings: mime_html.clone(),
                composer: "",
                encrypt: true,
                sign: true,
                scheme: MIME,
                mime: "multipart/mixed",
                key: Some(KEY),
            },
            Case {
                name: "wkd-external with contact-specific email format",
                contact: ContactSettings {
                    mime_type: "text/plain".into(),
                    ..untrusted()
                },
                received: vec![api_key(KEY)],
                internal: false,
                settings: mime_html.clone(),
                composer: "",
                encrypt: true,
                sign: true,
                scheme: MIME,
                mime: "multipart/mixed",
                key: Some(KEY),
            },
            Case {
                name: "wkd-external with global pgp-inline scheme",
                contact: untrusted(),
                received: vec![api_key(KEY)],
                internal: false,
                settings: settings(INLINE, "text/html"),
                composer: "",
                encrypt: true,
                sign: true,
                scheme: INLINE,
                mime: "text/plain",
                key: Some(KEY),
            },
            Case {
                name: "wkd-external with contact pgp-inline over global pgp-mime",
                contact: ContactSettings {
                    scheme: PGP_INLINE.into(),
                    ..untrusted()
                },
                received: vec![api_key(KEY)],
                internal: false,
                settings: mime_html.clone(),
                composer: "",
                encrypt: true,
                sign: true,
                scheme: INLINE,
                mime: "text/plain",
                key: Some(KEY),
            },
            Case {
                name: "wkd-external with contact pgp-mime over global pgp-inline",
                contact: ContactSettings {
                    scheme: PGP_MIME.into(),
                    ..untrusted()
                },
                received: vec![api_key(KEY)],
                internal: false,
                settings: settings(INLINE, "text/html"),
                composer: "",
                encrypt: true,
                sign: true,
                scheme: MIME,
                mime: "multipart/mixed",
                key: Some(KEY),
            },
            Case {
                name: "wkd-external with additional pinned contact key",
                contact: ContactSettings {
                    keys: pinned(KEY),
                    ..untrusted()
                },
                received: vec![api_key(KEY)],
                internal: false,
                settings: mime_html.clone(),
                composer: "",
                encrypt: true,
                sign: true,
                scheme: MIME,
                mime: "multipart/mixed",
                key: Some(KEY),
            },
            Case {
                name: "wkd-external with conflicting contact key",
                contact: ContactSettings {
                    keys: pinned(OTHER),
                    ..untrusted()
                },
                received: vec![api_key(KEY)],
                internal: false,
                settings: mime_html.clone(),
                composer: "",
                encrypt: true,
                sign: true,
                scheme: MIME,
                mime: "multipart/mixed",
                key: Some(KEY),
            },
            Case {
                name: "wkd-external with encrypt and sign disabled",
                contact: c(),
                received: vec![api_key(KEY)],
                internal: false,
                settings: mime_html.clone(),
                composer: "",
                encrypt: false,
                sign: false,
                scheme: CLEAR,
                mime: "text/html",
                key: Some(KEY),
            },
            Case {
                name: "wkd-external with encrypt and sign disabled, plain text",
                contact: c(),
                received: vec![api_key(KEY)],
                internal: false,
                settings: settings(MIME, "text/plain"),
                composer: "",
                encrypt: false,
                sign: false,
                scheme: CLEAR,
                mime: "text/plain",
                key: Some(KEY),
            },
            Case {
                name: "wkd-external with encrypt disabled, sign enabled",
                contact: ContactSettings {
                    sign: true,
                    sign_is_set: true,
                    ..c()
                },
                received: vec![api_key(KEY)],
                internal: false,
                settings: mime_html.clone(),
                composer: "",
                encrypt: false,
                sign: true,
                scheme: CLEAR_MIME,
                mime: "multipart/mixed",
                key: Some(KEY),
            },
            Case {
                name: "unusable WKD key falls back to external without WKD keys",
                contact: untrusted(),
                received: vec![api_key("unusable")],
                internal: false,
                settings: mime_html.clone(),
                composer: "",
                encrypt: false,
                sign: false,
                scheme: CLEAR,
                mime: "text/html",
                key: None,
            },
            Case {
                name: "unusable WKD key falls back to pinned contact settings",
                contact: ContactSettings {
                    keys: pinned(KEY),
                    encrypt: true,
                    sign: true,
                    sign_is_set: true,
                    ..untrusted()
                },
                received: vec![api_key("unusable")],
                internal: false,
                settings: mime_html.clone(),
                composer: "",
                encrypt: true,
                sign: true,
                scheme: MIME,
                mime: "multipart/mixed",
                key: Some(KEY),
            },
            Case {
                name: "unusable WKD key beside a usable one still uses WKD",
                contact: untrusted(),
                received: vec![api_key("unusable"), api_key(KEY)],
                internal: false,
                settings: mime_html.clone(),
                composer: "",
                encrypt: true,
                sign: true,
                scheme: MIME,
                mime: "multipart/mixed",
                key: Some(KEY),
            },
            Case {
                name: "external",
                contact: c(),
                received: vec![],
                internal: false,
                settings: mime_html.clone(),
                composer: "",
                encrypt: false,
                sign: false,
                scheme: CLEAR,
                mime: "text/html",
                key: None,
            },
            Case {
                name: "external with contact-specific email format",
                contact: ContactSettings {
                    mime_type: "text/plain".into(),
                    ..c()
                },
                received: vec![],
                internal: false,
                settings: mime_html.clone(),
                composer: "",
                encrypt: false,
                sign: false,
                scheme: CLEAR,
                mime: "text/plain",
                key: None,
            },
            Case {
                name: "external with sign enabled",
                contact: ContactSettings {
                    sign: true,
                    sign_is_set: true,
                    ..c()
                },
                received: vec![],
                internal: false,
                settings: mime_html.clone(),
                composer: "",
                encrypt: false,
                sign: true,
                scheme: CLEAR_MIME,
                mime: "multipart/mixed",
                key: None,
            },
            Case {
                name: "external with contact sign enabled and plain text",
                contact: ContactSettings {
                    mime_type: "text/plain".into(),
                    scheme: PGP_INLINE.into(),
                    sign: true,
                    sign_is_set: true,
                    ..c()
                },
                received: vec![],
                internal: false,
                settings: mime_html.clone(),
                composer: "",
                encrypt: false,
                sign: true,
                scheme: CLEAR,
                mime: "text/plain",
                key: None,
            },
            Case {
                name: "external with sign enabled, sending plain text, still ClearMIME",
                contact: ContactSettings {
                    sign: true,
                    sign_is_set: true,
                    ..c()
                },
                received: vec![],
                internal: false,
                settings: settings(MIME, "text/plain"),
                composer: "",
                encrypt: false,
                sign: true,
                scheme: CLEAR_MIME,
                mime: "multipart/mixed",
                key: None,
            },
            Case {
                name: "external with pinned key but no intention to encrypt or sign",
                contact: ContactSettings {
                    keys: pinned(KEY),
                    ..c()
                },
                received: vec![],
                internal: false,
                settings: mime_html.clone(),
                composer: "",
                encrypt: false,
                sign: false,
                scheme: CLEAR,
                mime: "text/html",
                key: Some(KEY),
            },
            Case {
                name: "external with pinned key, encrypted and signed",
                contact: ContactSettings {
                    keys: pinned(KEY),
                    encrypt: true,
                    sign: true,
                    sign_is_set: true,
                    ..c()
                },
                received: vec![],
                internal: false,
                settings: mime_html.clone(),
                composer: "",
                encrypt: true,
                sign: true,
                scheme: MIME,
                mime: "multipart/mixed",
                key: Some(KEY),
            },
            Case {
                name: "external with pinned key, contact pgp-inline",
                contact: ContactSettings {
                    keys: pinned(KEY),
                    encrypt: true,
                    sign: true,
                    sign_is_set: true,
                    scheme: PGP_INLINE.into(),
                    ..c()
                },
                received: vec![],
                internal: false,
                settings: mime_html.clone(),
                composer: "",
                encrypt: true,
                sign: true,
                scheme: INLINE,
                mime: "text/plain",
                key: Some(KEY),
            },
            Case {
                name: "external with pinned key, global pgp-inline",
                contact: ContactSettings {
                    keys: pinned(KEY),
                    encrypt: true,
                    sign: true,
                    sign_is_set: true,
                    ..c()
                },
                received: vec![],
                internal: false,
                settings: settings(INLINE, "text/html"),
                composer: "",
                encrypt: true,
                sign: true,
                scheme: INLINE,
                mime: "text/plain",
                key: Some(KEY),
            },
        ];
        for case in cases {
            let p = build(
                &case.contact,
                &case.settings,
                &case.received,
                case.composer,
                case.internal,
                &FakeKeys,
            )
            .unwrap_or_else(|e| panic!("{}: {e}", case.name));
            assert_eq!(p.encrypt, case.encrypt, "{}", case.name);
            assert_eq!(p.sign, case.sign, "{}", case.name);
            assert_eq!(p.scheme, case.scheme, "{}", case.name);
            assert_eq!(p.mime_type, case.mime, "{}", case.name);
            assert_eq!(
                p.public_key
                    .map(|k| String::from_utf8(k.data).unwrap())
                    .as_deref(),
                case.key,
                "{}",
                case.name
            );
        }
    }
}
