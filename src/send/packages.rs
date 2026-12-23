//! The send request: one package per body format, each with the session
//! key encrypted to every recipient that gets encryption, or given in the
//! clear for those that do not. A port of Bridge's `createSendReq`
//! (smtp_packages.go) and go-proton-api's `newMIMEPackage` and
//! `newTextPackage`.

use super::outgoing::Outgoing;
use super::prefs::SendPreferences;
use crate::api;
use crate::keys::{Crypto, PublicKeys, SessionKey};
use anyhow::{Result, bail};
use base64::Engine;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

fn session_json(key: &SessionKey) -> Value {
    json!({ "Key": b64(&key.key), "Algorithm": key.algorithm })
}

pub struct Context<'a> {
    pub crypto: &'a dyn Crypto,
    pub public: &'a dyn PublicKeys,
    pub address_id: &'a str,
    /// Attachment ID and session key, as uploaded.
    pub attachments: &'a [(String, SessionKey)],
}

fn encrypted_key(
    ctx: &Context<'_>,
    prefs: &SendPreferences,
    address: &str,
    key: &SessionKey,
) -> Result<String> {
    let Some(public) = &prefs.public_key else {
        bail!("missing public key for {address}");
    };
    Ok(b64(&ctx.public.encrypt_session_key(
        key,
        &public.data,
        public.armored,
    )?))
}

fn mime_package(
    ctx: &Context<'_>,
    body: &[u8],
    recipients: &[(&String, &SendPreferences)],
) -> Result<Value> {
    let split = ctx.crypto.encrypt_split(ctx.address_id, body, true)?;
    let mut addresses = Map::new();
    let mut kind = 0;
    let mut body_key = None;
    for (address, prefs) in recipients {
        if prefs.mime_type != "multipart/mixed" {
            bail!("invalid MIME type for MIME package: {}", prefs.mime_type);
        }
        if !prefs.sign {
            bail!("invalid signature type for MIME package");
        }
        let mut recipient = json!({ "Type": prefs.scheme, "Signature": 1 });
        match prefs.scheme {
            api::SCHEME_PGP_MIME => {
                recipient["BodyKeyPacket"] =
                    encrypted_key(ctx, prefs, address, &split.session_key)?.into();
            }
            api::SCHEME_CLEAR_MIME => body_key = Some(session_json(&split.session_key)),
            other => bail!("invalid encryption scheme for MIME package: {other}"),
        }
        addresses.insert((*address).clone(), recipient);
        kind |= prefs.scheme;
    }
    let mut package = json!({
        "Addresses": addresses,
        "MIMEType": "multipart/mixed",
        "Type": kind,
        "Body": b64(&split.data_packet),
    });
    if let Some(key) = body_key {
        package["BodyKey"] = key;
    }
    Ok(package)
}

fn text_package(
    ctx: &Context<'_>,
    body: &str,
    mime_type: &str,
    recipients: &[(&String, &SendPreferences)],
) -> Result<Value> {
    let split = ctx
        .crypto
        .encrypt_split(ctx.address_id, body.as_bytes(), true)?;
    let mut addresses = Map::new();
    let mut kind = 0;
    let mut body_key = None;
    let mut attachment_keys = Map::new();
    for (address, prefs) in recipients {
        if prefs.mime_type != mime_type {
            bail!("invalid MIME type for package: {}", prefs.mime_type);
        }
        if prefs.sign && !prefs.encrypt {
            if prefs.scheme == api::SCHEME_PGP_INLINE {
                bail!("invalid encryption scheme for {address}: {}", prefs.scheme);
            }
            if prefs.scheme == api::SCHEME_CLEAR && mime_type != "text/plain" {
                bail!("invalid MIME type for clear package: {mime_type}");
            }
        }
        if prefs.scheme == api::SCHEME_INTERNAL && !prefs.encrypt {
            bail!("internal packages must be encrypted");
        }
        if prefs.scheme == api::SCHEME_PGP_INLINE && mime_type != "text/plain" {
            bail!("invalid MIME type for PGP inline package: {mime_type}");
        }
        match prefs.scheme {
            api::SCHEME_CLEAR => {
                body_key = Some(session_json(&split.session_key));
                for (id, key) in ctx.attachments {
                    attachment_keys.insert(id.clone(), session_json(key));
                }
            }
            api::SCHEME_INTERNAL | api::SCHEME_PGP_INLINE => {}
            other => bail!("invalid encryption scheme for package: {other}"),
        }
        let mut recipient = json!({ "Type": prefs.scheme, "Signature": u8::from(prefs.sign) });
        if prefs.encrypt {
            if !prefs.sign {
                bail!("invalid signature type for package");
            }
            recipient["BodyKeyPacket"] =
                encrypted_key(ctx, prefs, address, &split.session_key)?.into();
            let mut packets = Map::new();
            for (id, key) in ctx.attachments {
                packets.insert(id.clone(), encrypted_key(ctx, prefs, address, key)?.into());
            }
            if !packets.is_empty() {
                recipient["AttachmentKeyPackets"] = Value::Object(packets);
            }
        }
        addresses.insert((*address).clone(), recipient);
        kind |= prefs.scheme;
    }
    let mut package = json!({
        "Addresses": addresses,
        "MIMEType": mime_type,
        "Type": kind,
        "Body": b64(&split.data_packet),
    });
    if let Some(key) = body_key {
        package["BodyKey"] = key;
    }
    if !attachment_keys.is_empty() {
        package["AttachmentKeys"] = Value::Object(attachment_keys);
    }
    Ok(package)
}

pub fn send_request(
    ctx: &Context<'_>,
    message: &Outgoing,
    recipients: &BTreeMap<String, SendPreferences>,
) -> Result<Value> {
    let with = |schemes: &[u32]| -> Vec<(&String, &SendPreferences)> {
        recipients
            .iter()
            .filter(|(_, p)| schemes.contains(&p.scheme))
            .collect()
    };
    // Every recipient must land in a package; one that fits none would
    // otherwise be skipped while the others receive the message.
    for (address, p) in recipients {
        let placed = match p.scheme {
            api::SCHEME_PGP_MIME | api::SCHEME_CLEAR_MIME => true,
            api::SCHEME_INTERNAL | api::SCHEME_CLEAR | api::SCHEME_PGP_INLINE => {
                p.mime_type == "text/html" || p.mime_type == "text/plain"
            }
            _ => false,
        };
        if !placed {
            bail!(
                "cannot decide how to send to {address} (scheme {}, MIME type {:?})",
                p.scheme,
                p.mime_type
            );
        }
    }
    let mut packages = Vec::new();
    let mime = with(&[api::SCHEME_PGP_MIME, api::SCHEME_CLEAR_MIME]);
    if !mime.is_empty() {
        packages.push(mime_package(ctx, &message.mime_body, &mime)?);
    }
    let text = with(&[
        api::SCHEME_INTERNAL,
        api::SCHEME_CLEAR,
        api::SCHEME_PGP_INLINE,
    ]);
    let content = |m: &str| -> Vec<(&String, &SendPreferences)> {
        text.iter()
            .filter(|(_, p)| p.mime_type == m)
            .copied()
            .collect()
    };
    let html = content("text/html");
    if !html.is_empty() {
        packages.push(text_package(ctx, &message.rich_body, "text/html", &html)?);
    }
    let plain = content("text/plain");
    if !plain.is_empty() {
        packages.push(text_package(
            ctx,
            &message.plain_body,
            "text/plain",
            &plain,
        )?);
    }
    Ok(json!({ "Packages": packages }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::public_keys;
    use crate::keys::tests::made_up;
    use crate::send::prefs::Key;

    fn prefs(
        scheme: u32,
        mime: &str,
        encrypt: bool,
        sign: bool,
        key: Option<&str>,
    ) -> SendPreferences {
        SendPreferences {
            encrypt,
            sign,
            scheme,
            mime_type: mime.into(),
            public_key: key.map(|k| Key {
                data: k.as_bytes().to_vec(),
                armored: true,
            }),
        }
    }

    #[test]
    fn packages_by_format_and_scheme() {
        let crypto = made_up();
        let public = public_keys();
        let (armored, _) = crypto.primary_public_key("addr").unwrap();
        let attachment = crypto.encrypt_split("addr", b"pdf", false).unwrap();
        let attachments = vec![("att1".to_owned(), attachment.session_key.clone())];
        let ctx = Context {
            crypto: crypto.as_ref(),
            public: public.as_ref(),
            address_id: "addr",
            attachments: &attachments,
        };
        let message = Outgoing {
            rich_body: "<p>hi</p>".into(),
            plain_body: "hi".into(),
            mime_body: b"Content-Type: text/plain\r\n\r\nhi\r\n".to_vec(),
            ..Default::default()
        };
        let mut recipients = BTreeMap::new();
        recipients.insert(
            "in@proton.me".to_owned(),
            prefs(
                api::SCHEME_INTERNAL,
                "text/html",
                true,
                true,
                Some(&armored),
            ),
        );
        recipients.insert(
            "out@example.com".to_owned(),
            prefs(api::SCHEME_CLEAR, "text/html", false, false, None),
        );
        recipients.insert(
            "pgp@example.com".to_owned(),
            prefs(
                api::SCHEME_PGP_MIME,
                "multipart/mixed",
                true,
                true,
                Some(&armored),
            ),
        );
        recipients.insert(
            "plain@example.com".to_owned(),
            prefs(api::SCHEME_CLEAR, "text/plain", false, false, None),
        );
        let req = send_request(&ctx, &message, &recipients).unwrap();
        let packages = req["Packages"].as_array().unwrap();
        assert_eq!(packages.len(), 3);

        let mime = &packages[0];
        assert_eq!(mime["MIMEType"], "multipart/mixed");
        assert_eq!(mime["Type"], api::SCHEME_PGP_MIME);
        let html = &packages[1];
        assert_eq!(html["MIMEType"], "text/html");
        assert_eq!(html["Type"], api::SCHEME_INTERNAL | api::SCHEME_CLEAR);
        assert_eq!(html["BodyKey"]["Algorithm"], "aes256");
        assert!(html["AttachmentKeys"]["att1"]["Key"].is_string());

        // The internal recipient's key packet opens the HTML body.
        let packet = &html["Addresses"]["in@proton.me"];
        assert_eq!(packet["Signature"], 1);
        let decode = |v: &Value| {
            base64::engine::general_purpose::STANDARD
                .decode(v.as_str().unwrap())
                .unwrap()
        };
        let mut whole = decode(&packet["BodyKeyPacket"]);
        whole.extend(decode(&html["Body"]));
        assert_eq!(crypto.decrypt("addr", &whole, false).unwrap(), b"<p>hi</p>");
        let mut att = decode(&packet["AttachmentKeyPackets"]["att1"]);
        att.extend(&attachment.data_packet);
        assert_eq!(crypto.decrypt("addr", &att, false).unwrap(), b"pdf");
        // The clear recipient gets no key packet.
        assert!(
            html["Addresses"]["out@example.com"]
                .get("BodyKeyPacket")
                .is_none()
        );
        assert_eq!(packages[2]["MIMEType"], "text/plain");
    }

    #[test]
    fn refuses_what_go_proton_api_refuses() {
        let crypto = made_up();
        let public = public_keys();
        let ctx = Context {
            crypto: crypto.as_ref(),
            public: public.as_ref(),
            address_id: "addr",
            attachments: &[],
        };
        let message = Outgoing {
            rich_body: "x".into(),
            ..Default::default()
        };
        let mut r = BTreeMap::new();
        r.insert(
            "a@b".to_owned(),
            prefs(api::SCHEME_INTERNAL, "text/html", false, true, None),
        );
        assert!(send_request(&ctx, &message, &r).is_err());
        let mut r = BTreeMap::new();
        r.insert(
            "a@b".to_owned(),
            prefs(api::SCHEME_PGP_INLINE, "text/html", true, true, None),
        );
        assert!(send_request(&ctx, &message, &r).is_err());
    }

    #[test]
    fn a_recipient_that_fits_no_package_stops_the_send() {
        let crypto = made_up();
        let public = public_keys();
        let ctx = Context {
            crypto: crypto.as_ref(),
            public: public.as_ref(),
            address_id: "addr",
            attachments: &[],
        };
        let message = Outgoing {
            rich_body: "x".into(),
            plain_body: "x".into(),
            ..Default::default()
        };
        for odd in [
            prefs(api::SCHEME_CLEAR, "", false, false, None),
            prefs(api::SCHEME_CLEAR, "multipart/mixed", false, false, None),
            prefs(64, "text/plain", false, false, None),
        ] {
            let mut r = BTreeMap::new();
            r.insert(
                "fine@b".to_owned(),
                prefs(api::SCHEME_CLEAR, "text/plain", false, false, None),
            );
            r.insert("odd@b".to_owned(), odd);
            let error = send_request(&ctx, &message, &r).unwrap_err().to_string();
            assert!(error.contains("odd@b"), "{error}");
        }
    }
}
