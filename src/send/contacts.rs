//! A contact's sending settings from its signed vCard, as go-proton-api's
//! `Contact.GetSettings` reads them for Bridge.

use super::prefs::ContactSettings;
use crate::api;
use crate::keys::Crypto;
use anyhow::{Result, bail};
use base64::Engine;

/// One vCard property: its group (the part before a dot), name and value.
#[derive(Debug, PartialEq, Eq)]
struct Property {
    group: String,
    name: String,
    value: String,
}

/// Unfolds continuation lines and splits each property. Parameters are
/// dropped; none of the settings needs them.
fn properties(card: &str) -> Vec<Property> {
    let mut lines: Vec<String> = Vec::new();
    for line in card.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some(rest) = line.strip_prefix([' ', '\t']) {
            if let Some(last) = lines.last_mut() {
                last.push_str(rest);
            }
        } else if !line.is_empty() {
            lines.push(line.to_owned());
        }
    }
    lines
        .into_iter()
        .filter_map(|line| {
            let (head, value) = line.split_once(':')?;
            let name_part = head.split(';').next()?;
            let (group, name) = match name_part.split_once('.') {
                Some((g, n)) => (g.to_owned(), n.to_owned()),
                None => (String::new(), name_part.to_owned()),
            };
            Some(Property {
                group,
                name: name.to_ascii_uppercase(),
                value: value.to_owned(),
            })
        })
        .collect()
}

/// Go's `strconv.ParseBool`.
fn parse_bool(value: &str) -> Result<bool> {
    match value {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(false),
        _ => bail!("{value:?} is not a boolean"),
    }
}

/// The settings for `email` in the signed card. A card that does not
/// verify, or has no group for the address, gives no settings, as in
/// go-proton-api.
pub fn settings(cards: &[api::Card], email: &str, crypto: &dyn Crypto) -> Result<ContactSettings> {
    let Some(card) = cards.iter().find(|c| c.kind == api::CARD_SIGNED) else {
        return Ok(ContactSettings::none());
    };
    let Some(signature) = &card.signature else {
        return Ok(ContactSettings::none());
    };
    if !crypto.verify_with_user_keys(card.data.as_bytes(), signature.as_bytes()) {
        return Ok(ContactSettings::none());
    }
    from_card(&card.data, email)
}

fn from_card(card: &str, email: &str) -> Result<ContactSettings> {
    let props = properties(card);
    let Some(group) = props
        .iter()
        .find(|p| p.name == "EMAIL" && p.value == email)
        .map(|p| p.group.clone())
    else {
        return Ok(ContactSettings::none());
    };
    let mut settings = ContactSettings::none();
    for p in props.iter().filter(|p| p.group == group) {
        match p.name.as_str() {
            "X-PM-SCHEME" => {
                if p.value == "pgp-inline" || p.value == "pgp-mime" {
                    settings.scheme = p.value.clone();
                }
            }
            "X-PM-MIMETYPE" => settings.mime_type = p.value.clone(),
            "X-PM-SIGN" => {
                settings.sign = parse_bool(&p.value)?;
                settings.sign_is_set = true;
            }
            "X-PM-ENCRYPT" => settings.encrypt = parse_bool(&p.value)?,
            "X-PM-ENCRYPT-UNTRUSTED" => settings.encrypt_untrusted = parse_bool(&p.value)?,
            "KEY" => {
                // "data:application/pgp-keys;base64,<key>"
                let Some((_, data)) = p.value.split_once(',') else {
                    bail!("a contact key has no data");
                };
                let key = base64::engine::general_purpose::STANDARD.decode(data.trim())?;
                settings.keys.push(key);
            }
            _ => {}
        }
    }
    Ok(settings)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CARD: &str = "BEGIN:VCARD\r\n\
VERSION:4.0\r\n\
FN:Bob\r\n\
item1.EMAIL;PREF=1:bob@example.com\r\n\
item1.KEY;PREF=1:data:application/pgp-keys;base64,AQID\r\n\
item1.X-PM-ENCRYPT:true\r\n\
item1.X-PM-SIGN:true\r\n\
item1.X-PM-SCHEME:pgp-inline\r\n\
item1.X-PM-MIMETYPE:text/pla\r\n in\r\n\
item2.EMAIL:other@example.com\r\n\
item2.X-PM-ENCRYPT:false\r\n\
END:VCARD\r\n";

    #[test]
    fn reads_the_address_group() {
        let s = from_card(CARD, "bob@example.com").unwrap();
        assert_eq!(s.keys, vec![vec![1, 2, 3]]);
        assert!(s.encrypt && s.sign && s.sign_is_set && s.encrypt_untrusted);
        assert_eq!(s.scheme, "pgp-inline");
        assert_eq!(s.mime_type, "text/plain");

        let other = from_card(CARD, "other@example.com").unwrap();
        assert!(!other.encrypt && other.keys.is_empty() && !other.sign_is_set);

        assert_eq!(
            from_card(CARD, "nobody@example.com").unwrap(),
            ContactSettings::none()
        );
        assert!(
            from_card(
                "BEGIN:VCARD\r\nitem1.EMAIL:x@y\r\nitem1.X-PM-SIGN:maybe\r\nEND:VCARD",
                "x@y"
            )
            .is_err()
        );
    }
}
