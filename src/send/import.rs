//! go-proton-api's `EncryptRFC822`: a message for Proton's import call,
//! encrypted for the account. Each part is encrypted in place when the
//! message allows it; otherwise the whole message becomes one PGP/MIME
//! attachment.

use crate::keys::Crypto;
use crate::mime;
use anyhow::{Result, bail};
use base64::Engine;

fn field_value<'a>(fields: &'a [(String, String)], name: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .and_then(|(_, raw)| raw.split_once(':').map(|(_, v)| v.trim()))
}

/// (type/subtype lowercased, charset).
fn content_type(fields: &[(String, String)]) -> (String, Option<String>) {
    let Some(value) = field_value(fields, "Content-Type") else {
        return ("text/plain".into(), None);
    };
    let value = value.replace("\r\n", "");
    let mut parts = value.split(';');
    let media = parts.next().unwrap_or("").trim().to_ascii_lowercase();
    let charset = parts.find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("charset")
            .then(|| v.trim().trim_matches('"').to_ascii_lowercase())
    });
    (media, charset)
}

fn decode_qp(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i] == b'=' {
            let rest = &data[i + 1..];
            if rest.starts_with(b"\r\n") {
                i += 3;
                continue;
            }
            if rest.starts_with(b"\n") {
                i += 2;
                continue;
            }
            if rest.len() >= 2
                && let Ok(b) =
                    u8::from_str_radix(std::str::from_utf8(&rest[..2]).unwrap_or("zz"), 16)
            {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(data[i]);
        i += 1;
    }
    out
}

fn decode_body(fields: &[(String, String)], body: &[u8]) -> Result<Vec<u8>> {
    let cte = field_value(fields, "Content-Transfer-Encoding")
        .unwrap_or("7bit")
        .to_ascii_lowercase();
    Ok(match cte.as_str() {
        "base64" => {
            let clean: Vec<u8> = body
                .iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            base64::engine::general_purpose::STANDARD.decode(clean)?
        }
        "quoted-printable" => decode_qp(body),
        _ => body.to_vec(),
    })
}

fn header_without(fields: &[(String, String)], drop: &[&str]) -> String {
    let mut out = String::new();
    for (name, raw) in fields {
        if drop.iter().any(|d| d.eq_ignore_ascii_case(name)) {
            continue;
        }
        out.push_str(raw);
        out.push_str("\r\n");
    }
    out
}

/// Refuses what go-proton-api's `tryEncrypt` refuses: a message already
/// encrypted or signed, more than one text part, or (here) a text part in
/// a charset other than UTF-8 or ASCII, which Bridge would convert.
fn check(entity: &[u8], texts: &mut usize) -> Result<()> {
    let (header, body) = mime::split_header(entity);
    let fields = mime::header_fields(header);
    let (media, charset) = content_type(&fields);
    if media.ends_with("/encrypted") || media.ends_with("/signed") {
        bail!("already encrypted or signed");
    }
    if let Some(boundary) = mime::boundary_of(header) {
        for part in mime::split_parts(body, &boundary) {
            check(part, texts)?;
        }
        return Ok(());
    }
    if media.starts_with("text/") {
        *texts += 1;
        if *texts > 1 {
            bail!("more than one text part");
        }
        if let Some(c) = charset
            && !matches!(c.as_str(), "utf-8" | "utf8" | "us-ascii" | "ascii")
        {
            bail!("charset {c} would need converting");
        }
    }
    Ok(())
}

fn encrypt_part(
    crypto: &dyn Crypto,
    address_id: &str,
    entity: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    let (header, body) = mime::split_header(entity);
    let fields = mime::header_fields(header);
    let (media, _) = content_type(&fields);
    if let Some(boundary) = mime::boundary_of(header) {
        out.extend(header_without(&fields, &[]).as_bytes());
        out.extend(b"\r\n");
        for part in mime::split_parts(body, &boundary) {
            out.extend(format!("--{boundary}\r\n").as_bytes());
            encrypt_part(crypto, address_id, part, out)?;
            out.extend(b"\r\n");
        }
        out.extend(format!("--{boundary}--\r\n").as_bytes());
        return Ok(());
    }
    let decoded = decode_body(&fields, body)?;
    if media.starts_with("text/") || media.starts_with("message/") {
        let armored = crypto.encrypt_armored(address_id, &decoded, false)?;
        out.extend(header_without(&fields, &["Content-Transfer-Encoding"]).as_bytes());
        out.extend(b"\r\n");
        out.extend(armored.as_bytes());
    } else {
        let split = crypto.encrypt_split(address_id, &decoded, false)?;
        let mut whole = split.key_packets;
        whole.extend(split.data_packet);
        out.extend(header_without(&fields, &["Content-Transfer-Encoding"]).as_bytes());
        out.extend(b"Content-Transfer-Encoding: base64\r\n\r\n");
        out.extend(mime::base64_lines(&whole).as_bytes());
    }
    Ok(())
}

/// go-proton-api's `encryptFull`: the whole message, signed and
/// encrypted, as a PGP/MIME message keeping a few top-level fields.
fn encrypt_full(crypto: &dyn Crypto, address_id: &str, literal: &[u8]) -> Result<Vec<u8>> {
    let armored = crypto.encrypt_armored(address_id, literal, true)?;
    let fields = mime::header_fields(mime::split_header(literal).0);
    let boundary = mime::new_boundary();
    let mut out = String::new();
    if let Some(id) = field_value(&fields, "Message-Id") {
        out.push_str(&format!("Message-Id: {id}\r\n"));
    }
    out.push_str("Mime-Version: 1.0\r\n");
    out.push_str(&format!(
        "Content-Type: multipart/encrypted; boundary=\"{boundary}\"; protocol=\"application/pgp-encrypted\"\r\n"
    ));
    for name in ["From", "To", "Subject", "Date", "Received", "Cc"] {
        if let Some((_, raw)) = fields.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)) {
            out.push_str(raw);
            out.push_str("\r\n");
        }
    }
    out.push_str("\r\n");
    out.push_str(&format!(
        "--{boundary}\r\nContent-Description: PGP/MIME version identification\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n"
    ));
    out.push_str(&format!(
        "--{boundary}\r\nContent-Description: OpenPGP encrypted message\r\nContent-Disposition: inline; filename=encrypted.asc\r\nContent-Type: application/octet-stream; name=\"encrypted.asc\"\r\n\r\n{armored}\r\n"
    ));
    out.push_str(&format!("--{boundary}--\r\n"));
    Ok(out.into_bytes())
}

pub fn encrypt_rfc822(crypto: &dyn Crypto, address_id: &str, literal: &[u8]) -> Result<Vec<u8>> {
    let mut texts = 0;
    if check(literal, &mut texts).is_ok() {
        let mut out = Vec::new();
        if encrypt_part(crypto, address_id, literal, &mut out).is_ok() {
            return Ok(out);
        }
    }
    encrypt_full(crypto, address_id, literal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::tests::made_up;

    #[test]
    fn parts_are_encrypted_in_place() {
        let keys = made_up();
        let msg = b"From: a@x\r\nSubject: s\r\nContent-Type: multipart/mixed; boundary=\"B\"\r\n\r\n--B\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nhi=3D\r\n--B\r\nContent-Type: application/pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0=\r\n--B--\r\n";
        let out = encrypt_rfc822(keys.as_ref(), "addr", msg).unwrap();
        let text = String::from_utf8(out.clone()).unwrap();
        assert!(text.starts_with("From: a@x\r\nSubject: s\r\n"));
        assert!(!text.contains("hi=3D"));
        // The text part decrypts to its decoded body.
        let start = text.find("-----BEGIN PGP MESSAGE-----").unwrap();
        let end = text.find("-----END PGP MESSAGE-----").unwrap() + 25;
        assert_eq!(
            keys.decrypt("addr", &text.as_bytes()[start..end], true)
                .unwrap(),
            b"hi="
        );
        // The attachment decrypts to the PDF bytes.
        let parts = mime::split_parts(mime::split_header(&out).1, "B");
        let (h, b) = mime::split_header(parts[1]);
        let fields = mime::header_fields(h);
        let bin = decode_body(&fields, b).unwrap();
        assert_eq!(keys.decrypt("addr", &bin, false).unwrap(), b"%PDF-");
    }

    #[test]
    fn two_text_parts_fall_back_to_pgp_mime() {
        let keys = made_up();
        let msg = b"From: a@x\r\nSubject: s\r\nContent-Type: multipart/alternative; boundary=\"B\"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: text/html\r\n\r\n<p>hi</p>\r\n--B--\r\n";
        let text = String::from_utf8(encrypt_rfc822(keys.as_ref(), "addr", msg).unwrap()).unwrap();
        assert!(text.contains("multipart/encrypted"));
        assert!(text.contains("Subject: s\r\n"));
    }
}
