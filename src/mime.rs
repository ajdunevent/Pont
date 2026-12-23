//! Builds what the mail client sees, following Bridge's
//! pkg/message/build.go: the full message, from which its header, structure
//! and size are taken, and a header from the message-list entry alone for
//! SEARCH.

use crate::api::{self, MessageMetadata};
use base64::Engine;
use chrono::{TimeZone, Utc};
use imap_next::imap_types::body::{
    BasicFields, Body, BodyStructure, Disposition, MultiPartExtensionData, SinglePartExtensionData,
    SpecificFields,
};
use imap_next::imap_types::core::{IString, NString, Vec1};
use imap_next::imap_types::envelope::{Address, Envelope};

/// Reserved by RFC 2606, so IDs Pont makes up never match real ones.
const ID_DOMAIN: &str = "pont.invalid";

pub fn rfc2822_date(time: i64) -> String {
    Utc.timestamp_opt(time.max(0), 0)
        .single()
        .unwrap_or_default()
        .to_rfc2822()
}

fn encode_word(text: &str) -> String {
    if text.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return text.to_owned();
    }
    let mut words = Vec::new();
    let mut chunk = String::new();
    for c in text.chars() {
        if chunk.len() + c.len_utf8() > 45 {
            words.push(std::mem::take(&mut chunk));
        }
        chunk.push(c);
    }
    words.push(chunk);
    words
        .iter()
        .map(|w| {
            format!(
                "=?UTF-8?B?{}?=",
                base64::engine::general_purpose::STANDARD.encode(w)
            )
        })
        .collect::<Vec<_>>()
        .join("\r\n ")
}

/// A value for one header line. Proton passes on what senders wrote, and a
/// line break in a name, address or type would start a forged header field.
fn one_line(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() && c != '\t' { ' ' } else { c })
        .collect()
}

/// `type/subtype`, optionally with parameters, or `fallback` when the type
/// is not one.
fn media_type(value: &str, fallback: &str) -> String {
    let value = one_line(value);
    let token = |t: &str| {
        !t.is_empty()
            && t.bytes()
                .all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?=".contains(&b))
    };
    let essence = value.split(';').next().unwrap_or_default().trim();
    match essence.split_once('/') {
        Some((kind, subtype)) if token(kind) && token(subtype) => value,
        _ => fallback.to_owned(),
    }
}

fn disposition(value: &str) -> &'static str {
    if value.eq_ignore_ascii_case("inline") {
        "inline"
    } else {
        "attachment"
    }
}

fn is_field_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
}

fn display_name(name: &str) -> String {
    let name = &one_line(name);
    if !name.is_ascii() {
        return encode_word(name);
    }
    let plain = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || " !#$%&'*+-/=?^_`{|}~".contains(c));
    if plain {
        name.to_owned()
    } else {
        format!("\"{}\"", name.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

fn format_address(a: &api::EmailAddress) -> String {
    let address = one_line(&a.address);
    if a.name.is_empty() || a.name == a.address {
        address
    } else {
        format!("{} <{address}>", display_name(&a.name))
    }
}

fn address_list(list: &[api::EmailAddress]) -> String {
    list.iter()
        .map(format_address)
        .collect::<Vec<_>>()
        .join(",\r\n ")
}

pub fn message_id(m: &MessageMetadata) -> String {
    match m.external_id.as_deref().filter(|e| !e.is_empty()) {
        // The sender's own Message-ID, so it is cleaned like other values.
        Some(external) => format!("<{}>", one_line(external).replace(['<', '>'], "")),
        None => format!("<{}@{ID_DOMAIN}>", m.id),
    }
}

/// Proton's list entries carry no References or In-Reply-To. A shared
/// reference built from the conversation ID lets clients thread the
/// conversation as Proton groups it.
fn conversation_reference(m: &MessageMetadata) -> Option<String> {
    (!m.conversation_id.is_empty()).then(|| format!("<{}@{ID_DOMAIN}>", m.conversation_id))
}

fn coarse_boundary(m: &MessageMetadata) -> String {
    format!("pont-{}", m.id)
}

/// For SEARCH, which reads only the message list. Without the body the type
/// is unknown, so HTML is assumed.
pub fn header_from_metadata(m: &MessageMetadata) -> String {
    let mut h = String::new();
    let mut add = |name: &str, value: &str| {
        h.push_str(name);
        h.push_str(": ");
        h.push_str(value);
        h.push_str("\r\n");
    };
    add("Date", &rfc2822_date(m.time));
    add("From", &format_address(&m.sender));
    if !m.to_list.is_empty() {
        add("To", &address_list(&m.to_list));
    }
    if !m.cc_list.is_empty() {
        add("Cc", &address_list(&m.cc_list));
    }
    if !m.bcc_list.is_empty() {
        add("Bcc", &address_list(&m.bcc_list));
    }
    add("Subject", &encode_word(&m.subject));
    add("Message-ID", &message_id(m));
    if let Some(r) = conversation_reference(m) {
        add("References", &r);
    }
    add("MIME-Version", "1.0");
    if m.num_attachments > 0 {
        add(
            "Content-Type",
            &format!("multipart/mixed; boundary=\"{}\"", coarse_boundary(m)),
        );
    } else {
        add("Content-Type", "text/html; charset=utf-8");
    }
    h.push_str("\r\n");
    h
}

fn istring(s: impl Into<String>) -> IString<'static> {
    let s: String = s.into().replace('\0', "");
    IString::try_from(s).unwrap_or_else(|_| IString::try_from("").expect("empty string"))
}

pub fn nstring(bytes: impl Into<Vec<u8>>) -> NString<'static> {
    let mut bytes = bytes.into();
    bytes.retain(|b| *b != 0);
    NString::try_from(bytes).unwrap_or(NString::NIL)
}

fn envelope_address(a: &api::EmailAddress) -> Address<'static> {
    let (local, host) = a.address.rsplit_once('@').unwrap_or((&a.address, ""));
    Address {
        name: if a.name.is_empty() {
            NString::NIL
        } else {
            nstring(encode_word(&a.name))
        },
        adl: NString::NIL,
        mailbox: nstring(local),
        host: nstring(host),
    }
}

pub fn envelope(m: &MessageMetadata) -> Envelope<'static> {
    let sender = vec![envelope_address(&m.sender)];
    Envelope {
        date: nstring(rfc2822_date(m.time)),
        subject: nstring(encode_word(&m.subject)),
        from: sender.clone(),
        sender: sender.clone(),
        reply_to: sender,
        to: m.to_list.iter().map(envelope_address).collect(),
        cc: m.cc_list.iter().map(envelope_address).collect(),
        bcc: m.bcc_list.iter().map(envelope_address).collect(),
        in_reply_to: NString::NIL,
        message_id: nstring(message_id(m)),
    }
}

/// Splits at the first empty line. The header part keeps that line.
pub fn split_header(entity: &[u8]) -> (&[u8], &[u8]) {
    for (i, w) in entity.windows(2).enumerate() {
        if w == b"\n\n" {
            return entity.split_at(i + 2);
        }
        if i + 4 <= entity.len() && &entity[i..i + 4] == b"\r\n\r\n" {
            return entity.split_at(i + 4);
        }
    }
    (entity, &[])
}

/// Header fields with their continuation lines, line endings normalised to
/// CRLF.
pub fn header_fields(header: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(header);
    let mut fields: Vec<(String, String)> = Vec::new();
    for line in text.split('\n') {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            if let Some((_, raw)) = fields.last_mut() {
                raw.push_str("\r\n");
                raw.push_str(line);
            }
            continue;
        }
        let name = line.split(':').next().unwrap_or("").trim().to_owned();
        fields.push((name, line.to_owned()));
    }
    fields
}

/// Only the named fields (or, with `not`, all others), then the blank line.
pub fn filter_header(header: &[u8], names: &[String], not: bool) -> Vec<u8> {
    let mut out = String::new();
    for (name, raw) in header_fields(header) {
        let listed = names.iter().any(|n| n.eq_ignore_ascii_case(&name));
        if listed != not {
            out.push_str(&raw);
            out.push_str("\r\n");
        }
    }
    out.push_str("\r\n");
    out.into_bytes()
}

fn quoted_printable(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() + data.len() / 8);
    let text = data.split(|b| *b == b'\n');
    let mut first = true;
    for line in text {
        if !first {
            out.push_str("\r\n");
        }
        first = false;
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let mut width = 0;
        for (i, &b) in line.iter().enumerate() {
            let last = i + 1 == line.len();
            let literal =
                (b'!'..=b'~').contains(&b) && b != b'=' || (b == b' ' || b == b'\t') && !last;
            let piece = if literal {
                (b as char).to_string()
            } else {
                format!("={b:02X}")
            };
            if width + piece.len() > 75 {
                out.push_str("=\r\n");
                width = 0;
            }
            width += piece.len();
            out.push_str(&piece);
        }
    }
    out
}

pub fn base64_lines(data: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(data);
    let mut out = String::with_capacity(encoded.len() + encoded.len() / 38);
    for chunk in encoded.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push_str("\r\n");
    }
    out
}

/// A boundary that is the same every time a message is built, so a client
/// that fetches a message in pieces, across rebuilds, gets one consistent
/// message. It is derived from Proton's message ID, which a sender cannot
/// know in advance, so the message's content cannot contain it.
fn boundary(message_id: &str, part: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::new()
        .chain_update(b"pont boundary\0")
        .chain_update(message_id.as_bytes())
        .chain_update(b"\0")
        .chain_update(part.as_bytes())
        .finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// A random boundary, for messages Pont builds once, such as imports.
pub fn new_boundary() -> String {
    let mut bytes = [0u8; 32];
    let _ = getrandom::fill(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

const CONTENT_FIELDS: [&str; 3] = ["Content-Type", "Content-Transfer-Encoding", "MIME-Version"];

fn is_content_field(name: &str) -> bool {
    CONTENT_FIELDS.iter().any(|f| f.eq_ignore_ascii_case(name))
}

/// The original header without its MIME fields, plus a Message-ID if it
/// had none (Bridge's `setMessageIDIfNeeded`).
fn top_header(msg: &api::Message) -> String {
    let fields = header_fields(msg.header.as_bytes());
    let mut out = String::new();
    let mut has_id = false;
    for (name, raw) in &fields {
        if is_content_field(name) {
            continue;
        }
        has_id |= name.eq_ignore_ascii_case("Message-Id");
        out.push_str(raw);
        out.push_str("\r\n");
    }
    if !has_id {
        out.push_str(&format!("Message-ID: {}\r\n", message_id(&msg.metadata)));
    }
    out.push_str("MIME-Version: 1.0\r\n");
    out
}

fn text_part_header(mime_type: &str, body: &[u8]) -> String {
    let mime_type = media_type(mime_type, "text/plain");
    let charset = if std::str::from_utf8(body).is_ok() {
        "; charset=utf-8"
    } else {
        ""
    };
    format!("Content-Type: {mime_type}{charset}\r\nContent-Transfer-Encoding: quoted-printable\r\n")
}

fn header_value_strings(v: &serde_json::Value) -> Vec<String> {
    match v {
        serde_json::Value::String(s) => vec![s.clone()],
        serde_json::Value::Array(a) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    }
}

fn attachment_part(att: &api::Attachment, data: &[u8]) -> String {
    let mut h = String::new();
    for (name, value) in &att.headers {
        if is_content_field(name)
            || name.eq_ignore_ascii_case("Content-Disposition")
            || !is_field_name(name)
        {
            continue;
        }
        for v in header_value_strings(value) {
            h.push_str(&format!("{name}: {}\r\n", one_line(&v)));
        }
    }
    let name = encode_word(&att.name).replace('"', "");
    let mime_type = &media_type(&att.mime_type, "application/octet-stream");
    let disposition = disposition(&att.disposition);
    h.push_str(&format!("Content-Type: {mime_type}; name=\"{name}\"\r\n"));
    h.push_str(&format!(
        "Content-Disposition: {disposition}; filename=\"{name}\"\r\n"
    ));
    if mime_type.eq_ignore_ascii_case("message/rfc822") {
        h.push_str("\r\n");
        let mut s = h;
        s.push_str(&String::from_utf8_lossy(data));
        s.push_str("\r\n");
        s
    } else {
        h.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
        h.push_str(&base64_lines(data));
        h
    }
}

fn multipart(subtype: &str, boundary: &str, parts: &[String]) -> String {
    let mut s = format!("Content-Type: multipart/{subtype}; boundary=\"{boundary}\"\r\n\r\n");
    for p in parts {
        s.push_str(&format!("--{boundary}\r\n"));
        s.push_str(p);
        if !p.ends_with("\r\n") {
            s.push_str("\r\n");
        }
    }
    s.push_str(&format!("--{boundary}--\r\n"));
    s
}

/// The outcome of decrypting a body or an attachment.
pub enum Decrypted {
    Data(Vec<u8>),
    /// Bridge's `IgnoreDecryptionErrors`: the OpenPGP message is passed on
    /// still encrypted, so a mail client holding a key Proton lacks can
    /// decrypt it. `message` is binary OpenPGP.
    Failed {
        message: Vec<u8>,
        reason: String,
    },
}

/// Binary OpenPGP from an armored message; None if it does not decode.
pub fn dearmor(armored: &str) -> Option<Vec<u8>> {
    let mut lines = armored.lines().map(str::trim_end);
    lines.find(|l| l.starts_with("-----BEGIN PGP"))?;
    // Armor headers end at the first empty line.
    for l in lines.by_ref() {
        if l.is_empty() {
            break;
        }
    }
    let mut b64 = String::new();
    for l in lines {
        if l.starts_with('=') || l.starts_with("-----END") {
            break;
        }
        b64.push_str(l.trim());
    }
    base64::engine::general_purpose::STANDARD.decode(b64).ok()
}

fn crc24(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xB7_04CE;
    for &b in data {
        crc ^= u32::from(b) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x100_0000 != 0 {
                crc ^= 0x186_4CFB;
            }
        }
    }
    crc & 0xFF_FFFF
}

/// An armored OpenPGP message with one Comment header, as gopenpgp's
/// `GetArmoredWithCustomHeaders` writes it for Bridge's failed parts.
pub fn armor(message: &[u8], comment: &str) -> String {
    let comment = comment.replace(['\r', '\n'], " ");
    let engine = base64::engine::general_purpose::STANDARD;
    let crc = crc24(message).to_be_bytes();
    let mut s = format!("-----BEGIN PGP MESSAGE-----\r\nComment: {comment}\r\n\r\n");
    for chunk in engine.encode(message).as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        s.push_str("\r\n");
    }
    s.push('=');
    s.push_str(&engine.encode(&crc[1..]));
    s.push_str("\r\n-----END PGP MESSAGE-----\r\n");
    s
}

fn failed_attachment_part(att: &api::Attachment, message: &[u8], reason: &str) -> String {
    let name = encode_word(&format!("{}.pgp", att.name)).replace('"', "");
    let disposition = disposition(&att.disposition);
    format!(
        "Content-Type: application/octet-stream; name=\"{name}\"\r\n\
         Content-Disposition: {disposition}; filename=\"{name}\"\r\n\r\n{}",
        armor(
            message,
            &format!("This attachment could not be decrypted: {reason}")
        )
    )
}

fn any_attachment_part(att: &api::Attachment, data: &Decrypted) -> String {
    match data {
        Decrypted::Data(d) => attachment_part(att, d),
        Decrypted::Failed { message, reason } => failed_attachment_part(att, message, reason),
    }
}

/// Bridge's `buildPGPMIMEFallbackRFC822`.
fn encrypted_fallback(mut out: String, boundary: &str, message: &[u8]) -> Vec<u8> {
    out.push_str(&format!(
        "Content-Type: multipart/encrypted; boundary=\"{boundary}\"; protocol=\"application/pgp-encrypted\"\r\n\r\n\
         --{boundary}\r\n\
         Content-Type: application/pgp-encrypted\r\n\
         Content-Description: PGP/MIME version identification\r\n\r\n\
         Version: 1\r\n\
         --{boundary}\r\n\
         Content-Type: application/octet-stream; name=\"encrypted.asc\"\r\n\
         Content-Disposition: inline; filename=\"encrypted.asc\"\r\n\
         Content-Description: OpenPGP encrypted message\r\n\r\n"
    ));
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(message);
    bytes.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    bytes
}

/// `attachments` pairs each attachment with what decrypting it gave.
pub fn build_message(
    msg: &api::Message,
    body: &Decrypted,
    attachments: &[(&api::Attachment, Decrypted)],
) -> Vec<u8> {
    let mut out = top_header(msg);
    let text = match body {
        Decrypted::Data(body) => format!(
            "{}\r\n{}\r\n",
            text_part_header(&msg.mime_type, body),
            quoted_printable(body)
        ),
        Decrypted::Failed { message, reason } => format!(
            "Content-Type: {}\r\n\r\n{}",
            media_type(&msg.mime_type, "text/plain"),
            armor(
                message,
                &format!("This message could not be decrypted: {reason}")
            )
        ),
    };

    if !attachments.is_empty() {
        let (inline, other): (Vec<_>, Vec<_>) = attachments
            .iter()
            .partition(|(a, _)| a.disposition.eq_ignore_ascii_case("inline"));
        let mut parts = Vec::new();
        if inline.is_empty() {
            parts.push(text);
        } else {
            let mut related = vec![text];
            related.extend(inline.iter().map(|(a, d)| any_attachment_part(a, d)));
            parts.push(multipart(
                "related",
                &boundary(&msg.metadata.id, "related"),
                &related,
            ));
        }
        parts.extend(other.iter().map(|(a, d)| any_attachment_part(a, d)));
        out.push_str(&multipart(
            "mixed",
            &boundary(&msg.metadata.id, "mixed"),
            &parts,
        ));
        return out.into_bytes();
    }

    let body = match body {
        Decrypted::Data(body) => body,
        Decrypted::Failed { .. } => {
            if msg.mime_type.eq_ignore_ascii_case("multipart/mixed") {
                return encrypted_fallback(
                    out,
                    &boundary(&msg.metadata.id, "encrypted"),
                    msg.body.as_bytes(),
                );
            }
            out.push_str(&multipart(
                "mixed",
                &boundary(&msg.metadata.id, "mixed"),
                &[text],
            ));
            return out.into_bytes();
        }
    };

    if msg.mime_type.eq_ignore_ascii_case("multipart/mixed") {
        // A PGP/MIME message decrypts to a whole MIME entity: its own
        // content fields replace the outer ones (writeMultipartEncryptedRFC822).
        let (inner_header, inner_body) = split_header(body);
        let mut bytes = out.into_bytes();
        let present: Vec<String> = header_fields(&bytes).into_iter().map(|(n, _)| n).collect();
        for (name, raw) in header_fields(inner_header) {
            if is_content_field(&name) || !present.iter().any(|p| p.eq_ignore_ascii_case(&name)) {
                if name.eq_ignore_ascii_case("MIME-Version") {
                    continue;
                }
                bytes.extend_from_slice(raw.as_bytes());
                bytes.extend_from_slice(b"\r\n");
            }
        }
        bytes.extend_from_slice(b"\r\n");
        bytes.extend_from_slice(inner_body);
        return bytes;
    }

    out.push_str(&text);
    out.into_bytes()
}

pub fn boundary_of(header: &[u8]) -> Option<String> {
    let fields = header_fields(header);
    let (_, raw) = fields
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("Content-Type"))?;
    let value = raw.split_once(':')?.1.replace("\r\n", "");
    if !value
        .trim_start()
        .to_ascii_lowercase()
        .starts_with("multipart/")
    {
        return None;
    }
    value.split(';').skip(1).find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("boundary")
            .then(|| v.trim().trim_matches('"').to_owned())
    })
}

pub fn split_parts<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    let delimiter = format!("--{boundary}");
    let d = delimiter.as_bytes();
    let mut starts = Vec::new();
    let mut i = 0;
    while i + d.len() <= body.len() {
        let at_line_start = i == 0 || body[i - 1] == b'\n';
        if at_line_start && &body[i..i + d.len()] == d {
            starts.push(i);
            i += d.len();
        } else {
            i += 1;
        }
    }
    let mut parts = Vec::new();
    for w in starts.windows(2) {
        let (a, b) = (w[0], w[1]);
        if body[a + d.len()..].starts_with(b"--") {
            break;
        }
        let mut start = a + d.len();
        while start < b && body[start] != b'\n' {
            start += 1;
        }
        start = (start + 1).min(b);
        let mut end = b;
        if end > start && body[end - 1] == b'\n' {
            end -= 1;
        }
        if end > start && body[end - 1] == b'\r' {
            end -= 1;
        }
        parts.push(&body[start..end]);
    }
    parts
}

/// The entity (header and body) at a part path such as 1.2. A part of a
/// single-part message is its body, as IMAP defines.
pub fn find_part<'a>(entity: &'a [u8], path: &[u32]) -> Option<&'a [u8]> {
    let Some((&first, rest)) = path.split_first() else {
        return Some(entity);
    };
    let (header, body) = split_header(entity);
    match boundary_of(header) {
        Some(boundary) => {
            let parts = split_parts(body, &boundary);
            let part = *parts.get(usize::try_from(first).ok()?.checked_sub(1)?)?;
            find_part(part, rest)
        }
        None if first == 1 && rest.is_empty() => Some(entity),
        None => None,
    }
}

/// What clients learn about a message before downloading it: the header,
/// structure and size of the message exactly as Pont builds it. Saved per
/// message, so listing and downloading always agree.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Prepared {
    pub header: Vec<u8>,
    pub structure: Part,
    pub size: u64,
}

impl Prepared {
    pub fn of(message: &[u8]) -> Self {
        Self {
            header: split_header(message).0.to_vec(),
            structure: describe(message),
            size: message.len() as u64,
        }
    }
}

/// One MIME entity, for BODYSTRUCTURE.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Part {
    pub kind: String,
    pub subtype: String,
    pub params: Vec<(String, String)>,
    pub id: Option<String>,
    pub description: Option<String>,
    pub encoding: String,
    pub size: u32,
    pub lines: u32,
    pub disposition: Option<(String, Vec<(String, String)>)>,
    pub children: Vec<Part>,
}

fn field_value(header: &[u8], name: &str) -> Option<String> {
    header_fields(header)
        .into_iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .and_then(|(_, raw)| {
            raw.split_once(':')
                .map(|(_, v)| v.replace("\r\n", "").trim().to_owned())
        })
}

/// "value; a=b; c=\"d\"" into the value and its parameters.
fn split_params(value: &str) -> (String, Vec<(String, String)>) {
    let mut pieces = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for c in value.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                current.push(c);
            }
            ';' if !quoted => pieces.push(std::mem::take(&mut current)),
            _ => current.push(c),
        }
    }
    pieces.push(current);
    let head = pieces.remove(0).trim().to_owned();
    let params = pieces
        .into_iter()
        .filter_map(|p| {
            let (k, v) = p.split_once('=')?;
            let v = v.trim();
            let v = v
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .unwrap_or(v);
            Some((k.trim().to_ascii_lowercase(), v.to_owned()))
        })
        .collect();
    (head, params)
}

/// The structure of an entity, from its own header and body.
pub fn describe(entity: &[u8]) -> Part {
    let (header, body) = split_header(entity);
    let (media, params) = split_params(
        &field_value(header, "Content-Type")
            .unwrap_or_else(|| "text/plain; charset=us-ascii".into()),
    );
    let (kind, subtype) = media
        .split_once('/')
        .map(|(k, s)| (k.trim().to_ascii_lowercase(), s.trim().to_ascii_lowercase()))
        .unwrap_or(("text".into(), "plain".into()));
    let children = if kind == "multipart" {
        params
            .iter()
            .find(|(k, _)| k == "boundary")
            .map(|(_, b)| split_parts(body, b).into_iter().map(describe).collect())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let disposition = field_value(header, "Content-Disposition").map(|d| {
        let (value, params) = split_params(&d);
        (value.to_ascii_lowercase(), params)
    });
    Part {
        kind,
        subtype,
        params,
        id: field_value(header, "Content-ID"),
        description: field_value(header, "Content-Description"),
        encoding: field_value(header, "Content-Transfer-Encoding")
            .map_or_else(|| "7bit".into(), |e| e.to_ascii_lowercase()),
        size: u32::try_from(body.len()).unwrap_or(u32::MAX),
        lines: u32::try_from(body.iter().filter(|b| **b == b'\n').count()).unwrap_or(u32::MAX),
        disposition,
        children,
    }
}

fn nstring_opt(s: &Option<String>) -> NString<'static> {
    s.as_deref()
        .map_or(NString::NIL, |s| nstring(s.as_bytes().to_vec()))
}

fn param_list(params: &[(String, String)]) -> Vec<(IString<'static>, IString<'static>)> {
    params
        .iter()
        .map(|(k, v)| (istring(k.clone()), istring(v.clone())))
        .collect()
}

/// A message/rfc822 part is described as opaque data: its BODYSTRUCTURE
/// form needs the inner envelope, which Pont does not parse.
pub fn body_structure(part: &Part) -> BodyStructure<'static> {
    if part.kind == "multipart" && !part.children.is_empty() {
        let bodies: Vec<_> = part.children.iter().map(body_structure).collect();
        return BodyStructure::Multi {
            bodies: Vec1::try_from(bodies).expect("not empty"),
            subtype: istring(part.subtype.clone()),
            extension_data: Some(MultiPartExtensionData {
                parameter_list: param_list(&part.params),
                tail: None,
            }),
        };
    }
    let message = part.kind == "message" && part.subtype == "rfc822";
    let basic = BasicFields {
        parameter_list: param_list(&part.params),
        id: nstring_opt(&part.id),
        description: nstring_opt(&part.description),
        content_transfer_encoding: istring(part.encoding.clone()),
        size: part.size,
    };
    let specific = if part.kind == "text" {
        SpecificFields::Text {
            subtype: istring(part.subtype.clone()),
            number_of_lines: part.lines,
        }
    } else if message || part.kind == "multipart" {
        SpecificFields::Basic {
            r#type: istring("application"),
            subtype: istring("octet-stream"),
        }
    } else {
        SpecificFields::Basic {
            r#type: istring(part.kind.clone()),
            subtype: istring(part.subtype.clone()),
        }
    };
    BodyStructure::Single {
        body: Body { basic, specific },
        extension_data: Some(SinglePartExtensionData {
            md5: NString::NIL,
            tail: Some(Disposition {
                disposition: part
                    .disposition
                    .as_ref()
                    .map(|(d, p)| (istring(d.clone()), param_list(p))),
                tail: None,
            }),
        }),
    }
}

/// RFC 8970 recommends 200 characters and allows at most 256.
const PREVIEW_CHARS: usize = 200;

/// A plain-text preview of a decrypted body of the given MIME type.
pub fn preview(mime_type: &str, body: &[u8]) -> Option<String> {
    let mime_type = mime_type.to_ascii_lowercase();
    if mime_type.starts_with("multipart/") {
        return preview_of_entity(body);
    }
    Some(summarise(
        &String::from_utf8_lossy(body),
        mime_type == "text/html",
    ))
}

/// A plain-text preview of a whole message or MIME entity.
pub fn preview_of_entity(entity: &[u8]) -> Option<String> {
    let (html, text) = text_part(entity)?;
    Some(summarise(&String::from_utf8_lossy(&text), html))
}

/// The first text part that is not an attachment, preferring plain text,
/// decoded; and whether it is HTML.
fn text_part(entity: &[u8]) -> Option<(bool, Vec<u8>)> {
    let (header, body) = split_header(entity);
    let (media, params) =
        split_params(&field_value(header, "Content-Type").unwrap_or_else(|| "text/plain".into()));
    let media = media.to_ascii_lowercase();
    if media.starts_with("multipart/") {
        let boundary = &params.iter().find(|(k, _)| k == "boundary")?.1;
        let parts: Vec<_> = split_parts(body, boundary)
            .into_iter()
            .filter_map(text_part)
            .collect();
        return parts
            .iter()
            .find(|(html, _)| !html)
            .or(parts.first())
            .cloned();
    }
    let disposition = field_value(header, "Content-Disposition").unwrap_or_default();
    if !media.starts_with("text/") || disposition.to_ascii_lowercase().starts_with("attachment") {
        return None;
    }
    let encoding = field_value(header, "Content-Transfer-Encoding").unwrap_or_default();
    let data = match encoding.to_ascii_lowercase().as_str() {
        "base64" => {
            let clean: Vec<u8> = body
                .iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            base64::engine::general_purpose::STANDARD
                .decode(clean)
                .ok()?
        }
        "quoted-printable" => unquote_printable(body),
        _ => body.to_vec(),
    };
    Some((media == "text/html", data))
}

fn unquote_printable(data: &[u8]) -> Vec<u8> {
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
            if let Some(byte) = rest
                .get(..2)
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok())
            {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(data[i]);
        i += 1;
    }
    out
}

/// Readable text: HTML reduced to its words, quoted lines and the signature
/// dropped, whitespace collapsed, cut at a word near the limit.
fn summarise(text: &str, html: bool) -> String {
    let text = if html {
        html_text(text)
    } else {
        text.to_owned()
    };
    let mut words = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "--" {
            break;
        }
        if trimmed.starts_with('>') {
            continue;
        }
        for word in trimmed.split_whitespace() {
            if !words.is_empty() {
                words.push(' ');
            }
            words.push_str(word);
        }
        if words.chars().count() > PREVIEW_CHARS {
            break;
        }
    }
    if words.chars().count() <= PREVIEW_CHARS {
        return words;
    }
    // One less, so the ellipsis keeps it within the limit.
    let cut: String = words.chars().take(PREVIEW_CHARS - 1).collect();
    match cut.rfind(' ') {
        Some(at) if at > PREVIEW_CHARS / 2 => format!("{}…", &cut[..at]),
        _ => format!("{cut}…"),
    }
}

/// The text of an HTML body, without its head, styles and scripts.
fn html_text(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let mut out = String::new();
    let mut i = 0;
    while i < html.len() {
        let rest = &lower[i..];
        if let Some(skip) = ["head", "style", "script", "title"]
            .iter()
            .find(|t| rest.starts_with(&format!("<{t}")))
        {
            let end = format!("</{skip}>");
            i = rest.find(&end).map_or(html.len(), |e| i + e + end.len());
            continue;
        }
        if rest.starts_with('<') {
            let tag_end = rest.find('>').map_or(html.len(), |e| i + e + 1);
            let tag = &lower[i..tag_end];
            if ["<br", "</p", "</div", "</tr", "</li", "</h"]
                .iter()
                .any(|t| tag.starts_with(t))
            {
                out.push('\n');
            }
            i = tag_end;
            continue;
        }
        let next = rest.find('<').map_or(html.len(), |e| i + e);
        out.push_str(&html[i..next]);
        i = next;
    }
    decode_entities(&out)
}

fn decode_entities(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let Some(end) = rest.find(';').filter(|e| *e <= 10) else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let name = &rest[1..end];
        let decoded = match name {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "nbsp" => Some(' '),
            _ => name
                .strip_prefix("#x")
                .or_else(|| name.strip_prefix("#X"))
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| name.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn previews_read_like_the_message() {
        let html = "<html><head><title>T</title><style>p{}</style></head><body>\
            <p>Hello&nbsp;there,</p><p>the <b>meeting</b> is at 3 &amp; 4.</p></body></html>";
        assert_eq!(
            preview("text/html", html.as_bytes()).unwrap(),
            "Hello there, the meeting is at 3 & 4."
        );
        let plain = "Sounds good.\r\n\r\n> earlier words\r\n-- \r\nSignature";
        assert_eq!(
            preview("text/plain", plain.as_bytes()).unwrap(),
            "Sounds good."
        );
        let long = "word ".repeat(100);
        let p = preview("text/plain", long.as_bytes()).unwrap();
        assert!(p.chars().count() <= PREVIEW_CHARS && p.ends_with('…'));
        let mime = "Content-Type: multipart/alternative; boundary=\"b\"\r\n\r\n\
            --b\r\nContent-Type: text/html\r\n\r\n<p>html</p>\r\n\
            --b\r\nContent-Type: text/plain; charset=utf-8\r\n\
            Content-Transfer-Encoding: quoted-printable\r\n\r\ncaf=C3=A9 =\r\nau lait\r\n--b--\r\n";
        assert_eq!(preview_of_entity(mime.as_bytes()).unwrap(), "café au lait");
    }

    use super::*;
    use serde_json::json;

    fn meta() -> MessageMetadata {
        serde_json::from_value(json!({
            "ID": "abc==",
            "ConversationID": "conv1",
            "Subject": "Grüße",
            "Sender": {"Name": "Ann Example", "Address": "ann@example.com"},
            "ToList": [{"Name": "", "Address": "bob@example.com"}],
            "Time": 1_797_120_000,
            "Size": 2000,
            "NumAttachments": 1,
            "AttachmentsMetadata": [{"Name": "a.pdf", "Size": 900, "MIMEType": "application/pdf", "Disposition": "attachment"}],
        }))
        .unwrap()
    }

    #[test]
    fn header_from_list_entry() {
        let h = header_from_metadata(&meta());
        assert!(h.contains("Date: Sun, 13 Dec 2026 00:00:00 +0000\r\n"));
        assert!(h.contains("From: Ann Example <ann@example.com>\r\n"));
        assert!(h.contains("To: bob@example.com\r\n"));
        assert!(h.contains("Subject: =?UTF-8?B?R3LDvMOfZQ==?=\r\n"));
        assert!(h.contains("Message-ID: <abc==@pont.invalid>\r\n"));
        assert!(h.contains("References: <conv1@pont.invalid>\r\n"));
        assert!(h.contains("boundary=\"pont-abc==\""));
        assert!(h.ends_with("\r\n\r\n"));
    }

    #[test]
    fn quoted_printable_wraps_and_escapes() {
        let qp = quoted_printable("a=b \nx".as_bytes());
        assert_eq!(qp, "a=3Db=20\r\nx");
        let long = quoted_printable(&[b'x'; 100]);
        assert!(long.lines().all(|l| l.len() <= 76));
    }

    #[test]
    fn parts_are_found() {
        let msg = b"Content-Type: multipart/mixed; boundary=\"B\"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhello\r\n--B\r\nContent-Type: application/pdf\r\n\r\nPDF\r\n--B--\r\n";
        let p1 = find_part(msg, &[1]).unwrap();
        assert_eq!(split_header(p1).1, b"hello");
        let p2 = find_part(msg, &[2]).unwrap();
        assert_eq!(split_header(p2).1, b"PDF");
        assert!(find_part(msg, &[3]).is_none());
        let single = b"Subject: x\r\n\r\nbody";
        assert_eq!(find_part(single, &[1]).unwrap(), single);
    }

    #[test]
    fn filters_header_fields() {
        let h = b"From: a\r\nSubject: long\r\n continued\r\nTo: b\r\n\r\n";
        let only = filter_header(h, &["subject".into()], false);
        assert_eq!(only, b"Subject: long\r\n continued\r\n\r\n");
        let not = filter_header(h, &["subject".into()], true);
        assert_eq!(not, b"From: a\r\nTo: b\r\n\r\n");
    }

    #[test]
    fn simple_message_keeps_original_header() {
        let msg: api::Message = serde_json::from_value(json!({
            "ID": "m1",
            "Header": "From: a@example.com\r\nContent-Type: text/html\r\nMessage-Id: <x@y>\r\nReferences: <r@y>\r\n",
            "Body": "",
            "MIMEType": "text/plain",
        }))
        .unwrap();
        let built = build_message(&msg, &Decrypted::Data(b"hi there".to_vec()), &[]);
        let text = String::from_utf8(built).unwrap();
        assert!(text.contains("References: <r@y>\r\n"));
        assert!(!text.contains("text/html"));
        assert!(text.contains("Content-Type: text/plain; charset=utf-8\r\n"));
        assert!(text.ends_with("\r\n\r\nhi there\r\n"));
    }

    fn failed(reason: &str) -> Decrypted {
        Decrypted::Failed {
            message: b"\xc1\x0cpacket".to_vec(),
            reason: reason.into(),
        }
    }

    #[test]
    fn armor_round_trips_with_checksum() {
        let data: Vec<u8> = (0..=255).collect();
        let armored = armor(&data, "line one\r\nline two");
        assert!(armored.contains("Comment: line one  line two\r\n\r\n"));
        assert_eq!(dearmor(&armored).unwrap(), data);
        // RFC 4880's CRC-24 of the empty string is its initial value.
        assert_eq!(crc24(b""), 0xB7_04CE);
        assert_eq!(crc24(b"123456789"), 0x21_CF02);
    }

    #[test]
    fn undecryptable_pgp_mime_is_passed_through() {
        let msg: api::Message = serde_json::from_value(json!({
            "ID": "m1",
            "Header": "From: a@example.com\r\nContent-Type: multipart/encrypted\r\n",
            "Body": "-----BEGIN PGP MESSAGE-----\r\n\r\nwcBMA==\r\n-----END PGP MESSAGE-----\r\n",
            "MIMEType": "multipart/mixed",
        }))
        .unwrap();
        let text = String::from_utf8(build_message(&msg, &failed("no key"), &[])).unwrap();
        assert!(text.contains("Content-Type: multipart/encrypted; boundary="));
        assert!(text.contains("protocol=\"application/pgp-encrypted\""));
        assert!(text.contains("\r\n\r\nVersion: 1\r\n"));
        assert!(text.contains(&msg.body));
    }

    #[test]
    fn undecryptable_simple_message_keeps_the_armored_body() {
        let msg: api::Message = serde_json::from_value(json!({
            "ID": "m1", "Header": "From: a@example.com\r\n",
            "Body": "", "MIMEType": "text/plain",
        }))
        .unwrap();
        let text = String::from_utf8(build_message(&msg, &failed("no key"), &[])).unwrap();
        assert!(text.contains("Content-Type: multipart/mixed; boundary="));
        assert!(text.contains("Content-Type: text/plain\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n"));
        assert!(text.contains("Comment: This message could not be decrypted: no key\r\n"));
    }

    /// A value that, unescaped, would add a header field of its own.
    const FORGED: &str = "x\r\nInjected: yes\r\n\r\nbody";

    fn assert_no_forged_field(text: &str) {
        assert!(!text.contains("\nInjected:"), "{text}");
        assert!(!text.contains('\0'), "{text}");
    }

    #[test]
    fn line_breaks_in_metadata_stay_inside_their_field() {
        let meta: MessageMetadata = serde_json::from_value(json!({
            "ID": "m1",
            "Sender": {"Name": format!("Bank{FORGED}"), "Address": format!("a@b{FORGED}")},
            "ToList": [{"Name": "Bank\r\nInjected: yes", "Address": "c@d\0"}],
            "ExternalID": format!("id@x{FORGED}>"),
        }))
        .unwrap();
        let header = header_from_metadata(&meta);
        assert_no_forged_field(&header);
        assert!(
            header.contains("From: \"Bankx  Injected: yes    body\" <a@bx  Injected: yes    body>"),
            "{header}"
        );
        assert!(
            header.contains("Message-ID: <id@xx  Injected: yes    body>\r\n"),
            "{header}"
        );
    }

    #[test]
    fn line_breaks_in_attachment_metadata_stay_inside_their_field() {
        let msg: api::Message = serde_json::from_value(json!({
            "ID": "m1", "Header": "From: a@example.com\r\n",
            "Body": "", "MIMEType": format!("text/html{FORGED}"),
        }))
        .unwrap();
        let att: api::Attachment = serde_json::from_value(json!({
            "ID": "a1", "Name": format!("a.pdf{FORGED}"),
            "MIMEType": format!("application/pdf{FORGED}"),
            "Disposition": format!("inline{FORGED}"), "KeyPackets": "",
            "Headers": {
                "x-note": format!("hi{FORGED}"),
                "bad name\r\nInjected": "yes",
            },
        }))
        .unwrap();
        let data = Decrypted::Data(b"pdf".to_vec());
        let built = build_message(&msg, &Decrypted::Data(b"hi".to_vec()), &[(&att, data)]);
        let text = String::from_utf8(built).unwrap();
        assert_no_forged_field(&text);
        assert!(text.contains("Content-Type: application/octet-stream; name="));
        // An unknown disposition is an attachment, and a malformed name is dropped.
        assert!(text.contains("Content-Disposition: attachment; filename="));
        assert!(text.contains("x-note: hix  Injected: yes    body\r\n"));
        assert!(!text.contains("bad name"));
        let failed = build_message(&msg, &failed("no key"), &[(&att, failed("bad"))]);
        assert_no_forged_field(&String::from_utf8(failed).unwrap());
    }

    #[test]
    fn media_types_are_checked() {
        assert_eq!(media_type("image/png", "x/y"), "image/png");
        assert_eq!(
            media_type("text/plain; charset=utf-8", "x/y"),
            "text/plain; charset=utf-8"
        );
        assert_eq!(
            media_type("", "application/octet-stream"),
            "application/octet-stream"
        );
        assert_eq!(
            media_type("png", "application/octet-stream"),
            "application/octet-stream"
        );
        assert_eq!(media_type("a b/c", "x/y"), "x/y");
    }

    #[test]
    fn building_twice_gives_identical_bytes() {
        let msg = |id: &str, mime: &str| -> api::Message {
            serde_json::from_value(json!({
                "ID": id, "Header": "From: a@example.com\r\n",
                "Body": "-----BEGIN PGP MESSAGE-----\r\n\r\nwcBMA==\r\n-----END PGP MESSAGE-----\r\n",
                "MIMEType": mime,
            }))
            .unwrap()
        };
        let att = |disposition: &str| -> api::Attachment {
            serde_json::from_value(json!({
                "ID": "a1", "Name": "a.pdf", "MIMEType": "application/pdf",
                "Disposition": disposition, "KeyPackets": "",
            }))
            .unwrap()
        };
        let (inline, file) = (att("inline"), att("attachment"));
        let with_parts = || {
            build_message(
                &msg("m1", "text/html"),
                &Decrypted::Data(b"<p>hi</p>".to_vec()),
                &[
                    (&inline, Decrypted::Data(b"x".to_vec())),
                    (&file, Decrypted::Data(b"y".to_vec())),
                ],
            )
        };
        assert_eq!(with_parts(), with_parts());
        let fallback = || build_message(&msg("m1", "multipart/mixed"), &failed("no key"), &[]);
        assert_eq!(fallback(), fallback());
        // Each message gets its own boundaries.
        assert_ne!(boundary("m1", "mixed"), boundary("m2", "mixed"));
        assert_ne!(boundary("m1", "mixed"), boundary("m1", "related"));
    }

    #[test]
    fn undecryptable_attachment_becomes_pgp_file() {
        let msg: api::Message = serde_json::from_value(json!({
            "ID": "m1", "Header": "From: a@example.com\r\n",
            "Body": "", "MIMEType": "text/plain",
        }))
        .unwrap();
        let att: api::Attachment = serde_json::from_value(json!({
            "ID": "a1", "Name": "a.pdf", "MIMEType": "application/pdf",
            "Disposition": "attachment", "KeyPackets": "",
        }))
        .unwrap();
        let text = String::from_utf8(build_message(
            &msg,
            &Decrypted::Data(b"hi".to_vec()),
            &[(&att, failed("bad"))],
        ))
        .unwrap();
        assert!(text.contains("name=\"a.pdf.pgp\""));
        assert!(text.contains("Comment: This attachment could not be decrypted: bad\r\n"));
    }
}
