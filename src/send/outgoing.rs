//! What Bridge's message parser (pkg/message/parser.go) extracts from a
//! message the client submits: addresses, the HTML and plain bodies, the
//! attachments and the references.

use crate::api::Recipient;
use anyhow::{Context, Result};
use mail_parser::{Address, HeaderValue, MessageParser, MimeHeaders};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    pub name: String,
    /// The media type with its parameters, without name and filename,
    /// which become the file name.
    pub mime_type: String,
    pub content_id: String,
    /// "inline" or "attachment", by Bridge's rule in `createAttachments`.
    pub disposition: String,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct Outgoing {
    pub subject: String,
    pub sender: Option<Recipient>,
    pub to: Vec<Recipient>,
    pub cc: Vec<Recipient>,
    pub bcc: Vec<Recipient>,
    /// HTML parts, preferred where alternatives exist; a plain part with
    /// no HTML alternative is included as it is.
    pub rich_body: String,
    /// Plain parts, preferred where alternatives exist, with HTML turned
    /// into text.
    pub plain_body: String,
    /// "text/html" if any body part is HTML, else "text/plain" (Bridge's
    /// `determineBodyMIMEType`).
    pub mime_type: String,
    /// The whole message, for PGP/MIME recipients.
    pub mime_body: Vec<u8>,
    pub attachments: Vec<Attachment>,
    /// Without angle brackets.
    pub external_id: String,
    pub in_reply_to: String,
    pub references: Vec<String>,
    pub x_forward: String,
}

fn recipients(address: Option<&Address<'_>>) -> Vec<Recipient> {
    address
        .map(|a| {
            a.iter()
                .filter_map(|addr| {
                    Some(Recipient {
                        name: addr.name().unwrap_or_default().to_owned(),
                        address: addr.address()?.to_owned(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn ids(value: &HeaderValue<'_>) -> Vec<String> {
    match value {
        HeaderValue::Text(t) => vec![t.to_string()],
        HeaderValue::TextList(l) => l.iter().map(ToString::to_string).collect(),
        _ => Vec::new(),
    }
}

fn strip(id: &str) -> String {
    id.trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .to_owned()
}

pub fn parse(raw: &[u8]) -> Result<Outgoing> {
    let message = MessageParser::default()
        .parse(raw)
        .context("the message could not be parsed")?;

    let html_parts: Vec<_> = message.html_bodies().collect();
    let is_html = html_parts.iter().any(|p| p.is_content_type("text", "html"));
    // mail-parser's `body_html` wraps plain parts in HTML; Bridge's rich
    // body keeps a plain part's text unchanged, so the parts are read raw.
    let rich_body = html_parts
        .iter()
        .filter_map(|p| p.text_contents())
        .collect::<Vec<_>>()
        .concat();
    let plain_body = (0..message.text_body_count())
        .filter_map(|i| message.body_text(i))
        .collect::<Vec<_>>()
        .concat();

    let mut attachments = Vec::new();
    for part in message.attachments() {
        let content_type = part.content_type();
        let mut mime_type = content_type.map_or_else(
            || "application/octet-stream".to_owned(),
            |ct| match ct.subtype() {
                Some(sub) => format!("{}/{}", ct.ctype(), sub),
                None => ct.ctype().to_owned(),
            },
        );
        for attr in content_type
            .and_then(|ct| ct.attributes())
            .unwrap_or_default()
        {
            let name = attr.name.to_ascii_lowercase();
            if name != "name" && name != "filename" {
                mime_type.push_str(&format!("; {}=\"{}\"", attr.name, attr.value));
            }
        }
        let content_id = part.content_id().map(strip).unwrap_or_default();
        let declared = part
            .content_disposition()
            .map(|d| d.ctype().to_ascii_lowercase())
            .unwrap_or_default();
        // Proton needs a content ID for inline parts; without one an
        // inline part becomes an attachment, and parts with neither
        // disposition follow the content ID.
        let disposition = match declared.as_str() {
            "inline" if !content_id.is_empty() => "inline",
            "attachment" | "inline" => "attachment",
            _ if !content_id.is_empty() => "inline",
            _ => "attachment",
        };
        attachments.push(Attachment {
            name: part.attachment_name().unwrap_or("attachment").to_owned(),
            mime_type,
            content_id,
            disposition: disposition.to_owned(),
            data: part.contents().to_vec(),
        });
    }

    let first = |a: Option<&Address<'_>>| recipients(a).into_iter().next();
    Ok(Outgoing {
        subject: message.subject().unwrap_or_default().to_owned(),
        sender: first(message.from()),
        to: recipients(message.to()),
        cc: recipients(message.cc()),
        bcc: recipients(message.bcc()),
        mime_type: if is_html { "text/html" } else { "text/plain" }.to_owned(),
        rich_body,
        plain_body,
        mime_body: raw.to_vec(),
        attachments,
        external_id: message.message_id().map(strip).unwrap_or_default(),
        in_reply_to: ids(message.in_reply_to())
            .first()
            .map(|s| strip(s))
            .unwrap_or_default(),
        references: ids(message.references()).iter().map(|s| strip(s)).collect(),
        x_forward: message
            .header("X-Forwarded-Message-Id")
            .and_then(HeaderValue::as_text)
            .map(strip)
            .unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MESSAGE: &str = "From: Ann <ann@example.com>\r\n\
To: Bob <bob@example.com>, carol@example.com\r\n\
Cc: dan@example.com\r\n\
Subject: Hello\r\n\
Message-ID: <abc@example.com>\r\n\
In-Reply-To: <parent@example.com>\r\n\
References: <root@example.com> <parent@example.com>\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"M\"\r\n\
\r\n\
--M\r\n\
Content-Type: multipart/alternative; boundary=\"A\"\r\n\
\r\n\
--A\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
Hi Bob\r\n\
--A\r\n\
Content-Type: text/html; charset=utf-8\r\n\
\r\n\
<p>Hi <b>Bob</b></p>\r\n\
--A--\r\n\
--M\r\n\
Content-Type: application/pdf; name=\"a.pdf\"\r\n\
Content-Disposition: attachment; filename=\"a.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
JVBERi0=\r\n\
--M\r\n\
Content-Type: image/png\r\n\
Content-ID: <img1@example.com>\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
iVBORw==\r\n\
--M--\r\n";

    #[test]
    fn reads_what_bridge_reads() {
        let m = parse(MESSAGE.as_bytes()).unwrap();
        assert_eq!(m.subject, "Hello");
        assert_eq!(m.sender.unwrap().address, "ann@example.com");
        assert_eq!(m.to.len(), 2);
        assert_eq!(m.to[0].name, "Bob");
        assert_eq!(m.cc[0].address, "dan@example.com");
        assert_eq!(m.mime_type, "text/html");
        assert!(m.rich_body.contains("<b>Bob</b>"));
        assert!(m.plain_body.contains("Hi Bob"));
        assert_eq!(m.external_id, "abc@example.com");
        assert_eq!(m.in_reply_to, "parent@example.com");
        assert_eq!(m.references, vec!["root@example.com", "parent@example.com"]);
        assert_eq!(m.attachments.len(), 2);
        let pdf = &m.attachments[0];
        assert_eq!(
            (
                pdf.name.as_str(),
                pdf.mime_type.as_str(),
                pdf.disposition.as_str()
            ),
            ("a.pdf", "application/pdf", "attachment")
        );
        assert_eq!(pdf.data, b"%PDF-");
        let img = &m.attachments[1];
        assert_eq!(
            (img.content_id.as_str(), img.disposition.as_str()),
            ("img1@example.com", "inline")
        );
    }

    #[test]
    fn plain_only() {
        let m =
            parse(b"From: a@example.com\r\nTo: b@example.com\r\nSubject: x\r\n\r\nJust text\r\n")
                .unwrap();
        assert_eq!(m.mime_type, "text/plain");
        assert!(m.plain_body.contains("Just text"));
        assert!(m.attachments.is_empty());
    }
}

#[cfg(test)]
mod plain_tests {
    use super::*;

    #[test]
    fn plain_text_is_not_wrapped_in_html() {
        let m = parse(b"From: a@example.com\r\nTo: b@example.com\r\nSubject: x\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nLine one\r\nLine <two>\r\n").unwrap();
        assert_eq!(m.mime_type, "text/plain");
        assert!(!m.rich_body.contains("<html"), "{}", m.rich_body);
        assert!(m.rich_body.contains("Line <two>"), "{}", m.rich_body);
    }
}
