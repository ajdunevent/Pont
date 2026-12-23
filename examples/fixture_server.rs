//! Serves made-up mail over Pont's IMAP server, without Proton, for trying
//! mail clients against it: `cargo run --example fixture_server [PORT]`.
//! SMTP listens on the next port and only prints what it receives.
//! User "user@example.com", password "secret", after STARTTLS with a
//! certificate made for each run.

use pont::api::{LABEL_TYPE_FOLDER, LABEL_TYPE_LABEL, Label};
use pont::imap::{self, Append, Backend, BoxFuture, Change, Front, OneAccount, Shared};
use pont::store::Store;
use serde_json::json;
use std::sync::{Arc, Mutex};

struct Fixture;

impl Backend for Fixture {
    fn body<'a>(&'a self, id: &'a str) -> BoxFuture<'a, anyhow::Result<Arc<Vec<u8>>>> {
        Box::pin(async move {
            if id == "m1" {
                let msg: pont::api::Message = serde_json::from_value(json!({
                    "ID": "m1",
                    "Header": "From: Proton <no-reply@proton.me>\r\nSubject: Message m1\r\nDate: Sun, 13 Dec 2026 00:00:00 +0000\r\nContent-Type: text/html; charset=utf-8\r\n",
                    "Body": "", "MIMEType": "text/html",
                }))?;
                let html = "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><style>body { margin: 0; } .x { color: #333; }</style></head>\n<body><table width=\"100%\"><tr><td style=\"padding: 10px\">Choose people you trust to help recover your data if you’re ever locked out.</td></tr></table></body></html>\n";
                return Ok(Arc::new(pont::mime::build_message(
                    &msg,
                    &pont::mime::Decrypted::Data(html.as_bytes().to_vec()),
                    &[],
                )));
            }
            let body = format!(
                "From: Ann <ann@example.com>\r\nSubject: Message {id}\r\nMessage-ID: <{id}@example.com>\r\n\
                 MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"B\"\r\n\r\n\
                 --B\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nBody of {id}.\r\n\
                 --B\r\nContent-Type: application/pdf; name=\"a.pdf\"\r\n\
                 Content-Disposition: attachment; filename=\"a.pdf\"\r\n\
                 Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--B--\r\n",
                // m4 is larger than one TLS write buffer (64 KiB).
                if id == "m4" {
                    "QUFB\r\n".repeat(40_000)
                } else {
                    "JVBERi0=".to_owned()
                }
            );
            Ok(Arc::new(body.into_bytes()))
        })
    }

    fn poll(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    fn refresh(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    /// Keeps nothing: the entry is enough for the store.
    fn append<'a>(
        &'a self,
        append: Append<'a>,
    ) -> BoxFuture<'a, anyhow::Result<serde_json::Value>> {
        Box::pin(async move {
            let id = format!("appended-{}", append.literal.len());
            Ok(json!({
                "ID": id,
                "LabelIDs": [append.label_id, "5"],
                "Subject": "Appended",
                "Sender": {"Name": "", "Address": "user@example.com"},
                "Time": 1_797_200_000,
                "Size": append.literal.len(),
                "Unread": u8::from(!append.seen),
            }))
        })
    }

    /// Accepts every change; the server records it in the store.
    fn apply(&self, change: Change) -> BoxFuture<'_, anyhow::Result<Option<Label>>> {
        Box::pin(async move {
            let made = |id: String, name: String, kind: u8| Label {
                path: name.clone(),
                id,
                name,
                kind,
                ..Default::default()
            };
            Ok(match change {
                Change::CreateLabel { name, kind, .. } => {
                    Some(made(format!("new-{name}"), name, kind))
                }
                Change::UpdateLabel { id, name, .. } => Some(made(id, name, LABEL_TYPE_LABEL)),
                _ => None,
            })
        })
    }
}

pub fn fixture_store() -> Store {
    let store = Store::in_memory().expect("store");
    store
        .upsert_label(&Label {
            id: "L1".into(),
            name: "Camping".into(),
            path: "Camping".into(),
            kind: LABEL_TYPE_LABEL,
            ..Default::default()
        })
        .expect("label");
    store
        .upsert_label(&Label {
            id: "F1".into(),
            name: "Receipts".into(),
            path: "Receipts".into(),
            kind: LABEL_TYPE_FOLDER,
            ..Default::default()
        })
        .expect("folder");
    let entries = [
        ("m1", vec!["0", "5"], 1, 0),
        ("m2", vec!["0", "5", "10", "L1"], 0, 1),
        ("m3", vec!["6", "5", "L1"], 0, 0),
        ("m4", vec!["F1", "5"], 1, 0),
    ];
    for (i, (id, labels, unread, attachments)) in entries.into_iter().enumerate() {
        store
            .upsert_message(&json!({
                "ID": id,
                "AddressID": "a1",
                "ConversationID": format!("c{}", i / 2),
                "LabelIDs": labels,
                "Subject": format!("Message {id}"),
                "Sender": {"Name": "Ann", "Address": "ann@example.com"},
                "ToList": [{"Name": "", "Address": "user@example.com"}],
                "Time": 1_797_120_000 + i64::try_from(i).unwrap() * 3600,
                "Size": 1200,
                "Unread": unread,
                "NumAttachments": attachments,
                "AttachmentsMetadata": if attachments > 0 {
                    json!([{"Name": "a.pdf", "Size": 5, "MIMEType": "application/pdf", "Disposition": "attachment"}])
                } else {
                    json!([])
                },
            }))
            .expect("message");
    }
    store
}

struct Print;

impl pont::smtp::Deliver for Print {
    fn deliver<'a>(
        &'a self,
        from: &'a str,
        to: &'a [String],
        data: &'a [u8],
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            eprintln!(
                "SMTP: {} bytes from {from} to {}",
                data.len(),
                to.join(", ")
            );
            Ok(())
        })
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let port: u16 = std::env::args().nth(1).map_or(Ok(11440), |p| p.parse())?;
    let (cert, key) = pont::tls::new_certificate()?;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    let smtp_listener = tokio::net::TcpListener::bind(("127.0.0.1", port + 1)).await?;
    eprintln!("Fixture IMAP on 127.0.0.1:{port}, SMTP on {}", port + 1);
    let users = || pont::identity::LoginNames::new(vec!["user@example.com".into()]);
    let smtp_config = Arc::new(pont::smtp::Config {
        accounts: Arc::new(pont::smtp::OneAccount {
            usernames: users(),
            password: "secret".into(),
            deliver: Arc::new(Print),
        }),
        tls: Some(pont::tls::server_config(&cert, &key)?),
    });
    tokio::spawn(pont::smtp::serve(smtp_listener, smtp_config));
    imap::serve(
        listener,
        Arc::new(Front {
            accounts: Arc::new(OneAccount {
                shared: Arc::new(Shared {
                    store: Arc::new(Mutex::new(fixture_store())),
                    backend: Arc::new(Fixture),
                }),
                usernames: users(),
                password: "secret".into(),
            }),
            tls: Some(pont::tls::server_config(&cert, &key)?),
        }),
    )
    .await
}
