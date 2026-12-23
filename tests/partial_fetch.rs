//! A client that fetches a message in pieces gets the same bytes as one
//! fetch of the whole message, even when Pont rebuilds it between pieces.

mod common;

use common::{Client, Fake, entry};
use pont::api;
use pont::mime::{Decrypted, build_message};
use serde_json::json;
use std::sync::Arc;

/// A message with an inline image and an attachment, so both nested
/// multiparts are built.
fn build() -> Vec<u8> {
    let msg: api::Message = serde_json::from_value(json!({
        "ID": "m1",
        "Header": "From: a@example.com\r\nSubject: pieces\r\n",
        "Body": "",
        "MIMEType": "text/html",
    }))
    .unwrap();
    let inline: api::Attachment = serde_json::from_value(json!({
        "ID": "a1", "Name": "logo.png", "MIMEType": "image/png",
        "Disposition": "inline", "KeyPackets": "",
        "Headers": {"content-id": "<logo>"},
    }))
    .unwrap();
    let file: api::Attachment = serde_json::from_value(json!({
        "ID": "a2", "Name": "notes.txt", "MIMEType": "text/plain",
        "Disposition": "attachment", "KeyPackets": "",
    }))
    .unwrap();
    let text = "<p>".to_owned() + &"Some words. ".repeat(200) + "</p>";
    build_message(
        &msg,
        &Decrypted::Data(text.into_bytes()),
        &[
            (
                &inline,
                Decrypted::Data((0..=255).cycle().take(3000).collect()),
            ),
            (&file, Decrypted::Data(b"line\r\n".repeat(300))),
        ],
    )
}

#[tokio::test]
async fn pieces_across_rebuilds_match_the_whole_message() {
    let store = common::new_store();
    store
        .lock()
        .unwrap()
        .upsert_message(&entry("m1", &["0", "5"], 0))
        .unwrap();
    let fake = Arc::new(Fake::new());
    *fake.build.lock().unwrap() = Some(build);
    let addr = common::start(store, fake).await;
    let mut c = Client::connect(addr).await;
    assert!(
        c.command("l", "LOGIN u p")
            .await
            .last()
            .unwrap()
            .starts_with("l OK")
    );
    assert!(
        c.command("s", "SELECT INBOX")
            .await
            .last()
            .unwrap()
            .starts_with("s OK")
    );

    let whole = c.literal("w", "UID FETCH 1 BODY.PEEK[]").await;
    assert!(whole.len() > 4096, "the message should need several pieces");
    let mut pieces = Vec::new();
    let mut n = 0;
    loop {
        let start = pieces.len();
        let piece = c
            .literal(
                &format!("p{n}"),
                &format!("UID FETCH 1 BODY.PEEK[]<{start}.1000>"),
            )
            .await;
        let done = piece.len() < 1000;
        pieces.extend(piece);
        n += 1;
        if done {
            break;
        }
    }
    assert_eq!(pieces, whole);
}
