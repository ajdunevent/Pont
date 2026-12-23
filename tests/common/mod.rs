//! A backend that records changes instead of calling Proton, and a plain
//! line-based IMAP client.

#![allow(dead_code)]

use pont::api::Label;
use pont::imap::{self, Append, Backend, BoxFuture, Change, Front, OneAccount, Shared};
use pont::store::Store;
use pont::sync::SharedStore;
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

/// Builds a message body.
pub type Build = fn() -> Vec<u8>;

pub struct Fake {
    pub applied: Mutex<Vec<Change>>,
    /// Changes with this index or later fail.
    pub fail_from: Mutex<Option<usize>>,
    pub refreshes: AtomicUsize,
    next_label: AtomicUsize,
    /// (label, literal, seen) per APPEND.
    pub appended: Mutex<Vec<(String, Vec<u8>, bool)>>,
    /// Builds a message body, afresh on every fetch.
    pub build: Mutex<Option<Build>>,
}

impl Fake {
    pub fn new() -> Self {
        Self {
            applied: Mutex::new(Vec::new()),
            fail_from: Mutex::new(None),
            refreshes: AtomicUsize::new(0),
            next_label: AtomicUsize::new(1),
            appended: Mutex::new(Vec::new()),
            build: Mutex::new(None),
        }
    }

    pub fn applied(&self) -> Vec<Change> {
        self.applied.lock().unwrap().clone()
    }
}

impl Backend for Fake {
    fn body<'a>(&'a self, _id: &'a str) -> BoxFuture<'a, anyhow::Result<Arc<Vec<u8>>>> {
        let build = *self.build.lock().unwrap();
        Box::pin(async move {
            match build {
                Some(build) => Ok(Arc::new(build())),
                None => anyhow::bail!("no bodies here"),
            }
        })
    }
    fn poll(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
    fn refresh(&self) -> BoxFuture<'_, ()> {
        self.refreshes.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {})
    }
    fn append<'a>(
        &'a self,
        append: Append<'a>,
    ) -> BoxFuture<'a, anyhow::Result<serde_json::Value>> {
        Box::pin(async move {
            let mut appended = self.appended.lock().unwrap();
            appended.push((
                append.label_id.to_owned(),
                append.literal.to_vec(),
                append.seen,
            ));
            let id = format!("appended{}", appended.len());
            Ok(json!({
                "ID": id,
                "LabelIDs": [append.label_id, "5"],
                "Subject": "appended",
                "Time": 1,
                "Unread": u8::from(!append.seen),
            }))
        })
    }

    fn apply(&self, change: Change) -> BoxFuture<'_, anyhow::Result<Option<Label>>> {
        Box::pin(async move {
            let mut applied = self.applied.lock().unwrap();
            if self
                .fail_from
                .lock()
                .unwrap()
                .is_some_and(|n| applied.len() >= n)
            {
                anyhow::bail!("Proton refused it");
            }
            applied.push(change.clone());
            Ok(match change {
                Change::CreateLabel {
                    name,
                    kind,
                    parent_id,
                } => {
                    let n = self.next_label.fetch_add(1, Ordering::SeqCst);
                    let path = match parent_id {
                        Some(p) => format!("{p}-path/{name}"),
                        None => name.clone(),
                    };
                    Some(Label {
                        id: format!("new{n}"),
                        name,
                        path,
                        kind,
                        ..Default::default()
                    })
                }
                Change::UpdateLabel { id, name, .. } => Some(Label {
                    id,
                    name: name.clone(),
                    path: name,
                    kind: 1,
                    ..Default::default()
                }),
                _ => None,
            })
        })
    }
}

pub fn entry(id: &str, labels: &[&str], unread: u8) -> serde_json::Value {
    json!({"ID": id, "LabelIDs": labels, "Subject": id, "Time": 1, "Unread": unread})
}

pub async fn start(store: SharedStore, fake: Arc<Fake>) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let front = Arc::new(Front {
        accounts: Arc::new(OneAccount {
            shared: Arc::new(Shared {
                store,
                backend: fake,
            }),
            usernames: pont::identity::LoginNames::new(vec!["u".into()]),
            password: "p".into(),
        }),
        tls: None,
    });
    tokio::spawn(imap::serve(listener, front));
    addr
}

pub fn new_store() -> SharedStore {
    Arc::new(Mutex::new(Store::in_memory().unwrap()))
}

pub struct Client {
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
}

impl Client {
    pub async fn connect(addr: std::net::SocketAddr) -> Self {
        let (r, w) = TcpStream::connect(addr).await.unwrap().into_split();
        let mut c = Client {
            reader: BufReader::new(r),
            writer: w,
        };
        assert!(c.line().await.starts_with("* OK"));
        c
    }

    pub async fn line(&mut self) -> String {
        let mut line = String::new();
        let read = tokio::time::timeout(Duration::from_secs(5), self.reader.read_line(&mut line))
            .await
            .expect("a reply in time")
            .expect("a line");
        assert!(read > 0, "the server closed the connection");
        line.trim_end().to_owned()
    }

    pub async fn send(&mut self, text: &str) {
        self.writer
            .write_all(format!("{text}\r\n").as_bytes())
            .await
            .unwrap();
    }

    /// The first literal in the reply to `text`, byte for byte.
    pub async fn literal(&mut self, tag: &str, text: &str) -> Vec<u8> {
        use tokio::io::AsyncReadExt;
        self.send(&format!("{tag} {text}")).await;
        let mut data = None;
        loop {
            let line = self.line().await;
            if data.is_none()
                && let Some(size) = line
                    .strip_suffix('}')
                    .and_then(|l| l.rsplit_once('{'))
                    .and_then(|(_, n)| n.parse::<usize>().ok())
            {
                let mut buf = vec![0; size];
                self.reader.read_exact(&mut buf).await.unwrap();
                data = Some(buf);
                continue;
            }
            if line.starts_with(&format!("{tag} ")) {
                assert!(line.starts_with(&format!("{tag} OK")), "{line}");
                return data.expect("a literal");
            }
        }
    }

    /// Lines up to and including the tagged reply.
    pub async fn command(&mut self, tag: &str, text: &str) -> Vec<String> {
        self.send(&format!("{tag} {text}")).await;
        let mut lines = Vec::new();
        loop {
            let line = self.line().await;
            let done = line.starts_with(&format!("{tag} "));
            lines.push(line);
            if done {
                return lines;
            }
        }
    }
}
