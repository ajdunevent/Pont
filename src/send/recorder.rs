//! Bridge's send recorder (internal/services/sendrecorder): a message sent
//! once is not sent again within 30 minutes, which guards against a client
//! retrying after a timeout; and the copy the client then saves in Sent is
//! matched to the message Proton already saved.

use base64::Engine;
use mail_parser::{MessageParser, MimeHeaders};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::sync::watch;

pub const EXPIRY: Duration = Duration::from_secs(30 * 60);
/// How long a duplicate waits for the first copy's outcome.
pub const WAIT: Duration = Duration::from_secs(90);

/// gluon's `rfc822.GetMessageHash`: the subject, the bare addresses, and
/// each leaf part's type parameters (except the boundary), disposition and
/// decoded body, with carriage returns removed and whitespace trimmed.
pub fn message_hash(raw: &[u8]) -> String {
    let mut h = Sha256::new();
    if let Some(m) = MessageParser::default().parse(raw) {
        h.update(m.subject().unwrap_or_default());
        for list in [m.from(), m.to(), m.cc(), m.reply_to()] {
            for a in list.iter().flat_map(|a| a.iter()) {
                h.update(a.address().unwrap_or_default());
            }
        }
        if let Some(t) = m.in_reply_to().as_text() {
            h.update(t);
        }
        for part in &m.parts {
            if part.is_multipart() {
                continue;
            }
            if let Some(ct) = part.content_type() {
                h.update(ct.ctype());
                h.update(ct.subtype().unwrap_or_default());
                let mut params: Vec<(String, String)> = ct
                    .attributes()
                    .unwrap_or_default()
                    .iter()
                    .filter(|a| !a.name.eq_ignore_ascii_case("boundary"))
                    .map(|a| (a.name.to_ascii_lowercase(), a.value.to_string()))
                    .collect();
                params.sort();
                for (k, v) in params {
                    h.update(k);
                    h.update(v);
                }
            }
            if let Some(d) = part.content_disposition() {
                h.update(d.ctype());
            }
            let body: Vec<u8> = part
                .contents()
                .iter()
                .copied()
                .filter(|b| *b != b'\r')
                .collect();
            h.update(body.trim_ascii());
        }
    } else {
        h.update(raw);
    }
    base64::engine::general_purpose::STANDARD.encode(h.finalize())
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Outcome {
    Pending,
    Sent(String),
    Failed,
}

struct Entry {
    to: Vec<String>,
    expires: Instant,
    outcome: watch::Sender<Outcome>,
}

#[derive(Default)]
pub struct Recorder {
    entries: Mutex<HashMap<String, Vec<Entry>>>,
}

fn same_recipients(a: &[String], b: &[String]) -> bool {
    let mut a: Vec<String> = a.iter().map(|s| s.to_ascii_lowercase()).collect();
    let mut b: Vec<String> = b.iter().map(|s| s.to_ascii_lowercase()).collect();
    a.sort();
    b.sort();
    a == b
}

/// What `begin` decided.
pub enum Begin {
    /// Send it; report the outcome with this handle.
    Send(Pending),
    /// The same message went to the same recipients already.
    AlreadySent,
    /// The first copy is still being sent; the client should try again.
    StillSending,
}

pub struct Pending {
    outcome: watch::Sender<Outcome>,
}

impl Pending {
    pub fn sent(self, message_id: &str) {
        self.outcome
            .send_replace(Outcome::Sent(message_id.to_owned()));
    }

    pub fn failed(self) {
        self.outcome.send_replace(Outcome::Failed);
    }
}

impl Drop for Pending {
    /// A send abandoned without an outcome counts as failed, so a retry
    /// goes ahead.
    fn drop(&mut self) {
        self.outcome.send_if_modified(|o| {
            if *o == Outcome::Pending {
                *o = Outcome::Failed;
                true
            } else {
                false
            }
        });
    }
}

impl Recorder {
    fn find(&self, hash: &str, to: &[String]) -> Option<watch::Receiver<Outcome>> {
        let mut entries = self.entries.lock().expect("recorder lock");
        let now = Instant::now();
        entries.retain(|_, list| {
            list.retain(|e| e.expires > now && *e.outcome.borrow() != Outcome::Failed);
            !list.is_empty()
        });
        entries
            .get(hash)?
            .iter()
            .find(|e| same_recipients(&e.to, to))
            .map(|e| e.outcome.subscribe())
    }

    /// Bridge's `TryInsertWait`: if the same message is being sent, waits
    /// for it; if it went, the new one is not sent.
    pub async fn begin(&self, hash: &str, to: &[String]) -> Begin {
        let deadline = Instant::now() + WAIT;
        loop {
            match self.find(hash, to) {
                None => {
                    let (tx, _) = watch::channel(Outcome::Pending);
                    self.entries
                        .lock()
                        .expect("recorder lock")
                        .entry(hash.to_owned())
                        .or_default()
                        .push(Entry {
                            to: to.to_vec(),
                            expires: Instant::now() + EXPIRY,
                            outcome: tx.clone(),
                        });
                    return Begin::Send(Pending { outcome: tx });
                }
                Some(mut rx) => {
                    let outcome = wait(&mut rx, deadline).await;
                    match outcome {
                        Some(Outcome::Sent(_)) => return Begin::AlreadySent,
                        // A failed first attempt: try to send this one.
                        Some(Outcome::Failed) => continue,
                        // Still pending at the deadline. Reporting it as sent
                        // would lose the message if the first copy then fails.
                        Some(Outcome::Pending) | None => return Begin::StillSending,
                    }
                }
            }
        }
    }

    /// Bridge's `HasEntryWait`: the Proton ID of a recent send of this
    /// message, waiting briefly if it is still being sent.
    pub async fn sent_id(&self, hash: &str, to: &[String]) -> Option<String> {
        let mut rx = self.find(hash, to)?;
        match wait(&mut rx, Instant::now() + WAIT).await {
            Some(Outcome::Sent(id)) => Some(id),
            _ => None,
        }
    }
}

async fn wait(rx: &mut watch::Receiver<Outcome>, deadline: Instant) -> Option<Outcome> {
    let done = rx.wait_for(|o| *o != Outcome::Pending);
    match tokio::time::timeout_at(deadline.into(), done).await {
        Ok(Ok(o)) => Some(o.clone()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(body: &str) -> Vec<u8> {
        format!(
            "From: a@x\r\nTo: B <b@x>\r\nSubject: s\r\nContent-Type: text/plain\r\n\r\n{body}\r\n"
        )
        .into_bytes()
    }

    #[test]
    fn hash_ignores_transport_details() {
        let crlf = msg("hello");
        let lf = String::from_utf8(crlf.clone())
            .unwrap()
            .replace("\r\n", "\n");
        assert_eq!(message_hash(&crlf), message_hash(lf.as_bytes()));
        assert_ne!(message_hash(&crlf), message_hash(&msg("bye")));
    }

    #[tokio::test]
    async fn second_send_is_skipped_until_the_first_fails() {
        let r = Recorder::default();
        let to = vec!["b@x".to_owned()];
        let Begin::Send(first) = r.begin("h", &to).await else {
            panic!()
        };
        first.sent("P1");
        assert!(matches!(r.begin("h", &to).await, Begin::AlreadySent));
        assert_eq!(r.sent_id("h", &to).await.as_deref(), Some("P1"));
        // Other recipients make it a different send.
        assert!(matches!(
            r.begin("h", &["c@x".to_owned()]).await,
            Begin::Send(_)
        ));

        let Begin::Send(failing) = r.begin("g", &to).await else {
            panic!()
        };
        failing.failed();
        assert!(matches!(r.begin("g", &to).await, Begin::Send(_)));
        assert_eq!(r.sent_id("g", &to).await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn duplicate_of_a_pending_send_is_retried_not_reported_sent() {
        let r = Recorder::default();
        let to = vec!["b@x".to_owned()];
        let Begin::Send(first) = r.begin("h", &to).await else {
            panic!()
        };
        assert!(matches!(r.begin("h", &to).await, Begin::StillSending));
        // If the first copy then fails, the client's retry goes out.
        first.failed();
        assert!(matches!(r.begin("h", &to).await, Begin::Send(_)));
    }
}
