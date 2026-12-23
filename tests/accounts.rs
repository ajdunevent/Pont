//! With several accounts on one port, the login decides which account a
//! connection sees.

mod common;

use common::{Client, Fake, entry};
use pont::identity::LoginNames;
use pont::imap::{self, Accounts, Front, OneAccount, Shared};
use std::sync::Arc;

/// Accounts tried in turn; one that is off refuses with a reason.
struct Several {
    on: Vec<OneAccount>,
    off: (String, String),
}

impl Accounts for Several {
    fn log_in(&self, user: &str, password: &[u8]) -> Result<Option<Arc<Shared>>, &'static str> {
        if user == self.off.0 && password == self.off.1.as_bytes() {
            return Err("This account is turned off in Pont.");
        }
        for account in &self.on {
            if let Some(shared) = account.log_in(user, password)? {
                return Ok(Some(shared));
            }
        }
        Ok(None)
    }
}

fn account(name: &str, password: &str, messages: &[&str]) -> OneAccount {
    let store = common::new_store();
    for id in messages {
        store
            .lock()
            .unwrap()
            .upsert_message(&entry(id, &["0", "5"], 0))
            .unwrap();
    }
    OneAccount {
        shared: Arc::new(Shared {
            store,
            backend: Arc::new(Fake::new()),
        }),
        usernames: LoginNames::new(vec![name.into()]),
        password: password.into(),
    }
}

async fn start() -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let front = Arc::new(Front {
        accounts: Arc::new(Several {
            on: vec![
                account("one@x", "p1", &["a"]),
                account("two@x", "p2", &["b", "c", "d"]),
            ],
            off: ("three@x".into(), "p3".into()),
        }),
        tls: None,
    });
    tokio::spawn(imap::serve(listener, front));
    addr
}

async fn inbox_size(addr: std::net::SocketAddr, login: &str) -> String {
    let mut c = Client::connect(addr).await;
    let reply = c.command("l", &format!("LOGIN {login}")).await;
    assert!(reply.last().unwrap().starts_with("l OK"), "{reply:?}");
    c.command("s", "EXAMINE INBOX")
        .await
        .into_iter()
        .find(|l| l.ends_with("EXISTS"))
        .unwrap()
}

#[tokio::test]
async fn each_login_sees_its_own_mail() {
    let addr = start().await;
    assert_eq!(inbox_size(addr, "one@x p1").await, "* 1 EXISTS");
    assert_eq!(inbox_size(addr, "TWO@x p2").await, "* 3 EXISTS");
}

#[tokio::test]
async fn a_password_opens_only_its_own_account() {
    let addr = start().await;
    let mut c = Client::connect(addr).await;
    let reply = c.command("l", "LOGIN one@x p2").await;
    assert!(
        reply.last().unwrap().starts_with("l NO Wrong name"),
        "{reply:?}"
    );
}

#[tokio::test]
async fn an_account_that_is_off_says_why() {
    let addr = start().await;
    let mut c = Client::connect(addr).await;
    let reply = c.command("l", "LOGIN three@x p3").await;
    assert_eq!(
        reply.last().unwrap(),
        "l NO [UNAVAILABLE] This account is turned off in Pont."
    );
    // The connection stays usable for another login.
    let reply = c.command("m", "LOGIN one@x p1").await;
    assert!(reply.last().unwrap().starts_with("m OK"), "{reply:?}");
}
