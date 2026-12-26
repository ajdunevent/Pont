//! A stand-in for pontd with made-up answers, for working on the window
//! without a Proton account.
//!
//! - `FAKE_SIGNED_IN=1` starts with one account, `FAKE_ACCOUNTS=N` with N.
//! - `FAKE_USERNAME` is the first account's address.
//! - `FAKE_STATE` sets the first account's state (default "running").
//! - `FAKE_AUTOSTART=1` turns starting at login on.
//! - `FAKE_SAVE_FAILING=1` reports the sessions as unsaved.
//! - `FAKE_PROXIED=1` reports connections through a proxy.
//! - `FAKE_VERSION` is the version reported (default Pont's own); `none`
//!   reports none, as 0.1.0 does.
//!
//! Signing in asks for a two-factor code, then any code works; an address
//! starting with "hv" asks for human verification first.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use zbus::fdo;
use zbus::object_server::SignalEmitter;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

const DAEMON_PATH: &str = "/net/dunevent/Pont/Daemon";

fn account_path(number: u32) -> String {
    format!("/net/dunevent/Pont/Account/{number}")
}

fn value<'a>(v: impl Into<Value<'a>>) -> OwnedValue {
    v.into().try_into().unwrap()
}

struct Account {
    number: u32,
    username: String,
    paused: bool,
}

struct State {
    accounts: Vec<Account>,
    next: u32,
    /// The address of the sign-in in progress.
    signing_in: String,
    registered: BTreeSet<u32>,
    autostart: bool,
    routing: bool,
    ports: (u16, u16, bool),
}

#[derive(Clone)]
struct Fake(Arc<Mutex<State>>, zbus::Connection);

impl Fake {
    /// Registers each account's object, removes those gone, and signals.
    async fn announce(&self) {
        let server = self.1.object_server();
        let (add, remove) = {
            let mut s = self.0.lock().unwrap();
            let current: BTreeSet<u32> = s.accounts.iter().map(|a| a.number).collect();
            let add: Vec<u32> = current.difference(&s.registered).copied().collect();
            let remove: Vec<u32> = s.registered.difference(&current).copied().collect();
            s.registered = current;
            (add, remove)
        };
        for number in add {
            let _ = server
                .at(account_path(number), AccountFake(self.clone(), number))
                .await;
        }
        for number in remove {
            let _ = server.remove::<AccountFake, _>(account_path(number)).await;
        }
        let emitter = SignalEmitter::new(&self.1, DAEMON_PATH).unwrap();
        let _ = DaemonFake::accounts_changed(&emitter).await;
    }
}

struct DaemonFake(Fake);

#[zbus::interface(name = "net.dunevent.Pont.Daemon1")]
impl DaemonFake {
    async fn sign_in(&self, username: String, password: String) -> fdo::Result<(String, String)> {
        eprintln!("fake: SignIn {username}");
        if password == "wrong" {
            return Err(fdo::Error::Failed(
                "Incorrect login credentials. Please try again.".into(),
            ));
        }
        let verify = username.starts_with("hv");
        self.0.0.lock().unwrap().signing_in = username;
        if verify {
            return Ok((
                "verify".into(),
                "https://verify.proton.me/?methods=captcha&token=x".into(),
            ));
        }
        Ok(("two-factor".into(), String::new()))
    }
    async fn continue_sign_in(&self, input: String) -> fdo::Result<(String, String)> {
        eprintln!("fake: ContinueSignIn {input}");
        {
            let mut s = self.0.0.lock().unwrap();
            let username = s.signing_in.clone();
            if !s.accounts.iter().any(|a| a.username == username) {
                let number = s.next;
                s.next += 1;
                s.accounts.push(Account {
                    number,
                    username,
                    paused: false,
                });
            }
        }
        self.0.announce().await;
        Ok(("done".into(), String::new()))
    }
    fn cancel_sign_in(&self) {}
    fn accounts(&self) -> Vec<OwnedObjectPath> {
        self.0
            .0
            .lock()
            .unwrap()
            .accounts
            .iter()
            .map(|a| OwnedObjectPath::try_from(account_path(a.number)).unwrap())
            .collect()
    }
    fn get_problem(&self) -> String {
        String::new()
    }
    fn retry(&self) {}
    fn get_status(&self) -> (String, String) {
        let s = self.0.0.lock().unwrap();
        (
            "running".into(),
            format!(
                "IMAP on 127.0.0.1:{}, SMTP on 127.0.0.1:{}",
                s.ports.0, s.ports.1
            ),
        )
    }
    fn get_settings(&self) -> HashMap<String, OwnedValue> {
        let s = self.0.0.lock().unwrap();
        HashMap::from([
            ("Autostart".into(), value(s.autostart)),
            ("Host".into(), value("127.0.0.1")),
            ("ImapPort".into(), value(s.ports.0)),
            ("SmtpPort".into(), value(s.ports.1)),
            ("PortsAuto".into(), value(s.ports.2)),
            ("Security".into(), value("STARTTLS")),
            ("AlternativeRouting".into(), value(s.routing)),
            (
                "CertificateFingerprint".into(),
                value(if s.accounts.is_empty() {
                    ""
                } else {
                    "3F:A2:9C:01:7E:44:B8:D5:12:6A:F0:3C:88:91:2B:E7:5D:0F:A4:C6:39:72:1E:B0:8D:55:E2:47:9A:03:6C:F8"
                }),
            ),
        ])
    }
    async fn set_settings(&self, changes: HashMap<String, OwnedValue>) {
        {
            let mut s = self.0.0.lock().unwrap();
            for (k, v) in changes {
                match k.as_str() {
                    "Autostart" => s.autostart = bool::try_from(v).unwrap(),
                    "AlternativeRouting" => s.routing = bool::try_from(v).unwrap(),
                    _ => {}
                }
            }
        }
        let emitter = SignalEmitter::new(&self.0.1, DAEMON_PATH).unwrap();
        let _ = DaemonFake::settings_changed(&emitter).await;
    }
    async fn set_ports(&self, auto: bool, imap: u16, smtp: u16) {
        self.0.0.lock().unwrap().ports = if auto {
            (1143, 1025, true)
        } else {
            (imap, smtp, false)
        };
        let emitter = SignalEmitter::new(&self.0.1, DAEMON_PATH).unwrap();
        let _ = DaemonFake::settings_changed(&emitter).await;
    }
    fn quit(&self) {
        eprintln!("Quit called");
        std::process::exit(0);
    }
    fn get_version(&self) -> zbus::fdo::Result<String> {
        match std::env::var("FAKE_VERSION").as_deref() {
            Ok("none") => Err(zbus::fdo::Error::UnknownMethod("No such method".into())),
            Ok(v) => Ok(v.to_owned()),
            Err(_) => Ok(env!("CARGO_PKG_VERSION").to_owned()),
        }
    }
    fn replace_when_idle(&self) {
        eprintln!("ReplaceWhenIdle called");
        std::process::exit(0);
    }
    #[zbus(signal)]
    async fn accounts_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
    #[zbus(signal)]
    async fn settings_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
    #[zbus(signal)]
    async fn status_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
}

struct AccountFake(Fake, u32);

#[zbus::interface(name = "net.dunevent.Pont.Account1")]
impl AccountFake {
    fn get_details(&self) -> fdo::Result<HashMap<String, OwnedValue>> {
        let s = self.0.0.lock().unwrap();
        let first = s.accounts.first().map(|a| a.number);
        let a = s
            .accounts
            .iter()
            .find(|a| a.number == self.1)
            .ok_or_else(|| fdo::Error::UnknownObject("removed".into()))?;
        let state = if a.paused {
            "paused".to_owned()
        } else if first == Some(self.1) {
            std::env::var("FAKE_STATE").unwrap_or_else(|_| "running".into())
        } else {
            "running".to_owned()
        };
        Ok(HashMap::from([
            ("State".into(), value(state)),
            (
                "Detail".into(),
                value("contacting Proton: timed out. Trying again in 30 seconds."),
            ),
            ("Username".into(), value(a.username.clone())),
            ("Paused".into(), value(a.paused)),
            (
                "Proxied".into(),
                value(std::env::var("FAKE_PROXIED").is_ok()),
            ),
            (
                "SaveFailing".into(),
                value(std::env::var("FAKE_SAVE_FAILING").is_ok()),
            ),
        ]))
    }
    fn get_password(&self) -> String {
        format!("Xq3v9bTzLk0aWm2pRf7cYs{:02}", self.1)
    }
    async fn set_paused(&self, paused: bool) {
        if let Some(a) = self
            .0
            .0
            .lock()
            .unwrap()
            .accounts
            .iter_mut()
            .find(|a| a.number == self.1)
        {
            a.paused = paused;
        }
        let emitter = SignalEmitter::new(&self.0.1, account_path(self.1)).unwrap();
        let _ = AccountFake::changed(&emitter).await;
    }
    async fn sign_out(&self) {
        self.0
            .0
            .lock()
            .unwrap()
            .accounts
            .retain(|a| a.number != self.1);
        self.0.announce().await;
    }
    #[zbus(signal)]
    async fn changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> zbus::Result<()> {
    let count: u32 = match std::env::var("FAKE_ACCOUNTS") {
        Ok(n) => n.parse().unwrap_or(0),
        Err(_) => u32::from(std::env::var("FAKE_SIGNED_IN").is_ok()),
    };
    let first = std::env::var("FAKE_USERNAME").unwrap_or_else(|_| "aj@example.com".into());
    let others = ["work@example.com", "family@example.com", "club@example.com"];
    let accounts = (1..=count)
        .map(|number| Account {
            number,
            username: if number == 1 {
                first.clone()
            } else {
                others[(number as usize - 2) % others.len()].to_owned()
            },
            paused: false,
        })
        .collect();
    let connection = zbus::Connection::session().await?;
    let fake = Fake(
        Arc::new(Mutex::new(State {
            accounts,
            next: count + 1,
            signing_in: String::new(),
            registered: BTreeSet::new(),
            autostart: std::env::var("FAKE_AUTOSTART").is_ok(),
            routing: false,
            ports: (1143, 1025, true),
        })),
        connection.clone(),
    );
    connection
        .object_server()
        .at(DAEMON_PATH, DaemonFake(fake.clone()))
        .await?;
    fake.announce().await;
    connection.request_name("net.dunevent.Pont.Daemon").await?;
    std::future::pending::<()>().await;
    Ok(())
}
