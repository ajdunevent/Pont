//! pontd's D-Bus interface, which the window uses.
//!
//! `net.dunevent.Pont.Daemon1` at `/net/dunevent/Pont/Daemon` signs in and
//! holds the settings. Each account is an object implementing
//! `net.dunevent.Pont.Account1` at `/net/dunevent/Pont/Account/<number>`,
//! its number being the one in pontd's logs.
//!
//! The daemon's bus name is a child of the app ID because GtkApplication
//! owns the app ID itself, and Flatpak lets an app own names under its ID.

use crate::daemon::{Account, Daemon, Next};
use anyhow::Result;
use futures_util::StreamExt;
use std::collections::HashMap;
use std::sync::Arc;
use zbus::fdo;
use zbus::object_server::SignalEmitter;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

pub const BUS_NAME: &str = "net.dunevent.Pont.Daemon";
pub const DAEMON_PATH: &str = "/net/dunevent/Pont/Daemon";
const ACCOUNT_PREFIX: &str = "/net/dunevent/Pont/Account/";

pub fn account_path(number: u32) -> String {
    format!("{ACCOUNT_PREFIX}{number}")
}

/// The account number in an account object's path.
pub fn account_number(path: &str) -> Option<u32> {
    path.strip_prefix(ACCOUNT_PREFIX)?.parse().ok()
}

#[derive(Debug)]
pub struct AlreadyRunning;

impl std::fmt::Display for AlreadyRunning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("pontd is already running")
    }
}

impl std::error::Error for AlreadyRunning {}

fn failed(e: anyhow::Error) -> fdo::Error {
    fdo::Error::Failed(format!("{e:#}"))
}

fn value<'a>(v: impl Into<Value<'a>>) -> OwnedValue {
    v.into()
        .try_into()
        .expect("a value without file descriptors")
}

/// (step, detail): step is "start-again" (detail: why), "verify" (detail:
/// the page to open), "two-factor", "mailbox-password" or "done".
fn step(next: Next) -> (String, String) {
    match next {
        Next::StartAgain(why) => ("start-again".into(), why),
        Next::Verify(url) => ("verify".into(), url),
        Next::TwoFactor => ("two-factor".into(), String::new()),
        Next::MailboxPassword => ("mailbox-password".into(), String::new()),
        Next::Done => ("done".into(), String::new()),
    }
}

/// Interface methods run on zbus's executor; Proton calls and the
/// servers need tokio's.
async fn on_tokio<T: Send + 'static>(
    handle: &tokio::runtime::Handle,
    future: impl std::future::Future<Output = Result<T>> + Send + 'static,
) -> fdo::Result<T> {
    handle
        .spawn(future)
        .await
        .map_err(|e| fdo::Error::Failed(e.to_string()))?
        .map_err(failed)
}

struct DaemonInterface(Arc<Daemon>, tokio::runtime::Handle);

#[zbus::interface(name = "net.dunevent.Pont.Daemon1")]
impl DaemonInterface {
    /// Starts a sign-in. Returns the next step; errors carry a message to
    /// show.
    async fn sign_in(&self, username: String, password: String) -> fdo::Result<(String, String)> {
        let daemon = self.0.clone();
        on_tokio(&self.1, async move {
            daemon.sign_in(&username, &password).await
        })
        .await
        .map(step)
    }

    /// Answers the step `SignIn` or the last `ContinueSignIn` returned:
    /// the two-factor code, the mailbox password, or anything after human
    /// verification.
    async fn continue_sign_in(&self, input: String) -> fdo::Result<(String, String)> {
        let daemon = self.0.clone();
        on_tokio(
            &self.1,
            async move { daemon.continue_sign_in(&input).await },
        )
        .await
        .map(step)
    }

    /// Why the saved session could not be loaded; empty when it was, or
    /// when there is none.
    fn get_problem(&self) -> String {
        self.0.problem().unwrap_or_default()
    }

    /// Tries loading the saved session again after a problem.
    async fn retry(&self) -> fdo::Result<()> {
        let daemon = self.0.clone();
        on_tokio(&self.1, async move {
            let _ = daemon.try_resume().await;
            Ok(())
        })
        .await
    }

    async fn cancel_sign_in(&self) {
        self.0.cancel_sign_in().await;
    }

    /// In the order the accounts were added.
    fn accounts(&self) -> Vec<OwnedObjectPath> {
        self.0
            .accounts()
            .iter()
            .map(|a| OwnedObjectPath::try_from(account_path(a.number())).expect("a valid path"))
            .collect()
    }

    /// The listeners' state (running, or retrying when a port is taken)
    /// and a detail.
    fn get_status(&self) -> (String, String) {
        let status = self.0.server_status();
        (status.state.as_str().into(), status.detail)
    }

    /// Autostart (b), Host (s), ImapPort (q), SmtpPort (q), PortsAuto (b),
    /// Security (s), CertificateFingerprint (s, empty without an account),
    /// AlternativeRouting (b), SeparatePorts (b).
    fn get_settings(&self) -> HashMap<String, OwnedValue> {
        let s = self.0.settings();
        let (imap, smtp) = s.ports().unwrap_or((s.imap_port, s.smtp_port));
        HashMap::from([
            ("Autostart".into(), value(s.autostart)),
            ("Host".into(), value("127.0.0.1")),
            ("ImapPort".into(), value(imap)),
            ("SmtpPort".into(), value(smtp)),
            ("PortsAuto".into(), value(s.ports_auto)),
            ("AlternativeRouting".into(), value(s.alternative_routing)),
            ("SeparatePorts".into(), value(s.separate_ports)),
            (
                "CertificateFingerprint".into(),
                value(self.0.certificate_fingerprint().unwrap_or_default()),
            ),
            ("Security".into(), value("STARTTLS")),
        ])
    }

    /// Takes Autostart, AlternativeRouting and SeparatePorts; absent keys
    /// keep their value.
    async fn set_settings(&self, changes: HashMap<String, OwnedValue>) -> fdo::Result<()> {
        for (key, v) in changes {
            match key.as_str() {
                "Autostart" => {
                    let on = bool::try_from(v)
                        .map_err(|_| fdo::Error::InvalidArgs(format!("{key} must be a boolean")))?;
                    self.0.set_autostart(on).map_err(failed)?;
                }
                "AlternativeRouting" => {
                    let on = bool::try_from(v)
                        .map_err(|_| fdo::Error::InvalidArgs(format!("{key} must be a boolean")))?;
                    self.0.set_alternative_routing(on).map_err(failed)?;
                }
                "SeparatePorts" => {
                    let on = bool::try_from(v)
                        .map_err(|_| fdo::Error::InvalidArgs(format!("{key} must be a boolean")))?;
                    self.0.set_separate_ports(on).map_err(failed)?;
                }
                _ => return Err(fdo::Error::InvalidArgs(format!("unknown setting {key}"))),
            }
        }
        Ok(())
    }

    /// `auto` chooses free ports itself and ignores the numbers.
    async fn set_ports(&self, auto: bool, imap: u16, smtp: u16) -> fdo::Result<()> {
        let daemon = self.0.clone();
        on_tokio(
            &self.1,
            async move { daemon.set_ports(auto, imap, smtp).await },
        )
        .await
    }

    /// Stops pontd; mail clients lose their connection.
    fn quit(&self) {
        self.0.quit.notify_one();
    }

    /// pontd's own version, so a window from a newer version can replace it.
    fn get_version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    /// Hands over to the installed version once no mail app is sending or
    /// syncing. The window calls this on finding pontd from an older version.
    fn replace_when_idle(&self) {
        // zbus runs this outside tokio, where spawning a task would panic.
        let _tokio = self.1.enter();
        crate::update::replace_when_idle(self.0.clone());
    }

    #[zbus(signal)]
    async fn accounts_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn settings_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn status_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
}

struct AccountInterface(Arc<Daemon>, tokio::runtime::Handle, u32);

impl AccountInterface {
    fn account(&self) -> fdo::Result<Arc<Account>> {
        self.0
            .account(self.2)
            .ok_or_else(|| fdo::Error::UnknownObject("removed".into()))
    }
}

#[zbus::interface(name = "net.dunevent.Pont.Account1")]
impl AccountInterface {
    /// State (s: starting, listing, running, retrying, session-ended,
    /// paused, stopped), Detail (s), Username (s), Paused (b), Proxied (b),
    /// SaveFailing (b).
    fn get_details(&self) -> fdo::Result<HashMap<String, OwnedValue>> {
        let account = self.account()?;
        let status = account.status();
        let saved = account.saved();
        Ok(HashMap::from([
            ("State".into(), value(status.state.as_str())),
            ("Detail".into(), value(status.detail)),
            ("Username".into(), value(saved.username)),
            ("Paused".into(), value(saved.paused)),
            (
                "Proxied".into(),
                value(crate::routing::ROUTER.proxy().is_some()),
            ),
            ("SaveFailing".into(), value(account.save_failing())),
        ]))
    }

    /// The password mail clients log in with. A method rather than a
    /// detail, so it is not sent with every change.
    fn get_password(&self) -> fdo::Result<String> {
        Ok(self.account()?.saved().imap_password)
    }

    /// Keeps the account signed in without serving it or contacting
    /// Proton.
    async fn set_paused(&self, paused: bool) -> fdo::Result<()> {
        let daemon = self.0.clone();
        let number = self.2;
        on_tokio(
            &self.1,
            async move { daemon.set_paused(number, paused).await },
        )
        .await
    }

    async fn sign_out(&self) -> fdo::Result<()> {
        let daemon = self.0.clone();
        let number = self.2;
        on_tokio(&self.1, async move { daemon.sign_out(number).await }).await
    }

    #[zbus(signal)]
    async fn changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
}

/// Claims the bus name and serves the interface. Fails with
/// `AlreadyRunning` if another pontd has the name, unless `replace` and that
/// pontd allows replacement, as every version since 0.1.1 does.
pub async fn serve(daemon: Arc<Daemon>, replace: bool) -> Result<zbus::Connection> {
    let handle = tokio::runtime::Handle::current();
    let connection = zbus::connection::Builder::session()?
        .serve_at(DAEMON_PATH, DaemonInterface(daemon.clone(), handle))?
        .build()
        .await?;
    let bus = fdo::DBusProxy::new(&connection).await?;
    // Subscribed before claiming, so a replacement cannot slip in between.
    let lost = bus.receive_name_lost_with_args(&[(0, BUS_NAME)]).await?;
    let mut flags = fdo::RequestNameFlags::DoNotQueue | fdo::RequestNameFlags::AllowReplacement;
    if replace {
        flags |= fdo::RequestNameFlags::ReplaceExisting;
    }
    let reply = connection.request_name_with_flags(BUS_NAME, flags).await;
    match reply {
        Ok(fdo::RequestNameReply::PrimaryOwner) => {}
        Ok(_) | Err(zbus::Error::NameTaken) => return Err(AlreadyRunning.into()),
        Err(e) => return Err(e.into()),
    }
    tokio::spawn(quit_when_replaced(daemon.clone(), lost));
    tokio::spawn(follow(daemon.clone(), connection.clone()));
    // Known before serve returns, so pontd's notifications can tell
    // whether the window already shows a problem.
    // Subscribing before asking avoids missing a change in between.
    let owners = bus
        .receive_name_owner_changed_with_args(&[(0, WINDOW_NAME)])
        .await?;
    let name = zbus::names::BusName::try_from(WINDOW_NAME).expect("a valid name");
    daemon.set_window_open(bus.name_has_owner(name).await.unwrap_or(true));
    tokio::spawn(stop_when_unneeded(daemon, owners));
    Ok(connection)
}

/// A newer pontd took the bus name; this one shuts down so it can start.
async fn quit_when_replaced(daemon: Arc<Daemon>, mut lost: fdo::NameLostStream) {
    if lost.next().await.is_some() {
        crate::log!("A newer pontd took over; quitting.");
        daemon.quit.notify_one();
    }
}

/// The window's bus name, owned while it runs.
const WINDOW_NAME: &str = "net.dunevent.Pont";

/// Quits pontd once no account is active and no window is open. pontd
/// watches the window rather than being told by it, so a crashed window
/// or an autostart with nothing to serve does not leave it running. While
/// accounts have stores but the keyring fails, it stays for them to load.
async fn stop_when_unneeded(daemon: Arc<Daemon>, mut owners: fdo::NameOwnerChangedStream) {
    // Started at login, pontd has no window; deciding before the accounts
    // are loaded would see none active and quit at once.
    daemon.resumed.notified().await;
    let mut accounts = daemon.watch_accounts();
    loop {
        if !daemon.window_open() && !daemon.has_active() && !daemon.awaiting_keyring() {
            daemon.quit.notify_one();
            return;
        }
        tokio::select! {
            changed = owners.next() => {
                let Some(changed) = changed else { return };
                if let Ok(args) = changed.args() {
                    daemon.set_window_open(args.new_owner().is_some());
                }
            }
            r = accounts.changed() => {
                if r.is_err() {
                    return;
                }
            }
        }
    }
}

/// Keeps the account objects and the signals in step with the daemon.
async fn follow(daemon: Arc<Daemon>, connection: zbus::Connection) {
    let server = connection.object_server();
    let daemon_emitter = SignalEmitter::new(&connection, DAEMON_PATH).expect("a valid path");
    let mut accounts = daemon.watch_accounts();
    let mut settings = daemon.watch_settings();
    let mut listening = daemon.watch_server();
    let mut routing = crate::routing::ROUTER.watch();
    // The task signalling each registered account object's changes.
    let mut registered: std::collections::BTreeMap<u32, tokio::task::JoinHandle<()>> =
        Default::default();
    accounts.mark_changed();
    loop {
        tokio::select! {
            r = accounts.changed() => {
                if r.is_err() {
                    return;
                }
                let current = daemon.accounts();
                let gone: Vec<u32> = registered
                    .keys()
                    .copied()
                    .filter(|n| !current.iter().any(|a| a.number() == *n))
                    .collect();
                for number in gone {
                    if let Some(task) = registered.remove(&number) {
                        task.abort();
                    }
                    let _ = server.remove::<AccountInterface, _>(account_path(number)).await;
                }
                for account in &current {
                    let number = account.number();
                    // A re-signed-in account is a new Account; follow it.
                    if let Some(task) = registered.remove(&number) {
                        task.abort();
                    } else {
                        let interface = AccountInterface(
                            daemon.clone(),
                            tokio::runtime::Handle::current(),
                            number,
                        );
                        let _ = server.at(account_path(number), interface).await;
                    }
                    let task = tokio::spawn(signal_changes(account.clone(), connection.clone()));
                    registered.insert(number, task);
                }
                let _ = DaemonInterface::accounts_changed(&daemon_emitter).await;
                for number in registered.keys() {
                    emit_changed(&connection, *number).await;
                }
            }
            r = settings.changed() => {
                if r.is_err() {
                    return;
                }
                let _ = DaemonInterface::settings_changed(&daemon_emitter).await;
            }
            r = listening.changed() => {
                if r.is_err() {
                    return;
                }
                let _ = DaemonInterface::status_changed(&daemon_emitter).await;
            }
            r = routing.changed() => {
                if r.is_err() {
                    return;
                }
                for number in registered.keys() {
                    emit_changed(&connection, *number).await;
                }
            }
        }
    }
}

async fn emit_changed(connection: &zbus::Connection, number: u32) {
    if let Ok(emitter) = SignalEmitter::new(connection, account_path(number)) {
        let _ = AccountInterface::changed(&emitter).await;
    }
}

/// Signals an account's object whenever its state or saving changes.
async fn signal_changes(account: Arc<Account>, connection: zbus::Connection) {
    let mut status = account.watch();
    let mut save_failing = account.watch_save_failing();
    loop {
        tokio::select! {
            r = status.changed() => if r.is_err() { return },
            r = save_failing.changed() => if r.is_err() { return },
        }
        emit_changed(&connection, account.number()).await;
    }
}

/// The client side, for the window.
#[zbus::proxy(
    interface = "net.dunevent.Pont.Daemon1",
    default_service = "net.dunevent.Pont.Daemon",
    default_path = "/net/dunevent/Pont/Daemon"
)]
pub trait DaemonClient {
    fn sign_in(&self, username: &str, password: &str) -> zbus::Result<(String, String)>;
    fn continue_sign_in(&self, input: &str) -> zbus::Result<(String, String)>;
    fn cancel_sign_in(&self) -> zbus::Result<()>;
    fn get_problem(&self) -> zbus::Result<String>;
    fn retry(&self) -> zbus::Result<()>;
    fn accounts(&self) -> zbus::Result<Vec<OwnedObjectPath>>;
    fn get_status(&self) -> zbus::Result<(String, String)>;
    fn get_settings(&self) -> zbus::Result<HashMap<String, OwnedValue>>;
    fn set_settings(&self, changes: HashMap<&str, Value<'_>>) -> zbus::Result<()>;
    fn set_ports(&self, auto: bool, imap: u16, smtp: u16) -> zbus::Result<()>;
    fn quit(&self) -> zbus::Result<()>;
    /// Missing before 0.1.1.
    fn get_version(&self) -> zbus::Result<String>;
    /// Missing before 0.1.1.
    fn replace_when_idle(&self) -> zbus::Result<()>;
    #[zbus(signal)]
    fn accounts_changed(&self) -> zbus::Result<()>;
    #[zbus(signal)]
    fn settings_changed(&self) -> zbus::Result<()>;
    #[zbus(signal)]
    fn status_changed(&self) -> zbus::Result<()>;
}

#[zbus::proxy(
    interface = "net.dunevent.Pont.Account1",
    default_service = "net.dunevent.Pont.Daemon"
)]
pub trait AccountClient {
    fn get_details(&self) -> zbus::Result<HashMap<String, OwnedValue>>;
    fn get_password(&self) -> zbus::Result<String>;
    fn set_paused(&self, paused: bool) -> zbus::Result<()>;
    fn sign_out(&self) -> zbus::Result<()>;
    #[zbus(signal)]
    fn changed(&self) -> zbus::Result<()>;
}
