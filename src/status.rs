//! pontd's one-line status in the desktop's list of background apps,
//! through the Background portal's SetStatus, and notifications for the
//! problems only the user can fix, through the Notification portal. Only a
//! Flatpak has an app identity the portals can attach these to, and that
//! a tapped notification can start.

use crate::daemon::{Daemon, State};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;
use zbus::zvariant::Value;

/// A new status waits this long before it is posted, so a brief state
/// does not flicker in the list.
const SETTLE: Duration = Duration::from_millis(500);

/// The status for the listeners and every account: problems first, then
/// "Connecting", then "Connected".
fn message(daemon: &Daemon) -> &'static str {
    if daemon.server_status().state == State::Retrying {
        return "Unable to reserve port(s)";
    }
    let accounts: Vec<_> = daemon
        .accounts()
        .into_iter()
        .filter(|a| a.status().state != State::Paused)
        .collect();
    if accounts.is_empty() {
        return "No active account";
    }
    let states: Vec<State> = accounts.iter().map(|a| a.status().state).collect();
    let any = |s: State| states.contains(&s);
    if any(State::SessionEnded) {
        "Signed out by Proton"
    } else if accounts.iter().any(|a| a.save_failing()) {
        "Unable to save session"
    } else if any(State::Retrying) {
        "Unable to connect"
    } else if any(State::Starting) || any(State::Listing) || any(State::Stopped) {
        "Connecting"
    } else {
        "Connected"
    }
}

/// A notification's title, body, and the window's action it opens, with
/// the account number the action takes, if any.
#[derive(Clone, PartialEq)]
struct Note {
    title: String,
    body: String,
    action: &'static str,
    target: Option<u32>,
}

const PORTS: &str = "ports";

fn signed_out_id(number: u32) -> String {
    format!("signed-out-{number}")
}

/// One per account Proton signed out of. The address stays out of the
/// text, which a lock screen may show; tapping opens that account's page.
fn signed_out(daemon: &Daemon) -> Vec<(String, Note)> {
    daemon
        .accounts()
        .into_iter()
        .filter(|a| a.status().state == State::SessionEnded && !a.saved().paused)
        .map(|a| {
            let note = Note {
                title: "An account was signed out by Proton".into(),
                body: "Sign in again in Pont to keep using your mail client.".into(),
                action: "app.show-account",
                target: Some(a.number()),
            };
            (signed_out_id(a.number()), note)
        })
        .collect()
}

fn ports(daemon: &Daemon) -> Option<Note> {
    let status = daemon.server_status();
    // Without an active account there is nothing to serve, and pontd quits
    // unless the window is open.
    if status.state != State::Retrying || !daemon.has_active() {
        return None;
    }
    let taken = daemon.taken_ports();
    let (title, body) = match taken.len() {
        0 => (
            "Unable to reserve ports".to_string(),
            format!("{}. Choose different ports in Pont.", status.detail),
        ),
        n => (
            format!("Unable to reserve port{}", if n > 1 { "s" } else { "" }),
            format!(
                "Free up {} or choose {} in Pont.",
                crate::daemon::ports_phrase(&taken, false),
                if n > 1 {
                    "different ports"
                } else {
                    "a different port"
                },
            ),
        ),
    };
    Some(Note {
        title,
        body,
        action: "app.show-main",
        target: None,
    })
}

async fn notify(connection: &zbus::Connection, id: &str, note: &Note) -> zbus::Result<()> {
    let mut notification = HashMap::from([
        ("title", Value::from(note.title.as_str())),
        ("body", Value::from(note.body.as_str())),
        ("default-action", Value::from(note.action)),
        ("priority", Value::from("high")),
    ]);
    if let Some(target) = note.target {
        notification.insert("default-action-target", Value::from(target));
    }
    portal_call(connection, "AddNotification", &(id, notification)).await
}

async fn withdraw(connection: &zbus::Connection, id: &str) -> zbus::Result<()> {
    portal_call(connection, "RemoveNotification", &(id,)).await
}

async fn portal_call<B>(connection: &zbus::Connection, method: &str, body: &B) -> zbus::Result<()>
where
    B: serde::Serialize + zbus::zvariant::DynamicType,
{
    connection
        .call_method(
            Some("org.freedesktop.portal.Desktop"),
            "/org/freedesktop/portal/desktop",
            Some("org.freedesktop.portal.Notification"),
            method,
            body,
        )
        .await
        .map(drop)
}

/// Takes over each notification a replaced pontd handed over, once this
/// pontd knows whether its problem remains: one still wanted counts as
/// posted, and one no longer wanted is withdrawn.
async fn settle_inherited(
    connection: &zbus::Connection,
    daemon: &Daemon,
    posted: &mut BTreeMap<String, Note>,
    wanted: &BTreeMap<String, Note>,
) {
    let inherited = daemon.notes.lock().expect("notes lock").inherited.clone();
    let mut left = Vec::new();
    for id in inherited {
        if !known(daemon, &id) {
            left.push(id);
        } else if let Some(note) = wanted.get(&id) {
            posted.insert(id, note.clone());
        } else if let Err(e) = withdraw(connection, &id).await {
            crate::log!("Withdrawing the {id} notification failed: {e}");
        }
    }
    daemon.notes.lock().expect("notes lock").inherited = left;
}

/// Whether the state behind a notification is known yet; an account that
/// cannot reach Proton has not yet found whether it is still signed in.
fn known(daemon: &Daemon, id: &str) -> bool {
    if id == PORTS {
        return daemon.server_status().state != State::Starting;
    }
    daemon
        .accounts()
        .into_iter()
        .find(|a| signed_out_id(a.number()) == id)
        // An account removed since is settled: its notification goes.
        .is_none_or(|a| !matches!(a.status().state, State::Starting | State::Retrying))
}

/// Posts each wanted notification that is new or changed, and withdraws
/// those whose problem is gone. A problem that starts while the window is
/// open is left to the window, which shows it; otherwise the pontd that a
/// tapped notification starts would post the same notification again.
async fn keep_notes(
    connection: &zbus::Connection,
    daemon: &Daemon,
    posted: &mut BTreeMap<String, Note>,
    wanted: BTreeMap<String, Note>,
) {
    for (id, note) in &wanted {
        if posted.get(id) == Some(note) || daemon.window_open() {
            continue;
        }
        if let Err(e) = notify(connection, id, note).await {
            crate::log!("Posting the {id} notification failed: {e}");
        }
    }
    for id in posted.keys() {
        if !wanted.contains_key(id)
            && let Err(e) = withdraw(connection, id).await
        {
            crate::log!("Withdrawing the {id} notification failed: {e}");
        }
    }
    *posted = wanted;
}

async fn set_status(connection: &zbus::Connection, text: &str) -> zbus::Result<()> {
    let options = HashMap::from([("message", Value::from(text))]);
    connection
        .call_method(
            Some("org.freedesktop.portal.Desktop"),
            "/org/freedesktop/portal/desktop",
            Some("org.freedesktop.portal.Background"),
            "SetStatus",
            &(options,),
        )
        .await
        .map(drop)
}

/// Posts the status whenever it changes, until pontd stops.
pub async fn post(daemon: Arc<Daemon>) {
    if !std::path::Path::new("/.flatpak-info").exists() {
        return;
    }
    let connection = match zbus::Connection::session().await {
        Ok(c) => c,
        Err(e) => {
            crate::log!("Not posting a background status: {e}");
            return;
        }
    };
    let mut accounts = daemon.watch_accounts();
    let mut server = daemon.watch_server();
    let mut posted = "";
    // Notifications outlast pontd; a problem still there is posted again,
    // except by a replacement, which settles those handed over to it.
    let inherited = daemon.notes.lock().expect("notes lock").inherited.clone();
    let mut ids = vec![PORTS.to_owned()];
    ids.extend(daemon.accounts().iter().map(|a| signed_out_id(a.number())));
    for id in ids.iter().filter(|id| !inherited.contains(id)) {
        let _ = withdraw(&connection, id).await;
    }
    let mut notes = BTreeMap::new();
    loop {
        // Subscribed before reading, so a change in between still wakes
        // the loop.
        let mut changes: Vec<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>> =
            Vec::new();
        for account in daemon.accounts() {
            let mut status = account.watch();
            let mut save_failing = account.watch_save_failing();
            changes.push(Box::pin(async move {
                let _ = status.changed().await;
            }));
            changes.push(Box::pin(async move {
                let _ = save_failing.changed().await;
            }));
        }
        if changes.is_empty() {
            changes.push(Box::pin(std::future::pending()));
        }
        let current = message(&daemon);
        if current != posted {
            if let Err(e) = set_status(&connection, current).await {
                crate::log!("Posting the background status failed: {e}");
            }
            posted = current;
        }
        let mut wanted: BTreeMap<String, Note> = signed_out(&daemon).into_iter().collect();
        if let Some(note) = ports(&daemon) {
            wanted.insert(PORTS.into(), note);
        }
        settle_inherited(&connection, &daemon, &mut notes, &wanted).await;
        let unsettled = daemon.notes.lock().expect("notes lock").inherited.clone();
        wanted.retain(|id, _| !unsettled.contains(id));
        keep_notes(&connection, &daemon, &mut notes, wanted).await;
        daemon.notes.lock().expect("notes lock").posted = notes.keys().cloned().collect();
        tokio::select! {
            r = accounts.changed() => if r.is_err() { return },
            r = server.changed() => if r.is_err() { return },
            _ = futures_util::future::select_all(changes) => {}
        }
        tokio::time::sleep(SETTLE).await;
    }
}
