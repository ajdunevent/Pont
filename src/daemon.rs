use crate::account;
use crate::api::{self, Client, Cookies, Tokens};
use crate::identity::Identity;
use crate::imap::{self, Append, Backend, BoxFuture, Change, Shared};
use crate::keys;
use crate::login::{SignIn, Step};
use crate::mime::{self, Decrypted};
use crate::secrets::{self, Saved};
use crate::send::{self, Outbox};
use crate::settings::{self, Settings};
use crate::smtp::{self, Deliver};
use crate::store;
use crate::store::Store;
use crate::sync::{self, Poller, SharedStore};
use crate::tls;
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;

const POLL_FLOOR: Duration = Duration::from_secs(30);

/// Built messages kept briefly, so a client fetching one message in
/// several pieces does not download it from Proton for each piece. A
/// message is dropped two minutes after its last use, so decrypted mail
/// does not stay in memory after the client is done with it.
const BODY_CACHE_ENTRIES: usize = 4;
const BODY_CACHE_LIFETIME: Duration = Duration::from_secs(120);

pub fn state_dir() -> PathBuf {
    std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("pont")
}

/// Each account's store: its message list and the messages kept from it.
pub fn store_path(number: u32) -> PathBuf {
    state_dir().join(format!("store-{number}.sqlite"))
}

/// Whether any account has a store, which outlasts a keyring that cannot be
/// read yet. A store is made when an account starts and goes with it.
pub fn has_stores() -> bool {
    std::fs::read_dir(state_dir()).is_ok_and(|entries| {
        entries.flatten().any(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.starts_with("store-") && name.ends_with(".sqlite")
        })
    })
}

#[derive(Default)]
struct Cached {
    /// Message ID, last use, the built message; least recently used first.
    entries: VecDeque<(String, tokio::time::Instant, Arc<Vec<u8>>)>,
    /// Whether a task is waiting to drop entries as they expire.
    timer: bool,
}

#[derive(Default)]
struct BodyCache(Arc<Mutex<Cached>>);

impl BodyCache {
    fn get(&self, id: &str) -> Option<Arc<Vec<u8>>> {
        let mut cached = self.0.lock().expect("cache lock");
        let at = cached.entries.iter().position(|(i, _, _)| i == id)?;
        let (id, _, built) = cached.entries.remove(at)?;
        cached
            .entries
            .push_back((id, tokio::time::Instant::now(), built.clone()));
        Some(built)
    }

    fn put(&self, id: &str, built: Arc<Vec<u8>>) {
        let mut cached = self.0.lock().expect("cache lock");
        cached.entries.retain(|(i, _, _)| i != id);
        if cached.entries.len() >= BODY_CACHE_ENTRIES {
            cached.entries.pop_front();
        }
        cached
            .entries
            .push_back((id.to_owned(), tokio::time::Instant::now(), built));
        if !cached.timer {
            cached.timer = true;
            tokio::spawn(expire(Arc::downgrade(&self.0)));
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.0.lock().unwrap().entries.len()
    }
}

/// Drops each entry when it expires, and ends when none is left or the
/// account stops serving.
async fn expire(cache: std::sync::Weak<Mutex<Cached>>) {
    loop {
        let wake = {
            let Some(cache) = cache.upgrade() else { return };
            let mut cached = cache.lock().expect("cache lock");
            let now = tokio::time::Instant::now();
            cached
                .entries
                .retain(|(_, used, _)| now < *used + BODY_CACHE_LIFETIME);
            match cached.entries.front() {
                Some((_, used, _)) => *used + BODY_CACHE_LIFETIME,
                None => {
                    cached.timer = false;
                    return;
                }
            }
        };
        tokio::time::sleep_until(wake).await;
    }
}

struct Proton {
    client: Arc<Client>,
    identity: Arc<Identity>,
    poller: Arc<Poller>,
    cache: BodyCache,
    outbox: Arc<Outbox>,
    store: SharedStore,
}

impl Proton {
    async fn add(&self, append: Append<'_>) -> Result<serde_json::Value> {
        let id = match self.outbox.sent_copy(append.literal).await {
            Some(id) => id,
            None if append.label_id == store::LABEL_DRAFTS => {
                self.outbox.save_draft(append.literal).await?
            }
            None => {
                let mut labels = vec![append.label_id.to_owned()];
                if append.flagged {
                    labels.push(store::LABEL_STARRED.to_owned());
                }
                let flags = send::import_flags(append.label_id, append.literal, append.answered);
                self.outbox
                    .import(append.literal, labels, !append.seen, flags)
                    .await?
            }
        };
        self.client
            .metadata_for(std::slice::from_ref(&id))
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("Proton did not list the new message {id}"))
    }
}

struct Submit(Arc<Outbox>);

impl Deliver for Submit {
    fn deliver<'a>(
        &'a self,
        from: &'a str,
        to: &'a [String],
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(self.0.send(from, to, data))
    }
}

impl Proton {
    /// Proton's message, from the store when kept, else downloaded.
    async fn raw_message(&self, id: &str) -> Result<(String, bool)> {
        if let Some(kept) = self.store.lock().expect("store lock").kept_message(id)? {
            return Ok((kept, true));
        }
        Ok((self.client.message_raw(id).await?, false))
    }

    /// The header, structure and size, built with placeholder bytes in
    /// place of each attachment: base64 makes the length the same.
    async fn prepare(&self, id: &str) -> Result<Arc<mime::Prepared>> {
        if let Some(p) = self.store.lock().expect("store lock").prepared(id)? {
            return Ok(Arc::new(p));
        }
        let (raw, _) = self.raw_message(id).await?;
        let keys = self.identity.keys();
        let owned_id = id.to_owned();
        let text = raw.clone();
        let prepared = off_thread(move || -> Result<mime::Prepared> {
            let message: api::Message = serde_json::from_str(&text)?;
            let body = decrypt_body(&*keys, &owned_id, &message);
            let attachments: Vec<_> = message
                .attachments
                .iter()
                .map(|a| {
                    let size = usize::try_from(a.size).unwrap_or(0);
                    (a, Decrypted::Data(vec![0; size]))
                })
                .collect();
            Ok(mime::Prepared::of(&mime::build_message(
                &message,
                &body,
                &attachments,
            )))
        })
        .await?;
        self.store
            .lock()
            .expect("store lock")
            .save_prepared(id, &prepared, &raw)?;
        Ok(Arc::new(prepared))
    }

    /// From the kept copy, decrypted each time and never stored. A lazy
    /// preview of a message not yet downloaded is None, so a client asking
    /// for a whole mailbox does not download every message.
    async fn preview_text(&self, id: &str, lazy: bool) -> Result<Option<String>> {
        let raw = if lazy {
            let kept = self.store.lock().expect("store lock").kept_message(id)?;
            let Some(kept) = kept else { return Ok(None) };
            kept
        } else {
            self.raw_message(id).await?.0
        };
        let keys = self.identity.keys();
        let owned_id = id.to_owned();
        off_thread(move || -> Result<Option<String>> {
            let message: api::Message = serde_json::from_str(&raw)?;
            Ok(match decrypt_body(&*keys, &owned_id, &message) {
                Decrypted::Data(body) => mime::preview(&message.mime_type, &body),
                Decrypted::Failed { .. } => None,
            })
        })
        .await
    }

    async fn build(&self, id: &str) -> Result<Arc<Vec<u8>>> {
        if let Some(built) = self.cache.get(id) {
            return Ok(built);
        }
        let (raw, _) = self.raw_message(id).await?;
        let message: api::Message = serde_json::from_str(&raw)?;
        let mut downloaded = Vec::new();
        for att in &message.attachments {
            downloaded.push(self.client.attachment(&att.id).await?);
        }
        let keys = self.identity.keys();
        let owned_id = id.to_owned();
        let built = off_thread(move || -> Result<Vec<u8>> {
            let body = decrypt_body(&*keys, &owned_id, &message);
            let address = &message.metadata.address_id;
            let mut attachments = Vec::new();
            for (att, data) in message.attachments.iter().zip(downloaded) {
                let packet = base64::engine::general_purpose::STANDARD.decode(&att.key_packets);
                let decrypted = match &packet {
                    Ok(packet) => {
                        let mut whole = packet.clone();
                        whole.extend_from_slice(&data);
                        keys.decrypt(address, &whole, false)
                            .map_err(|e| (whole, format!("{e:#}")))
                    }
                    Err(e) => Err((data.clone(), format!("reading its key packets: {e}"))),
                };
                attachments.push((
                    att,
                    match decrypted {
                        Ok(d) => Decrypted::Data(d),
                        Err((message, reason)) => {
                            crate::log!(
                                "An attachment of message {owned_id} could not be decrypted; passing it on encrypted: {reason}"
                            );
                            Decrypted::Failed { message, reason }
                        }
                    },
                ));
            }
            Ok(mime::build_message(&message, &body, &attachments))
        })
        .await?;
        let built = Arc::new(built);
        // The real build corrects the prepared sizes, which came from
        // Proton's attachment sizes.
        self.store.lock().expect("store lock").save_prepared(
            id,
            &mime::Prepared::of(&built),
            &raw,
        )?;
        self.cache.put(id, built.clone());
        Ok(built)
    }
}

fn decrypt_body(keys: &dyn keys::Crypto, id: &str, message: &api::Message) -> Decrypted {
    match keys.decrypt(&message.metadata.address_id, message.body.as_bytes(), true) {
        Ok(body) => Decrypted::Data(body),
        Err(e) => {
            crate::log!("Message {id} could not be decrypted; passing it on encrypted: {e:#}");
            Decrypted::Failed {
                message: mime::dearmor(&message.body).unwrap_or_default(),
                reason: format!("{e:#}"),
            }
        }
    }
}

/// Decrypting and building take CPU time; on pontd's one thread they would
/// hold up every connection. Two at a time suits a phone.
static CRYPTO_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

async fn off_thread<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let _slot = CRYPTO_SLOTS.acquire().await?;
    tokio::task::spawn_blocking(work).await?
}

impl Backend for Proton {
    fn body<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Arc<Vec<u8>>>> {
        Box::pin(self.build(id))
    }

    fn prepared<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Arc<mime::Prepared>>> {
        Box::pin(self.prepare(id))
    }

    fn preview<'a>(&'a self, id: &'a str, lazy: bool) -> BoxFuture<'a, Result<Option<String>>> {
        Box::pin(self.preview_text(id, lazy))
    }

    fn poll(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.poller.poll(false))
    }

    fn refresh(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.poller.poll(true))
    }

    fn append<'a>(&'a self, append: Append<'a>) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(self.add(append))
    }

    fn apply(&self, change: Change) -> BoxFuture<'_, Result<Option<api::Label>>> {
        Box::pin(async move {
            let c = &self.client;
            match change {
                Change::Read { ids, read } => c.mark_read(&ids, read).await?,
                Change::Forwarded { ids, on } => c.mark_forwarded(&ids, on).await?,
                Change::Label { ids, label_id, add } => {
                    c.label_messages(&ids, &label_id, add).await?
                }
                Change::Delete { ids } => c.delete_messages(&ids).await?,
                Change::CreateLabel {
                    name,
                    kind,
                    parent_id,
                } => {
                    return Ok(Some(
                        c.create_label(&name, kind, parent_id.as_deref()).await?,
                    ));
                }
                Change::UpdateLabel {
                    id,
                    name,
                    parent_id,
                } => {
                    let color = c
                        .labels()
                        .await?
                        .into_iter()
                        .find(|l| l.id == id)
                        .map(|l| l.color)
                        .filter(|c| !c.is_empty())
                        .unwrap_or_else(|| api::NEW_LABEL_COLOR.to_owned());
                    return Ok(Some(
                        c.update_label(&id, &name, &color, parent_id.as_deref())
                            .await?,
                    ));
                }
                Change::DeleteLabel { id } => c.delete_label(&id).await?,
            }
            Ok(None)
        })
    }
}

/// Keeps refreshed tokens in memory, where they are used at once, and
/// marks the session for the account's saver to write to the keyring.
async fn save_refreshes(
    saved: Arc<Mutex<Saved>>,
    changed: watch::Sender<u64>,
    client: Arc<Client>,
    mut rx: tokio::sync::mpsc::UnboundedReceiver<Tokens>,
) {
    while let Some(tokens) = rx.recv().await {
        {
            let mut saved = saved.lock().expect("session lock");
            saved.tokens = tokens;
            saved.cookies = client.cookies().save();
        }
        changed.send_modify(|n| *n += 1);
    }
}

/// Keeps the saved login names in step with Proton's addresses.
async fn save_logins(
    saved: Arc<Mutex<Saved>>,
    changed: watch::Sender<u64>,
    mut names: watch::Receiver<Vec<String>>,
) {
    loop {
        let current = names.borrow_and_update().clone();
        let differs = {
            let mut saved = saved.lock().expect("session lock");
            let differs = saved.logins != current;
            saved.logins = current;
            differs
        };
        if differs {
            changed.send_modify(|n| *n += 1);
        }
        if names.changed().await.is_err() {
            return;
        }
    }
}

const SAVE_RETRY_FIRST: Duration = Duration::from_secs(5);

/// Writes the session to the keyring whenever it changes, retrying until it
/// succeeds. Proton replaces the refresh token on every refresh, so a save
/// that is dropped leaves the keyring with a dead token, and the next start
/// would find the session ended.
async fn save_until_saved<T, F, Fut>(
    saved: Arc<Mutex<T>>,
    mut changed: watch::Receiver<u64>,
    failing: watch::Sender<bool>,
    save: F,
) where
    T: Clone,
    F: Fn(T) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    // Zero, not the current count: a change made before this task first
    // runs must still be saved. After a restart this may save once more
    // than needed, which is harmless.
    let mut written = 0;
    let mut delay = SAVE_RETRY_FIRST;
    // Held until the keyring has the latest session, so pontd is not
    // replaced with a refresh token only in memory.
    let mut pending = None;
    loop {
        let wanted = *changed.borrow_and_update();
        if wanted == written {
            pending = None;
            if changed.changed().await.is_err() {
                return;
            }
            continue;
        }
        pending.get_or_insert_with(crate::busy::saving);
        let copy = saved.lock().expect("session lock").clone();
        match save(copy).await {
            Ok(()) => {
                written = wanted;
                delay = SAVE_RETRY_FIRST;
                failing.send_if_modified(|f| std::mem::replace(f, false));
            }
            Err(e) => {
                crate::log!(
                    "Saving the refreshed session failed; trying again in {} seconds: {e:#}",
                    delay.as_secs()
                );
                failing.send_if_modified(|f| !std::mem::replace(f, true));
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(RETRY_MAX);
            }
        }
    }
}

/// What an account is doing, for the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Starting,
    Listing,
    Running,
    /// Failed; tries again by itself.
    Retrying,
    /// Proton ended the session; only a new sign-in helps.
    SessionEnded,
    Paused,
    Stopped,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Starting => "starting",
            State::Listing => "listing",
            State::Running => "running",
            State::Retrying => "retrying",
            State::SessionEnded => "session-ended",
            State::Paused => "paused",
            State::Stopped => "stopped",
        }
    }

    /// Why a mail client cannot connect, for the refusal greeting.
    fn refusal(self) -> &'static str {
        match self {
            State::Starting | State::Listing => {
                "Pont is still connecting to Proton. Try again shortly."
            }
            State::Retrying => "Pont cannot reach Proton right now.",
            State::SessionEnded => "Proton ended Pont's session. Sign in again in Pont.",
            State::Paused => "This account is turned off in Pont.",
            State::Running | State::Stopped => "Pont is not serving this account.",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub state: State,
    pub detail: String,
}

#[derive(Debug)]
struct SessionEnded;

impl std::fmt::Display for SessionEnded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Proton ended the session. Sign in again.")
    }
}

impl std::error::Error for SessionEnded {}

const RETRY_FIRST: Duration = Duration::from_secs(15);
const RETRY_MAX: Duration = Duration::from_secs(300);

/// Where a connection logged in to a running account goes.
#[derive(Clone)]
struct Route {
    imap: Arc<Shared>,
    deliver: Arc<dyn Deliver>,
}

/// One signed-in account, and the sessions serving it.
pub struct Account {
    number: u32,
    pub saved: Arc<Mutex<Saved>>,
    /// Bumped when `saved` changes and needs writing to the keyring.
    unsaved: watch::Sender<u64>,
    /// Set while saving the session to the keyring keeps failing.
    save_failing: watch::Sender<bool>,
    status: watch::Sender<Status>,
    route: Mutex<Option<Route>>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

/// Clears the route when serving stops, including when the task is
/// aborted.
struct RouteGuard<'a>(&'a Mutex<Option<Route>>);

impl Drop for RouteGuard<'_> {
    fn drop(&mut self) {
        *self.0.lock().expect("route lock") = None;
    }
}

impl Account {
    pub fn new(saved: Saved) -> Arc<Self> {
        let paused = saved.paused;
        Arc::new(Self {
            number: saved.number,
            saved: Arc::new(Mutex::new(saved)),
            unsaved: watch::Sender::new(0),
            save_failing: watch::Sender::new(false),
            status: watch::Sender::new(Status {
                state: if paused {
                    State::Paused
                } else {
                    State::Stopped
                },
                detail: String::new(),
            }),
            route: Mutex::new(None),
            task: Mutex::new(None),
        })
    }

    pub fn status(&self) -> Status {
        self.status.borrow().clone()
    }

    pub fn watch(&self) -> watch::Receiver<Status> {
        self.status.subscribe()
    }

    /// Whether saving the session to the keyring keeps failing.
    pub fn save_failing(&self) -> bool {
        *self.save_failing.borrow()
    }

    pub fn watch_save_failing(&self) -> watch::Receiver<bool> {
        self.save_failing.subscribe()
    }

    pub fn saved(&self) -> Saved {
        self.saved.lock().expect("session lock").clone()
    }

    pub fn number(&self) -> u32 {
        self.number
    }

    /// Whether a client logging in as `user` means this account.
    fn known_as(&self, user: &str) -> bool {
        let saved = self.saved.lock().expect("session lock");
        saved.username.eq_ignore_ascii_case(user)
            || saved.logins.iter().any(|n| n.eq_ignore_ascii_case(user))
    }

    fn route(&self) -> Option<Route> {
        self.route.lock().expect("route lock").clone()
    }

    fn set(&self, state: State, detail: impl Into<String>) {
        let detail = detail.into();
        if !detail.is_empty() {
            crate::log!("{detail}");
        }
        self.status.send_replace(Status { state, detail });
    }

    /// Starts serving, or restarts with the current settings. A paused
    /// account stays stopped.
    pub fn start(self: &Arc<Self>, app_version: String) {
        self.stop();
        if self.saved().paused {
            self.set(State::Paused, "");
            return;
        }
        let this = self.clone();
        let saver = save_until_saved(
            self.saved.clone(),
            self.unsaved.subscribe(),
            self.save_failing.clone(),
            |s: Saved| async move { secrets::save(&s).await },
        );
        // The saver outlives reconnects, so a save still owed is not lost
        // when the connection to Proton restarts.
        let handle = tokio::spawn(async move {
            tokio::join!(this.supervise(app_version), saver);
        });
        *self.task.lock().expect("task lock") = Some(handle);
    }

    pub fn stop(&self) {
        if let Some(task) = self.task.lock().expect("task lock").take() {
            task.abort();
        }
        *self.route.lock().expect("route lock") = None;
        let state = self.status().state;
        if state != State::SessionEnded && state != State::Paused {
            self.set(State::Stopped, "");
        }
    }

    async fn supervise(self: Arc<Self>, app_version: String) {
        let mut delay = RETRY_FIRST;
        loop {
            let began = Instant::now();
            let Err(e) = self.serve(app_version.clone()).await;
            if e.downcast_ref::<SessionEnded>().is_some() {
                self.set(State::SessionEnded, e.to_string());
                return;
            }
            if began.elapsed() > RETRY_MAX {
                delay = RETRY_FIRST;
            }
            self.set(
                State::Retrying,
                format!("{e:#}. Trying again in {} seconds.", delay.as_secs()),
            );
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(RETRY_MAX);
        }
    }

    /// Returns only with an error.
    async fn serve(&self, app_version: String) -> Result<std::convert::Infallible> {
        self.set(State::Starting, "");
        let saved = self.saved();
        let cookies = Arc::new(Cookies::load(&saved.cookies)?);
        let mut client = Client::new(app_version, cookies)?;
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        client.resume(saved.tokens.clone(), tx);
        let client = Arc::new(client);
        let refreshes = tokio::spawn(save_refreshes(
            self.saved.clone(),
            self.unsaved.clone(),
            client.clone(),
            rx,
        ));
        let _stop_refreshes = AbortOnDrop(refreshes);
        let mut ended = client.session_ended();

        // Only Proton refusing the refresh ends the session; any other
        // error, including other 400 and 422 replies, is retried.
        let ended_now = |e: anyhow::Error| {
            if *ended.borrow() {
                anyhow!(SessionEnded)
            } else {
                e
            }
        };
        let user = client.user(None).await.map_err(ended_now)?;
        let addresses = client.addresses().await.map_err(ended_now)?;
        let identity = Arc::new(Identity::new(
            user,
            addresses,
            saved.key_secret()?,
            vec![saved.username.clone()],
        )?);
        let _save_logins = AbortOnDrop(tokio::spawn(save_logins(
            self.saved.clone(),
            self.unsaved.clone(),
            identity.logins().watch(),
        )));
        let outbox = Arc::new(Outbox {
            client: client.clone(),
            crypto: identity.clone(),
            public: keys::public_keys(),
            addresses: {
                let identity = identity.clone();
                Arc::new(move || identity.addresses())
            },
            recorder: Default::default(),
        });

        let store: SharedStore = Arc::new(Mutex::new(Store::open(&store_path(self.number))?));
        self.set(State::Listing, "Listing mail from Proton…");
        sync::initial(&client, &store).await?;

        let poller = Arc::new(Poller::new(
            client.clone(),
            store.clone(),
            POLL_FLOOR,
            Some(identity.clone()),
        ));
        let backend = Arc::new(Proton {
            client,
            identity: identity.clone(),
            poller,
            cache: BodyCache::default(),
            outbox: outbox.clone(),
            store: store.clone(),
        });
        let route = Route {
            imap: Arc::new(Shared { store, backend }),
            deliver: Arc::new(Submit(outbox)),
        };
        *self.route.lock().expect("route lock") = Some(route);
        let _clear = RouteGuard(&self.route);
        self.set(State::Running, "");
        crate::log!("Serving account {}", self.number);
        ended.wait_for(|e| *e).await?;
        Err(anyhow!(SessionEnded))
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Connections served at once, per protocol and per active account. Mail
/// clients use a few each; the limit keeps local programs from exhausting
/// memory.
const MAX_CONNECTIONS: usize = 16;
const TOO_MANY: &str = "Too many connections to Pont; try again later.";

/// One of `limit` connections, given back when dropped.
struct Slot(Arc<AtomicUsize>);

impl Slot {
    fn take(open: &Arc<AtomicUsize>, limit: usize) -> Option<Slot> {
        open.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
            (n < limit).then_some(n + 1)
        })
        .ok()
        .map(|_| Slot(open.clone()))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Greets and closes a connection no account can serve, with the reason.
/// IMAP allows a BYE greeting and SMTP a 554 one for refusing service; too
/// many connections is temporary, so SMTP says 421.
async fn refuse(mut socket: tokio::net::TcpStream, smtp: bool, reason: &str) {
    use tokio::io::AsyncWriteExt;
    let line = if smtp && reason == TOO_MANY {
        format!("421 4.7.0 {reason}\r\n")
    } else if smtp {
        format!("554 5.3.2 {reason}\r\n")
    } else {
        format!("* BYE [UNAVAILABLE] {reason}\r\n")
    };
    let _ = socket.write_all(line.as_bytes()).await;
    let _ = socket.shutdown().await;
}

/// What a sign-in step asks for, as the D-Bus interface names it.
pub enum Next {
    /// The sign-in was abandoned; the text says why.
    StartAgain(String),
    Verify(String),
    TwoFactor,
    MailboxPassword,
    Done,
}

/// The daemon: the IMAP and SMTP listeners, the accounts, a sign-in in
/// progress, and the settings.
pub struct Daemon {
    app_version: String,
    sign_in: tokio::sync::Mutex<Option<SignIn>>,
    /// Pont's certificate and the TLS settings made from it, once there is
    /// an account.
    certificate: Mutex<
        Option<(
            Arc<secrets::Certificate>,
            Arc<tokio_rustls::rustls::ServerConfig>,
        )>,
    >,
    /// Counts sign-ins started, so an expiry timer clears only its own.
    sign_ins: AtomicU64,
    /// Set when an unfinished sign-in was abandoned for taking too long.
    sign_in_expired: std::sync::atomic::AtomicBool,
    /// In the order they were added.
    accounts: Mutex<Vec<Arc<Account>>>,
    settings: Mutex<Settings>,
    /// The listeners' state: Running, or Retrying when a port is taken.
    server: watch::Sender<Status>,
    listeners: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// The ports another program holds while the listeners retry.
    taken: Mutex<Vec<u16>>,
    /// Whether the window is open, from its bus name.
    window_open: std::sync::atomic::AtomicBool,
    /// Bumped when the account list changes.
    accounts_changed: watch::Sender<u64>,
    settings_changed: watch::Sender<u64>,
    /// Why the saved session could not be loaded, such as a locked or
    /// missing keyring.
    problem: Mutex<Option<String>>,
    pub quit: tokio::sync::Notify,
    /// Notified once the saved accounts are loaded.
    pub resumed: tokio::sync::Notify,
    /// Set once a replacement is under way, so only one starts.
    pub replacing: std::sync::atomic::AtomicBool,
    /// One load of the saved accounts at a time, and none once one worked.
    resuming: tokio::sync::Mutex<bool>,
    /// The notifications showing: those this pontd posted, and those a
    /// replaced pontd handed over that this one has not settled yet.
    pub notes: Mutex<NoteIds>,
}

/// Notification IDs, kept for handing over to a replacement.
#[derive(Debug, Default, Clone)]
pub struct NoteIds {
    pub posted: Vec<String>,
    pub inherited: Vec<String>,
}

impl NoteIds {
    pub fn all(&self) -> Vec<String> {
        let mut all = self.posted.clone();
        all.extend(self.inherited.iter().cloned());
        all.sort();
        all.dedup();
        all
    }
}

/// How pontd was started.
#[derive(Debug, Default)]
pub struct Start {
    /// Taking over from a pontd that an update left running.
    pub replace: bool,
    /// The notifications that pontd had showing.
    pub posted: Vec<String>,
}

/// An unfinished sign-in is abandoned after this long.
const SIGN_IN_TIME: Duration = Duration::from_secs(10 * 60);

const LISTEN_RETRY: Duration = Duration::from_secs(30);

impl Daemon {
    pub fn new(app_version: String) -> Arc<Self> {
        let settings = settings::load();
        crate::routing::ROUTER.set_allowed(settings.alternative_routing);
        Arc::new(Self {
            app_version,
            sign_in: tokio::sync::Mutex::new(None),
            certificate: Mutex::new(None),
            sign_ins: AtomicU64::new(0),
            sign_in_expired: std::sync::atomic::AtomicBool::new(false),
            accounts: Mutex::new(Vec::new()),
            settings: Mutex::new(settings),
            server: watch::Sender::new(Status {
                state: State::Starting,
                detail: String::new(),
            }),
            listeners: Mutex::new(None),
            taken: Mutex::new(Vec::new()),
            window_open: std::sync::atomic::AtomicBool::new(false),
            accounts_changed: watch::Sender::new(0),
            settings_changed: watch::Sender::new(0),
            problem: Mutex::new(None),
            quit: tokio::sync::Notify::new(),
            resumed: tokio::sync::Notify::new(),
            replacing: std::sync::atomic::AtomicBool::new(false),
            resuming: tokio::sync::Mutex::new(false),
            notes: Mutex::new(NoteIds::default()),
        })
    }

    pub fn accounts(&self) -> Vec<Arc<Account>> {
        self.accounts.lock().expect("accounts lock").clone()
    }

    pub fn account(&self, number: u32) -> Option<Arc<Account>> {
        self.accounts().into_iter().find(|a| a.number == number)
    }

    pub fn watch_accounts(&self) -> watch::Receiver<u64> {
        self.accounts_changed.subscribe()
    }

    pub fn watch_settings(&self) -> watch::Receiver<u64> {
        self.settings_changed.subscribe()
    }

    pub fn watch_server(&self) -> watch::Receiver<Status> {
        self.server.subscribe()
    }

    pub fn server_status(&self) -> Status {
        self.server.borrow().clone()
    }

    pub fn window_open(&self) -> bool {
        self.window_open.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn set_window_open(&self, open: bool) {
        self.window_open
            .store(open, std::sync::atomic::Ordering::Relaxed);
    }

    /// The ports another program holds, while the listeners retry.
    pub fn taken_ports(&self) -> Vec<u16> {
        self.taken.lock().expect("taken lock").clone()
    }

    pub fn settings(&self) -> Settings {
        self.settings.lock().expect("settings lock").clone()
    }

    fn save_settings(&self, new: Settings) -> Result<()> {
        settings::save(&new)?;
        *self.settings.lock().expect("settings lock") = new;
        self.settings_changed.send_modify(|n| *n += 1);
        Ok(())
    }

    pub fn problem(&self) -> Option<String> {
        self.problem.lock().expect("problem lock").clone()
    }

    /// `resume`, keeping a failure to report through D-Bus.
    /// Returns whether the saved accounts are loaded. A failure is logged
    /// only when it differs from the last, since retries repeat it.
    pub async fn try_resume(&self) -> bool {
        let mut loaded = self.resuming.lock().await;
        if *loaded {
            return true;
        }
        let problem = self.resume().await.err().map(|e| format!("{e:#}"));
        *loaded = problem.is_none();
        let mut current = self.problem.lock().expect("problem lock");
        if let Some(p) = &problem
            && current.as_ref() != Some(p)
        {
            crate::log!("Loading the saved session failed: {p}");
        }
        if problem.is_none() && current.is_some() {
            crate::log!("Loaded the saved session.");
        }
        *current = problem;
        drop(current);
        self.accounts_changed.send_modify(|n| *n += 1);
        self.resumed.notify_one();
        *loaded
    }

    /// Whether accounts are known from their stores but the keyring holding
    /// their sessions has not been read yet.
    pub fn awaiting_keyring(&self) -> bool {
        self.problem().is_some() && has_stores()
    }

    /// Tries the keyring again until the accounts load: at login the
    /// portal's Secret interface can be missing for a few seconds, and the
    /// keyring may still be locked.
    async fn keep_resuming(self: Arc<Self>) {
        for attempt in 0.. {
            tokio::time::sleep(if attempt < 12 {
                Duration::from_secs(5)
            } else {
                Duration::from_secs(30)
            })
            .await;
            if self.try_resume().await {
                return;
            }
        }
    }

    /// Loads the saved accounts and starts serving them.
    pub async fn resume(&self) -> Result<()> {
        let all = secrets::load_all().await?;
        if all.is_empty() {
            return Ok(());
        }
        self.load_certificate().await?;
        for saved in all {
            self.install(Account::new(saved));
        }
        Ok(())
    }

    /// Pont's certificate, created with the first account.
    async fn load_certificate(&self) -> Result<()> {
        let certificate = Arc::new(secrets::certificate().await?);
        let tls = tls::server_config(&certificate.cert, &certificate.key)?;
        *self.certificate.lock().expect("certificate lock") = Some((certificate, tls));
        Ok(())
    }

    fn tls(&self) -> Option<Arc<tokio_rustls::rustls::ServerConfig>> {
        self.certificate
            .lock()
            .expect("certificate lock")
            .as_ref()
            .map(|(_, tls)| tls.clone())
    }

    /// The SHA-256 fingerprint of Pont's certificate, once there is one.
    pub fn certificate_fingerprint(&self) -> Option<String> {
        let (certificate, _) = self.certificate.lock().expect("certificate lock").clone()?;
        tls::fingerprint(&certificate.cert)
    }

    /// Starts serving `account`, replacing the one with its number if any.
    fn install(&self, account: Arc<Account>) {
        account.start(self.app_version.clone());
        let mut accounts = self.accounts.lock().expect("accounts lock");
        match accounts.iter_mut().find(|a| a.number == account.number) {
            Some(old) => std::mem::replace(old, account).stop(),
            None => accounts.push(account),
        }
        drop(accounts);
        self.accounts_changed.send_modify(|n| *n += 1);
    }

    /// Opens the listeners, choosing ports first if none are saved, and
    /// keeps them open. A taken port is tried again every 30 seconds.
    pub fn listen(self: &Arc<Self>) -> Result<()> {
        let mut settings = self.settings();
        if settings.imap_port == 0 || settings.smtp_port == 0 {
            (settings.imap_port, settings.smtp_port) = crate::ports::choose();
            self.save_settings(settings)?;
        }
        if let Some(old) = self.listeners.lock().expect("listeners lock").take() {
            old.abort();
        }
        let this = self.clone();
        let task = tokio::spawn(async move {
            loop {
                let Err(e) = this.accept().await;
                this.server.send_replace(Status {
                    state: State::Retrying,
                    detail: e.to_string(),
                });
                crate::log!("{e:#}");
                tokio::time::sleep(LISTEN_RETRY).await;
            }
        });
        *self.listeners.lock().expect("listeners lock") = Some(task);
        Ok(())
    }

    /// Returns only with an error, and only when a port cannot be bound:
    /// once bound, the ports are kept, so no other program can take them.
    async fn accept(&self) -> Result<std::convert::Infallible> {
        let (imap_port, smtp_port) = self.settings().ports()?;
        let imap = tokio::net::TcpListener::bind(("127.0.0.1", imap_port)).await;
        let smtp = tokio::net::TcpListener::bind(("127.0.0.1", smtp_port)).await;
        let (imap, smtp) = match (imap, smtp) {
            (Ok(imap), Ok(smtp)) => (imap, smtp),
            (imap, smtp) => {
                let mut taken = Vec::new();
                let mut other = None;
                for (port, result) in [(imap_port, imap.err()), (smtp_port, smtp.err())] {
                    match result {
                        Some(e) if e.kind() == std::io::ErrorKind::AddrInUse => taken.push(port),
                        Some(e) => other = Some(anyhow!("Cannot listen on port {port}: {e}")),
                        None => {}
                    }
                }
                *self.taken.lock().expect("taken lock") = taken.clone();
                if let Some(e) = other {
                    return Err(e);
                }
                bail!("{} in use", ports_phrase(&taken, true));
            }
        };
        self.taken.lock().expect("taken lock").clear();
        let detail = format!("IMAP on 127.0.0.1:{imap_port}, SMTP on 127.0.0.1:{smtp_port}");
        crate::log!("Listening: {detail}");
        self.server.send_replace(Status {
            state: State::Running,
            detail,
        });
        let imap_open = Arc::new(AtomicUsize::new(0));
        let smtp_open = Arc::new(AtomicUsize::new(0));
        loop {
            tokio::select! {
                r = imap.accept() => {
                    let Some((socket, peer)) = accepted(r).await else { continue };
                    let Some(slot) = Slot::take(&imap_open, self.connection_limit()) else {
                        drop(tokio::spawn(refuse(socket, false, TOO_MANY)));
                        continue;
                    };
                    match self.front() {
                        Ok(tls) => {
                            let front = Arc::new(imap::Front {
                                accounts: Arc::new(Directory(self.accounts())),
                                tls: Some(tls),
                            });
                            drop(tokio::spawn(async move {
                                imap::session(socket, peer, front).await;
                                drop(slot);
                            }));
                        }
                        Err(reason) => drop(tokio::spawn(refuse(socket, false, reason))),
                    }
                }
                r = smtp.accept() => {
                    let Some((socket, peer)) = accepted(r).await else { continue };
                    let Some(slot) = Slot::take(&smtp_open, self.connection_limit()) else {
                        drop(tokio::spawn(refuse(socket, true, TOO_MANY)));
                        continue;
                    };
                    match self.front() {
                        Ok(tls) => {
                            let config = Arc::new(smtp::Config {
                                accounts: Arc::new(Directory(self.accounts())),
                                tls: Some(tls),
                            });
                            drop(tokio::spawn(async move {
                                // Mail apps open a connection for each send.
                                let _busy = crate::busy::working();
                                smtp::connection(socket, peer, config).await;
                                drop(slot);
                            }));
                        }
                        Err(reason) => drop(tokio::spawn(refuse(socket, true, reason))),
                    }
                }
            }
        }
    }

    /// Whether an account is switched on. One that Proton signed out of
    /// still counts, since it waits for the user to sign in again.
    pub fn has_active(&self) -> bool {
        self.accounts().iter().any(|a| !a.saved().paused)
    }

    fn connection_limit(&self) -> usize {
        let active = self.accounts().iter().filter(|a| !a.saved().paused).count();
        MAX_CONNECTIONS * active.max(1)
    }

    /// The TLS settings for a new connection, or why no account could take
    /// it. Which account it wants is known only at login.
    fn front(&self) -> std::result::Result<Arc<tokio_rustls::rustls::ServerConfig>, &'static str> {
        let accounts = self.accounts();
        if accounts.is_empty() {
            return Err("No Proton account is added to Pont.");
        }
        if accounts.iter().all(|a| a.saved().paused) {
            return Err("Every account is turned off in Pont.");
        }
        self.tls().ok_or("Pont is still starting.")
    }

    pub async fn sign_in(self: &Arc<Self>, username: &str, password: &str) -> Result<Next> {
        let mut pending = self.sign_in.lock().await;
        *pending = None;
        self.sign_in_expired.store(false, Ordering::SeqCst);
        let (sign_in, step) = SignIn::start(self.app_version.clone(), username, password).await?;
        *pending = Some(sign_in);
        let next = self.advance(&mut pending, step).await;
        if pending.is_some() {
            self.expire_sign_in_later();
        }
        next
    }

    /// Abandons the sign-in after `SIGN_IN_TIME`, so the password it holds
    /// does not stay in memory when the user walks away.
    fn expire_sign_in_later(self: &Arc<Self>) {
        let generation = self.sign_ins.fetch_add(1, Ordering::SeqCst) + 1;
        let this = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(SIGN_IN_TIME).await;
            let mut pending = this.sign_in.lock().await;
            if this.sign_ins.load(Ordering::SeqCst) == generation && pending.is_some() {
                *pending = None;
                this.sign_in_expired.store(true, Ordering::SeqCst);
            }
        });
    }

    pub async fn continue_sign_in(&self, input: &str) -> Result<Next> {
        let mut pending = self.sign_in.lock().await;
        let Some(sign_in) = pending.as_mut() else {
            if self.sign_in_expired.swap(false, Ordering::SeqCst) {
                return Ok(Next::StartAgain(
                    "The sign-in timed out. Sign in again.".into(),
                ));
            }
            bail!("No sign-in is in progress");
        };
        let step = sign_in.submit(input).await?;
        self.advance(&mut pending, step).await
    }

    pub async fn cancel_sign_in(&self) {
        *self.sign_in.lock().await = None;
    }

    async fn advance(&self, pending: &mut Option<SignIn>, step: Step) -> Result<Next> {
        Ok(match step {
            Step::HumanVerification(url) => Next::Verify(url),
            Step::TwoFactor => Next::TwoFactor,
            Step::MailboxPassword => Next::MailboxPassword,
            Step::Done(signed_in) => {
                let username = pending
                    .take()
                    .map(|s| s.username().to_owned())
                    .unwrap_or_default();
                // Signing in again with an account's address renews that
                // account, keeping its number and mail-client password.
                let previous = self
                    .accounts()
                    .into_iter()
                    .find(|a| a.known_as(&username))
                    .map(|a| a.saved());
                let number = match &previous {
                    Some(p) => p.number,
                    None => self.next_account_number()?,
                };
                let saved = account::session(&signed_in, &username, number, previous)?;
                secrets::save(&saved).await?;
                self.load_certificate().await?;
                self.install(Account::new(saved));
                Next::Done
            }
        })
    }

    /// Numbers are never reused, so logs and D-Bus paths stay unambiguous.
    fn next_account_number(&self) -> Result<u32> {
        let mut settings = self.settings();
        let number = settings.next_account.max(1);
        settings.next_account = number + 1;
        self.save_settings(settings)?;
        Ok(number)
    }

    pub async fn sign_out(&self, number: u32) -> Result<()> {
        let (account, last) = {
            let mut accounts = self.accounts.lock().expect("accounts lock");
            let index = accounts
                .iter()
                .position(|a| a.number == number)
                .ok_or_else(|| anyhow!("No such account"))?;
            let account = accounts.remove(index);
            (account, accounts.is_empty())
        };
        account.stop();
        if last {
            *self.certificate.lock().expect("certificate lock") = None;
        }
        self.accounts_changed.send_modify(|n| *n += 1);
        account::remove(account.saved(), last).await
    }

    /// Saves a change to an account's session and restarts it.
    async fn change_account(&self, number: u32, change: impl FnOnce(&mut Saved)) -> Result<()> {
        let account = self
            .account(number)
            .ok_or_else(|| anyhow!("No such account"))?;
        let saved = {
            let mut saved = account.saved.lock().expect("session lock");
            change(&mut saved);
            saved.clone()
        };
        secrets::save(&saved).await?;
        account.start(self.app_version.clone());
        Ok(())
    }

    pub async fn set_paused(&self, number: u32, paused: bool) -> Result<()> {
        self.change_account(number, |s| s.paused = paused).await
    }

    /// `auto` picks free ports itself; otherwise both must be free or
    /// already Pont's.
    pub async fn set_ports(self: &Arc<Self>, auto: bool, imap: u16, smtp: u16) -> Result<()> {
        let mut settings = self.settings();
        if auto == settings.ports_auto
            && (auto || (imap, smtp) == (settings.imap_port, settings.smtp_port))
        {
            return Ok(());
        }
        if !auto && (imap == 0 || smtp == 0 || imap == smtp) {
            bail!("Choose two different ports between 1 and 65535");
        }
        // Pont's own listeners must be closed for its ports to count as
        // free. Aborting only schedules the task's end, so it is awaited.
        let old = self.listeners.lock().expect("listeners lock").take();
        if let Some(old) = old {
            old.abort();
            let _ = old.await;
        }
        if auto {
            (settings.imap_port, settings.smtp_port) = crate::ports::choose();
        } else {
            let own = [settings.imap_port, settings.smtp_port];
            for port in [imap, smtp] {
                if !own.contains(&port) && !crate::ports::is_free(port) {
                    self.listen()?;
                    bail!("Port {port} is in use by another program");
                }
            }
            (settings.imap_port, settings.smtp_port) = (imap, smtp);
        }
        settings.ports_auto = auto;
        let saved = self.save_settings(settings);
        self.listen()?;
        saved
    }

    pub fn set_alternative_routing(&self, on: bool) -> Result<()> {
        let mut settings = self.settings();
        crate::routing::ROUTER.set_allowed(on);
        if settings.alternative_routing == on {
            return Ok(());
        }
        settings.alternative_routing = on;
        self.save_settings(settings)
    }

    pub fn set_separate_ports(&self, on: bool) -> Result<()> {
        let mut settings = self.settings();
        if settings.separate_ports == on {
            return Ok(());
        }
        settings.separate_ports = on;
        self.save_settings(settings)
    }

    pub fn set_autostart(&self, autostart: bool) -> Result<()> {
        let mut settings = self.settings();
        if settings.autostart == autostart {
            return Ok(());
        }
        settings.autostart = autostart;
        self.save_settings(settings)
    }
}

/// A failed accept, such as from running out of file descriptors, keeps
/// the listener: dropping it would free the port for another program.
async fn accepted<T>(result: std::io::Result<T>) -> Option<T> {
    match result {
        Ok(accepted) => Some(accepted),
        Err(e) => {
            crate::log!("Accepting a connection failed: {e}");
            // The error usually persists for a moment; this avoids spinning.
            tokio::time::sleep(Duration::from_millis(100)).await;
            None
        }
    }
}

/// "Port 1143 is" or "Ports 1143 and 1025 are", or without the verb.
pub fn ports_phrase(ports: &[u16], verb: bool) -> String {
    let list = ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(" and ");
    match (ports.len() > 1, verb) {
        (false, false) => format!("port {list}"),
        (true, false) => format!("ports {list}"),
        (false, true) => format!("Port {list} is"),
        (true, true) => format!("Ports {list} are"),
    }
}

/// Finds a logging-in client's account among those pontd had when the
/// connection arrived.
struct Directory(Vec<Arc<Account>>);

impl Directory {
    /// The account whose address and password these are, then its route
    /// or why it cannot be served.
    fn find(
        &self,
        user: &str,
        password: &[u8],
    ) -> std::result::Result<Option<Route>, &'static str> {
        let Some(account) = self.0.iter().find(|a| a.known_as(user)) else {
            return Ok(None);
        };
        let expected = account.saved().imap_password;
        let matches = password.len() == expected.len()
            && password
                .iter()
                .zip(expected.as_bytes())
                .fold(0u8, |acc, (x, y)| acc | (x ^ y))
                == 0;
        if !matches {
            return Ok(None);
        }
        account
            .route()
            .map(Some)
            .ok_or_else(|| account.status().state.refusal())
    }
}

impl imap::Accounts for Directory {
    fn log_in(
        &self,
        user: &str,
        password: &[u8],
    ) -> std::result::Result<Option<Arc<Shared>>, &'static str> {
        Ok(self.find(user, password)?.map(|r| r.imap))
    }
}

impl smtp::Accounts for Directory {
    fn log_in(
        &self,
        user: &str,
        password: &[u8],
    ) -> std::result::Result<Option<Arc<dyn Deliver>>, &'static str> {
        Ok(self.find(user, password)?.map(|r| r.deliver))
    }
}

/// pontd: serves the saved accounts, if any, and the D-Bus interface the
/// window uses, until asked to quit or until no account is active and no
/// window is open.
pub async fn run(app_version: String, start: Start) -> Result<()> {
    let daemon = Daemon::new(app_version);
    daemon.notes.lock().expect("notes lock").inherited = start.posted;
    let lock = open_lock()?;
    let _bus = match crate::dbus::serve(daemon.clone(), start.replace).await {
        Ok(connection) => Some(connection),
        Err(e) if e.downcast_ref::<crate::dbus::AlreadyRunning>().is_some() => return Err(e),
        Err(e) => {
            crate::log!("No D-Bus session bus ({e:#}); the window cannot reach pontd.");
            None
        }
    };
    // A pontd being replaced has lost the bus name and is shutting down;
    // its stores, ports and keyring stay its own until it exits.
    take_lock(&lock).await?;
    if start.replace {
        crate::log!("Took over from the pontd an update left running.");
    }
    // Accounts are known from their stores, so the keyring is read only
    // when there are some; until it can be read, pontd waits and retries.
    if !has_stores() {
        daemon.resumed.notify_one();
    } else if !daemon.try_resume().await {
        tokio::spawn(daemon.clone().keep_resuming());
    }
    daemon.listen()?;
    tokio::spawn(crate::status::post(daemon.clone()));
    crate::update::watch(daemon.clone());
    if daemon.accounts().is_empty() && daemon.problem().is_none() {
        crate::log!("No account yet. Add one in the Pont window.");
    }
    daemon.quit.notified().await;
    daemon.shut_down().await;
    drop(lock);
    Ok(())
}

/// Held for pontd's whole life; the kernel releases it on exit, crash or not.
fn open_lock() -> Result<std::fs::File> {
    let dir = state_dir();
    crate::settings::private_dir(&dir)?;
    let path = dir.join("pontd.lock");
    std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))
}

/// How long a replaced pontd may take to exit.
const LOCK_WAIT: Duration = Duration::from_secs(30);

async fn take_lock(lock: &std::fs::File) -> Result<()> {
    let deadline = tokio::time::Instant::now() + LOCK_WAIT;
    loop {
        match lock.try_lock() {
            Ok(()) => return Ok(()),
            Err(std::fs::TryLockError::WouldBlock) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(crate::dbus::AlreadyRunning.into());
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(e).context("locking pontd.lock"),
        }
    }
}

/// How long quitting waits for sessions to reach the keyring.
const SAVE_WAIT: Duration = Duration::from_secs(10);

impl Daemon {
    /// Frees the ports and lets pending sessions reach the keyring before
    /// pontd exits. Proton replaces the refresh token on every refresh, so
    /// one left only in memory would end the session.
    async fn shut_down(&self) {
        if let Some(listeners) = self.listeners.lock().expect("listeners lock").take() {
            listeners.abort();
        }
        if !crate::busy::saved(SAVE_WAIT).await {
            crate::log!("Quitting with a session not yet saved to the keyring.");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reaches nothing; only which account a login lands on matters.
    struct Nowhere;

    impl Backend for Nowhere {
        fn body<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Arc<Vec<u8>>>> {
            Box::pin(async { bail!("no bodies") })
        }
        fn poll(&self) -> BoxFuture<'_, ()> {
            Box::pin(async {})
        }
        fn refresh(&self) -> BoxFuture<'_, ()> {
            Box::pin(async {})
        }
        fn apply(&self, _: Change) -> BoxFuture<'_, Result<Option<api::Label>>> {
            Box::pin(async { bail!("no changes") })
        }
        fn append<'a>(&'a self, _: Append<'a>) -> BoxFuture<'a, Result<serde_json::Value>> {
            Box::pin(async { bail!("no appends") })
        }
    }

    impl Deliver for Nowhere {
        fn deliver<'a>(
            &'a self,
            _: &'a str,
            _: &'a [String],
            _: &'a [u8],
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async { bail!("no sending") })
        }
    }

    fn account(number: u32, username: &str, paused: bool) -> Arc<Account> {
        let account = Account::new(Saved {
            number,
            username: username.into(),
            tokens: Tokens {
                uid: String::new(),
                access: String::new(),
                refresh: String::new(),
            },
            cookies: String::new(),
            key_secret: String::new(),
            imap_password: format!("password{number}"),
            logins: vec![username.into(), format!("alias{number}@x")],
            paused,
        });
        if !paused {
            *account.route.lock().unwrap() = Some(Route {
                imap: Arc::new(Shared {
                    store: Arc::new(Mutex::new(Store::in_memory().unwrap())),
                    backend: Arc::new(Nowhere),
                }),
                deliver: Arc::new(Nowhere),
            });
        }
        account
    }

    #[tokio::test(start_paused = true)]
    async fn a_built_message_is_dropped_two_minutes_after_its_last_use() {
        let cache = BodyCache::default();
        let body = Arc::new(b"mail".to_vec());
        cache.put("a", body.clone());
        tokio::time::sleep(Duration::from_secs(100)).await;
        assert!(cache.get("a").is_some());
        tokio::time::sleep(Duration::from_secs(100)).await;
        assert!(cache.get("a").is_some(), "each use renews the two minutes");
        tokio::time::sleep(Duration::from_secs(121)).await;
        assert_eq!(cache.len(), 0, "dropped without any further fetch");
        assert!(!cache.0.lock().unwrap().timer);

        // The least recently used goes first when the cache is full.
        for id in ["a", "b", "c", "d"] {
            cache.put(id, body.clone());
        }
        cache.get("a");
        cache.put("e", body.clone());
        assert!(cache.get("b").is_none());
        assert!(cache.get("a").is_some());
    }

    #[tokio::test]
    async fn login_names_are_saved_as_they_change() {
        let saved = Arc::new(Mutex::new(Saved {
            number: 1,
            username: "a@x".into(),
            tokens: Tokens {
                uid: String::new(),
                access: String::new(),
                refresh: String::new(),
            },
            cookies: String::new(),
            key_secret: String::new(),
            imap_password: String::new(),
            logins: Vec::new(),
            paused: false,
        }));
        let changed = watch::Sender::new(0u64);
        let names = watch::Sender::new(vec!["a@x".to_owned()]);
        let task = tokio::spawn(save_logins(
            saved.clone(),
            changed.clone(),
            names.subscribe(),
        ));
        let mut saves = changed.subscribe();
        saves.changed().await.unwrap();
        assert_eq!(saved.lock().unwrap().logins, ["a@x"]);
        names.send_replace(vec!["a@x".into(), "b@x".into()]);
        saves.changed().await.unwrap();
        assert_eq!(saved.lock().unwrap().logins, ["a@x", "b@x"]);
        drop(names);
        task.await.unwrap();
        assert_eq!(*changed.borrow(), 2);
    }

    #[test]
    fn a_login_finds_its_own_account() {
        let accounts = vec![
            account(1, "one@x", false),
            account(4, "two@x", false),
            account(7, "three@x", true),
        ];
        let directory = Directory(accounts.clone());
        let imap_of = |n: usize| accounts[n].route().unwrap().imap;
        let found = |user: &str, password: &str| {
            imap::Accounts::log_in(&directory, user, password.as_bytes())
        };

        let two = found("TWO@x", "password4").unwrap().unwrap();
        assert!(Arc::ptr_eq(&two, &imap_of(1)));
        let alias = found("alias1@x", "password1").unwrap().unwrap();
        assert!(Arc::ptr_eq(&alias, &imap_of(0)));
        assert!(found("one@x", "password4").unwrap().is_none());
        assert!(found("nobody@x", "password1").unwrap().is_none());
        assert_eq!(
            found("three@x", "password7").err(),
            Some("This account is turned off in Pont.")
        );
        assert_eq!(
            found("alias7@x", "password7").err(),
            Some("This account is turned off in Pont.")
        );
        // Without the right password, an account that is off is not
        // revealed as existing.
        assert!(found("three@x", "password1").unwrap().is_none());
        assert!(
            smtp::Accounts::log_in(&directory, "two@x", b"password4")
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_failing_save_is_retried_until_it_succeeds() {
        use std::sync::atomic::AtomicU32;
        let saved = Arc::new(Mutex::new(()));
        let changed = watch::Sender::new(0u64);
        let failing = watch::Sender::new(false);
        let attempts = Arc::new(AtomicU32::new(0));
        let tries = attempts.clone();
        let saver = tokio::spawn(save_until_saved(
            saved.clone(),
            changed.subscribe(),
            failing.clone(),
            move |_| {
                let n = tries.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n < 2 {
                        anyhow::bail!("the keyring is locked")
                    }
                    Ok(())
                }
            },
        ));
        let mut fails = failing.subscribe();
        changed.send_modify(|n| *n += 1);
        fails.wait_for(|f| *f).await.unwrap();
        fails.wait_for(|f| !*f).await.unwrap();
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        // Nothing new: no further saves.
        tokio::time::sleep(Duration::from_secs(3600)).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        changed.send_modify(|n| *n += 1);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 4);
        saver.abort();
    }

    #[test]
    fn connection_slots_are_limited_and_given_back() {
        let open = Arc::new(AtomicUsize::new(0));
        // Two active accounts: twice the room.
        let limit = MAX_CONNECTIONS * 2;
        let slots: Vec<_> = (0..limit)
            .map(|_| Slot::take(&open, limit).unwrap())
            .collect();
        assert!(Slot::take(&open, limit).is_none());
        drop(slots);
        assert!(Slot::take(&open, limit).is_some());
    }
}
