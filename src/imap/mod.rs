//! An IMAP server over the store. Mailboxes, flags and envelopes come from
//! the message list; headers, structure and bodies come from the backend.

use crate::api::MessageMetadata;
use crate::mime;
use crate::store::{self, MailboxInfo};
use crate::sync::SharedStore;
use anyhow::{Context, Result};
use chrono::{DateTime, FixedOffset, NaiveDate, TimeZone, Utc};
use futures_util::StreamExt;
use imap_next::imap_types::IntoStatic;
use imap_next::imap_types::auth::{AuthMechanism, AuthenticateData};
use imap_next::imap_types::command::{Command, CommandBody};
use imap_next::imap_types::core::{AString, Atom, IString, NString, QuotedChar, Tag, Vec1};
use imap_next::imap_types::datetime::DateTime as ImapDateTime;
use imap_next::imap_types::extensions::namespace::Namespace;
use imap_next::imap_types::fetch::{
    MacroOrMessageDataItemNames, MessageDataItem, MessageDataItemName, Section,
};
use imap_next::imap_types::flag::{Flag, FlagFetch, FlagNameAttribute, FlagPerm};
use imap_next::imap_types::mailbox::{ListMailbox, Mailbox};
use imap_next::imap_types::response::{
    Capability, Code, CodeOther, CommandContinuationRequest, Data, Greeting, Status,
};
use imap_next::imap_types::search::SearchKey;
use imap_next::imap_types::sequence::{SeqOrUid, Sequence, SequenceSet};
use imap_next::imap_types::status::{StatusDataItem, StatusDataItemName};
use imap_next::server::{Event, Options, ResponseHandle, Server};
use imap_next::stream::Stream;
use std::collections::HashMap;
use std::future::Future;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;

mod write;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A change for Proton. The server updates the store itself once Proton
/// accepts it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Read {
        ids: Vec<String>,
        read: bool,
    },
    Forwarded {
        ids: Vec<String>,
        on: bool,
    },
    Label {
        ids: Vec<String>,
        label_id: String,
        add: bool,
    },
    /// Permanent.
    Delete {
        ids: Vec<String>,
    },
    CreateLabel {
        name: String,
        kind: u8,
        parent_id: Option<String>,
    },
    UpdateLabel {
        id: String,
        name: String,
        parent_id: Option<String>,
    },
    DeleteLabel {
        id: String,
    },
}

/// What the server needs from outside the store.
pub trait Backend: Send + Sync {
    /// The full message as the client should see it.
    fn body<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Arc<Vec<u8>>>>;
    /// A short plain-text preview of the message, if it has text. A lazy
    /// one is None unless it needs no download (RFC 8970's LAZY).
    fn preview<'a>(&'a self, id: &'a str, lazy: bool) -> BoxFuture<'a, Result<Option<String>>> {
        Box::pin(async move {
            if lazy {
                return Ok(None);
            }
            Ok(mime::preview_of_entity(&self.body(id).await?))
        })
    }
    /// The message's header, structure and size, as `body` would build it.
    fn prepared<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Arc<mime::Prepared>>> {
        Box::pin(async move { Ok(Arc::new(mime::Prepared::of(&self.body(id).await?))) })
    }
    /// Asks Proton for changes, if a poll is due.
    fn poll(&self) -> BoxFuture<'_, ()>;
    /// Asks Proton for changes now, whatever the last poll; after a failed
    /// change, so the store shows what Proton actually did.
    fn refresh(&self) -> BoxFuture<'_, ()>;
    /// Returns the folder or label for label changes.
    fn apply(&self, change: Change) -> BoxFuture<'_, Result<Option<crate::api::Label>>>;
    /// Adds a message to a mailbox and returns its message-list entry.
    fn append<'a>(&'a self, append: Append<'a>) -> BoxFuture<'a, Result<serde_json::Value>>;
}

/// A message the client adds with APPEND.
pub struct Append<'a> {
    pub label_id: &'a str,
    pub literal: &'a [u8],
    pub seen: bool,
    pub flagged: bool,
    pub answered: bool,
}

/// How a connection finds its account: only the client's login says which
/// one it wants, since every account shares the ports and certificate.
pub trait Accounts: Send + Sync {
    /// The account these credentials open. `Err` says why that account
    /// cannot be served now; `Ok(None)` means no account matches.
    fn log_in(
        &self,
        user: &str,
        password: &[u8],
    ) -> std::result::Result<Option<Arc<Shared>>, &'static str>;
}

/// What every connection has before it logs in.
pub struct Front {
    pub accounts: Arc<dyn Accounts>,
    /// Without it, logins are accepted unencrypted; only the tests use that.
    pub tls: Option<Arc<ServerConfig>>,
}

/// One account's mail, for the connections logged in to it.
pub struct Shared {
    pub store: SharedStore,
    pub backend: Arc<dyn Backend>,
}

/// A single account with fixed credentials, as the tests and the fixture
/// server use.
pub struct OneAccount {
    pub shared: Arc<Shared>,
    /// Accepted login names, compared without case.
    pub usernames: crate::identity::LoginNames,
    pub password: String,
}

impl Accounts for OneAccount {
    fn log_in(
        &self,
        user: &str,
        password: &[u8],
    ) -> std::result::Result<Option<Arc<Shared>>, &'static str> {
        Ok(
            (self.usernames.accepts(user) && constant_time_eq(password, self.password.as_bytes()))
                .then(|| self.shared.clone()),
        )
    }
}

pub async fn serve(listener: TcpListener, front: Arc<Front>) -> Result<()> {
    loop {
        let (socket, peer) = listener.accept().await?;
        tokio::spawn(session(socket, peer, front.clone()));
    }
}

/// Serves one connection until it ends.
pub async fn session(socket: TcpStream, peer: std::net::SocketAddr, front: Arc<Front>) {
    // A reply is often written in parts; without this, TCP holds each later
    // part until the client acknowledges the first, about 40 ms on Linux.
    let _ = socket.set_nodelay(true);
    if let Err(e) = Session::new(front).run(socket).await {
        crate::log!("IMAP connection from {peer} ended: {e:#}");
    }
}

/// Logging in needs TLS: before STARTTLS, LOGINDISABLED and no AUTH.
fn capabilities(authenticated: bool, plaintext: bool) -> Vec1<Capability<'static>> {
    let mut caps = vec![
        Capability::Imap4Rev1,
        Capability::Move,
        Capability::UidPlus,
        Capability::Id,
        Capability::Namespace,
        // SPECIAL-USE is not advertised: Geary would then ask with
        // LIST ... RETURN (SPECIAL-USE), which Pont cannot parse. LIST still
        // marks the special mailboxes.
        Capability::Unselect,
        // RFC 8970; imap-codec is patched for it in third_party/.
        Capability::from(Atom::try_from("PREVIEW").expect("valid atom")),
    ];
    if plaintext {
        caps.push(Capability::StartTls);
        caps.push(Capability::LoginDisabled);
    } else if !authenticated {
        caps.push(Capability::Auth(AuthMechanism::Plain));
    }
    Vec1::try_from(caps).expect("not empty")
}

/// RFC 3501 5.1.3: modified UTF-7.
pub fn encode_mailbox_name(name: &str) -> String {
    let mut out = String::new();
    let mut pending: Vec<u16> = Vec::new();
    let flush = |pending: &mut Vec<u16>, out: &mut String| {
        if pending.is_empty() {
            return;
        }
        let bytes: Vec<u8> = pending.iter().flat_map(|u| u.to_be_bytes()).collect();
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(bytes);
        out.push('&');
        out.push_str(&b64.replace('/', ","));
        out.push('-');
        pending.clear();
    };
    for c in name.chars() {
        if (' '..='~').contains(&c) {
            flush(&mut pending, &mut out);
            if c == '&' {
                out.push_str("&-");
            } else {
                out.push(c);
            }
        } else {
            let mut buf = [0u16; 2];
            pending.extend_from_slice(c.encode_utf16(&mut buf));
        }
    }
    flush(&mut pending, &mut out);
    out
}

fn mailbox_bytes(m: &Mailbox<'_>) -> Vec<u8> {
    match m {
        Mailbox::Inbox => b"INBOX".to_vec(),
        Mailbox::Other(o) => o.inner().as_ref().to_vec(),
    }
}

fn response_mailbox(encoded: &str) -> Mailbox<'static> {
    if encoded.eq_ignore_ascii_case("INBOX") {
        Mailbox::Inbox
    } else {
        Mailbox::try_from(encoded.to_owned()).unwrap_or(Mailbox::Inbox)
    }
}

struct Listed {
    encoded: String,
    attributes: Vec<FlagNameAttribute<'static>>,
}

fn attribute(name: &str) -> FlagNameAttribute<'static> {
    FlagNameAttribute::from(Atom::try_from(name.to_owned()).expect("valid atom"))
}

/// Bridge's layout: system mailboxes, then the Folders and Labels
/// placeholders, which cannot be selected, with folders and labels below.
fn listing(mailboxes: &[MailboxInfo]) -> Vec<Listed> {
    let mut out = Vec::new();
    let mut placed_prefixes = false;
    for m in mailboxes {
        let is_system = store::SYSTEM_MAILBOXES
            .iter()
            .any(|(id, _, _)| *id == m.label_id);
        if !is_system && !placed_prefixes {
            push_prefixes(&mut out);
            placed_prefixes = true;
        }
        out.push(Listed {
            encoded: encode_mailbox_name(&m.name),
            attributes: m.special_use.map(attribute).into_iter().collect(),
        });
    }
    if !placed_prefixes {
        push_prefixes(&mut out);
    }
    out
}

fn push_prefixes(out: &mut Vec<Listed>) {
    for prefix in [store::FOLDERS_PREFIX, store::LABELS_PREFIX] {
        out.push(Listed {
            encoded: prefix.to_owned(),
            attributes: vec![FlagNameAttribute::Noselect],
        });
    }
}

/// LIST's wildcards: `*` matches anything, `%` anything but the hierarchy
/// delimiter. Row by row over the pattern, so time grows with pattern
/// length times name length; backtracking was exponential in the number of
/// wildcards, and LIST runs on the thread every connection shares.
fn wildcard_match(pattern: &[u8], name: &[u8]) -> bool {
    // matched[j]: the pattern so far matches the first j bytes of the name.
    let mut matched = vec![false; name.len() + 1];
    matched[0] = true;
    for &p in pattern {
        let mut next = vec![false; name.len() + 1];
        for j in 0..=name.len() {
            next[j] = match p {
                b'*' => matched[j] || (j > 0 && next[j - 1]),
                b'%' => matched[j] || (j > 0 && next[j - 1] && name[j - 1] != b'/'),
                c => j > 0 && matched[j - 1] && name[j - 1] == c,
            };
        }
        matched = next;
    }
    matched[name.len()]
}

fn list_matches(reference: &[u8], pattern: &[u8], encoded: &str) -> bool {
    let mut full = reference.to_vec();
    full.extend_from_slice(pattern);
    if encoded.eq_ignore_ascii_case("INBOX") {
        let upper: Vec<u8> = full.to_ascii_uppercase();
        return wildcard_match(&upper, b"INBOX");
    }
    wildcard_match(&full, encoded.as_bytes())
}

pub fn flags(m: &MessageMetadata) -> Vec<Flag<'static>> {
    store::proton_flags(m)
        .into_iter()
        .filter_map(parse_flag)
        .collect()
}

/// Flags stored by name, space-separated, plus the ones Pont keeps itself.
fn stored_flags(names: &str, local: &[String]) -> Vec<Flag<'static>> {
    let mut f: Vec<Flag<'static>> = names.split_whitespace().filter_map(parse_flag).collect();
    for name in local {
        if let Some(flag) = parse_flag(name)
            && !f.contains(&flag)
        {
            f.push(flag);
        }
    }
    f
}

const FORWARDED: &str = "$Forwarded";

/// Proton's flags plus the ones Pont keeps itself.
pub fn all_flags(m: &MessageMetadata, local: &[String]) -> Vec<Flag<'static>> {
    let mut f = flags(m);
    for name in local {
        if let Some(flag) = parse_flag(name)
            && !f.contains(&flag)
        {
            f.push(flag);
        }
    }
    f
}

fn parse_flag(name: &str) -> Option<Flag<'static>> {
    match name {
        "\\Seen" => Some(Flag::Seen),
        "\\Flagged" => Some(Flag::Flagged),
        "\\Answered" => Some(Flag::Answered),
        "\\Draft" => Some(Flag::Draft),
        "\\Deleted" => Some(Flag::Deleted),
        _ => Atom::try_from(name.to_owned()).ok().map(Flag::Keyword),
    }
}

fn flag_name(flag: &Flag<'_>) -> String {
    match flag {
        Flag::Seen => "\\Seen".into(),
        Flag::Flagged => "\\Flagged".into(),
        Flag::Answered => "\\Answered".into(),
        Flag::Draft => "\\Draft".into(),
        Flag::Deleted => "\\Deleted".into(),
        Flag::Keyword(a) => a.as_ref().to_owned(),
        Flag::Extension(_) => flag.to_string(),
    }
}

fn system_flags() -> Vec<Flag<'static>> {
    vec![
        Flag::Seen,
        Flag::Flagged,
        Flag::Answered,
        Flag::Draft,
        Flag::Deleted,
        Flag::Keyword(Atom::try_from("$Forwarded").expect("valid atom")),
    ]
}

fn internal_date(time: i64) -> ImapDateTime {
    let dt: DateTime<FixedOffset> = Utc
        .timestamp_opt(time.max(0), 0)
        .single()
        .unwrap_or_default()
        .fixed_offset();
    ImapDateTime::unvalidated(dt)
}

fn date_of(time: i64) -> NaiveDate {
    Utc.timestamp_opt(time.max(0), 0)
        .single()
        .unwrap_or_default()
        .date_naive()
}

fn in_set(set: &SequenceSet, n: u32, largest: u32) -> bool {
    let value = |s: &SeqOrUid| match s {
        SeqOrUid::Value(v) => v.get(),
        SeqOrUid::Asterisk => largest,
    };
    set.0.as_ref().iter().any(|seq| match seq {
        Sequence::Single(s) => value(s) == n,
        Sequence::Range(a, b) => {
            let (a, b) = (value(a), value(b));
            (a.min(b)..=a.max(b)).contains(&n)
        }
    })
}

struct Selected {
    label_id: String,
    read_only: bool,
    /// The client's view: UID and message ID by sequence number.
    messages: Vec<(u32, String)>,
    flags: HashMap<u32, Vec<Flag<'static>>>,
}

/// A message in a mailbox, with all its flags.
struct Msg {
    uid: u32,
    id: String,
    flags: Vec<Flag<'static>>,
}

struct Session {
    front: Arc<Front>,
    /// The connection, lent to a running command so it can answer as it
    /// goes.
    stream: Option<Stream>,
    /// Commands the client sent while another was still answering.
    stashed: std::collections::VecDeque<imap_next::imap_types::command::Command<'static>>,
    /// The account, once the client has logged in to it.
    account: Option<Arc<Shared>>,
    server: Server,
    authenticated: bool,
    selected: Option<Selected>,
    authenticate_tag: Option<Tag<'static>>,
    /// The LOGOUT reply; the connection closes once it is sent.
    closing: Option<ResponseHandle>,
    /// The STARTTLS reply; the handshake starts once it is sent.
    starttls: Option<ResponseHandle>,
    encrypted: bool,
    /// The store's generation at login; a resync replaces every UID, so a
    /// session from before it must end.
    generation: u64,
}

fn ok(tag: Tag<'static>, code: Option<Code<'static>>, text: &str) -> Status<'static> {
    Status::ok(Some(tag), code, text.to_owned()).expect("valid text")
}

fn no(tag: Tag<'static>, text: &str) -> Status<'static> {
    Status::no(Some(tag), None, text.to_owned()).expect("valid text")
}

fn bad(tag: Tag<'static>, text: &str) -> Status<'static> {
    Status::bad(Some(tag), None, text.to_owned()).expect("valid text")
}

const STARTTLS_FIRST: &str = "Use STARTTLS before logging in";

/// Messages prepared at once for one FETCH; Proton's rate limits allow a
/// few parallel requests.
const PREPARE_AT_ONCE: usize = 6;

/// Before logging in, a client gets this long in all.
const LOGIN_TIME: Duration = Duration::from_secs(60);
/// RFC 3501's minimum autologout time, for a logged-in client that sends
/// nothing.
const IDLE_TIME: Duration = Duration::from_secs(30 * 60);
/// The largest literal accepted before STARTTLS. Nothing sent in plaintext
/// needs more, so an unencrypted connection cannot fill memory.
const PLAINTEXT_LITERAL: u32 = 64 * 1024;

/// A parser with its greeting queued. `plaintext` is set before STARTTLS.
fn new_server(plaintext: bool) -> Server {
    let mut options = Options::default();
    options.crlf_relaxed = true;
    if plaintext {
        options.max_literal_size = PLAINTEXT_LITERAL;
        options.max_command_size = 2 * PLAINTEXT_LITERAL;
    }
    let greeting = Greeting::ok(
        Some(Code::Capability(capabilities(false, plaintext))),
        concat!("Pont ", env!("CARGO_PKG_VERSION"), " ready"),
    )
    .expect("valid greeting");
    Server::new(options, greeting)
}

impl Session {
    fn new(front: Arc<Front>) -> Self {
        let plaintext = front.tls.is_some();
        Self {
            front,
            account: None,
            server: new_server(plaintext),
            authenticated: false,
            selected: None,
            authenticate_tag: None,
            closing: None,
            starttls: None,
            encrypted: false,
            generation: 0,
            stream: None,
            stashed: std::collections::VecDeque::new(),
        }
    }

    async fn run(mut self, socket: TcpStream) -> Result<()> {
        let mut stream = Stream::insecure(socket);
        let login_deadline = tokio::time::Instant::now() + LOGIN_TIME;
        loop {
            if let Some(command) = self.stashed.pop_front() {
                self.stream = Some(stream);
                let result = self.command(command).await;
                stream = self.stream.take().expect("stream returned");
                result?;
                continue;
            }
            let limit = if self.authenticated {
                tokio::time::Instant::now() + IDLE_TIME
            } else {
                login_deadline
            };
            let Ok(event) = tokio::time::timeout_at(limit, stream.next(&mut self.server)).await
            else {
                if self.closing.is_some() {
                    // The client is not reading the BYE either.
                    return Ok(());
                }
                let text = if self.authenticated {
                    "Autologout; idle for too long"
                } else {
                    "Took too long to log in"
                };
                self.closing = Some(
                    self.server
                        .enqueue_status(Status::bye(None, text).expect("valid text")),
                );
                continue;
            };
            let event = match event {
                Ok(e) => e,
                Err(imap_next::stream::Error::Closed) => return Ok(()),
                Err(imap_next::stream::Error::State(e)) => {
                    let status = Status::bad(None, None, format!("{e}")).expect("valid text");
                    self.server.enqueue_status(status);
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            match event {
                Event::CommandReceived { command } => {
                    if self.store_replaced() {
                        // Ends the session; the client reconnects and sees
                        // each mailbox's new UIDVALIDITY.
                        let _ = command;
                        let bye = Status::bye(None, "Pont resynced with Proton; reconnect")
                            .expect("valid text");
                        self.closing = Some(self.server.enqueue_status(bye));
                        continue;
                    }
                    self.stream = Some(stream);
                    let result = self.command(command).await;
                    stream = self.stream.take().expect("stream returned");
                    result?
                }
                Event::CommandAuthenticateReceived {
                    command_authenticate,
                } => {
                    let tag = command_authenticate.tag;
                    if self.plaintext() {
                        let _ = self.server.authenticate_finish(no(tag, STARTTLS_FIRST));
                    } else if self.authenticated {
                        let _ = self
                            .server
                            .authenticate_finish(bad(tag, "Already logged in"));
                    } else if command_authenticate.mechanism != AuthMechanism::Plain {
                        let _ = self
                            .server
                            .authenticate_finish(no(tag, "Only PLAIN is supported"));
                    } else if let Some(initial) = command_authenticate.initial_response {
                        let status = self.check_plain(tag, initial.declassify());
                        if self.authenticated {
                            self.shared().backend.poll().await;
                        }
                        let _ = self.server.authenticate_finish(status);
                    } else {
                        self.authenticate_tag = Some(tag);
                        let cont = CommandContinuationRequest::base64(Vec::<u8>::new());
                        let _ = self.server.authenticate_continue(cont);
                    }
                }
                Event::AuthenticateDataReceived { authenticate_data } => {
                    let Some(tag) = self.authenticate_tag.take() else {
                        continue;
                    };
                    let status = match authenticate_data {
                        AuthenticateData::Continue(data) => {
                            self.check_plain(tag, data.declassify())
                        }
                        AuthenticateData::Cancel => bad(tag, "Cancelled"),
                    };
                    if self.authenticated {
                        self.shared().backend.poll().await;
                    }
                    let _ = self.server.authenticate_finish(status);
                }
                // IDLE is not advertised: Proton has no push, so offering it
                // would mean polling Proton on the mail app's behalf instead
                // of leaving the schedule to the mail app.
                Event::IdleCommandReceived { tag } => {
                    let _ = self.server.idle_reject(bad(tag, "IDLE is not supported"));
                }
                Event::IdleDoneReceived => {}
                Event::ResponseSent { handle, .. } if Some(handle) == self.closing => {
                    return Ok(());
                }
                Event::ResponseSent { handle, .. } if Some(handle) == self.starttls => {
                    self.starttls = None;
                    let Some(config) = self.front.tls.clone() else {
                        continue;
                    };
                    let socket: TcpStream = stream.into();
                    let mut tls = TlsAcceptor::from(config)
                        .accept(socket)
                        .await
                        .context("TLS handshake")?;
                    // imap-next hands each response to rustls in one write,
                    // and rustls refuses more than 64 KiB of pending
                    // plaintext by default, so larger messages failed with
                    // "failed to write whole buffer".
                    tls.get_mut().1.set_buffer_limit(None);
                    stream = Stream::tls(tokio_rustls::TlsStream::Server(tls));
                    self.encrypted = true;
                    // The old parser may hold commands sent before the
                    // handshake, which RFC 3501 6.2.1 says to discard. A new
                    // parser needs a greeting, so the client also gets an
                    // untagged OK, which it may ignore.
                    self.server = new_server(false);
                }
                Event::GreetingSent { .. } | Event::ResponseSent { .. } => {}
            }
        }
    }

    /// The account; only commands allowed after login call this.
    fn shared(&self) -> &Shared {
        self.account.as_deref().expect("logged in")
    }

    fn store_replaced(&self) -> bool {
        self.account
            .as_ref()
            .is_some_and(|a| a.store.lock().expect("store lock").generation() != self.generation)
    }

    /// True until STARTTLS completes, when TLS is configured.
    fn plaintext(&self) -> bool {
        self.front.tls.is_some() && !self.encrypted
    }

    fn check_plain(&mut self, tag: Tag<'static>, data: &[u8]) -> Status<'static> {
        let mut fields = data.split(|b| *b == 0);
        let (_authz, user, pass) = (fields.next(), fields.next(), fields.next());
        match (user, pass) {
            (Some(user), Some(pass)) => self.check_login(tag, user, pass),
            _ => bad(tag, "Malformed PLAIN response"),
        }
    }

    fn check_login(&mut self, tag: Tag<'static>, user: &[u8], pass: &[u8]) -> Status<'static> {
        let user = String::from_utf8_lossy(user);
        match self.front.accounts.log_in(&user, pass) {
            Ok(Some(account)) => {
                self.generation = account.store.lock().expect("store lock").generation();
                self.account = Some(account);
                self.authenticated = true;
                ok(
                    tag,
                    Some(Code::Capability(capabilities(true, false))),
                    "Logged in",
                )
            }
            Ok(None) => Status::no(
                Some(tag),
                None,
                "Wrong name or password; the password is on the account's page in Pont",
            )
            .expect("valid text"),
            // RFC 5530's code for a login that is right but cannot be
            // served now.
            Err(reason) => Status::no(
                Some(tag),
                Some(Code::Other(CodeOther::unvalidated(
                    b"UNAVAILABLE".as_slice(),
                ))),
                reason,
            )
            .expect("valid text"),
        }
    }

    async fn command(&mut self, command: Command<'static>) -> Result<()> {
        let _busy = crate::busy::working();
        let tag = command.tag;
        let body = command.body;
        let allowed_before_login = matches!(
            body,
            CommandBody::Capability
                | CommandBody::Noop
                | CommandBody::Logout
                | CommandBody::Login { .. }
                | CommandBody::Id { .. }
                | CommandBody::StartTLS
        );
        if !self.authenticated && !allowed_before_login {
            self.server.enqueue_status(no(tag, "Log in first"));
            return Ok(());
        }
        match body {
            CommandBody::Capability => {
                self.server.enqueue_data(Data::Capability(capabilities(
                    self.authenticated,
                    self.plaintext(),
                )));
                self.server.enqueue_status(ok(tag, None, "CAPABILITY done"));
            }
            CommandBody::Noop | CommandBody::Check => {
                if self.authenticated {
                    self.shared().backend.poll().await;
                    self.report_changes(true)?;
                }
                self.server.enqueue_status(ok(tag, None, "Done"));
            }
            CommandBody::Logout => {
                self.server
                    .enqueue_status(Status::bye(None, "Bye").expect("valid text"));
                self.closing = Some(self.server.enqueue_status(ok(tag, None, "LOGOUT done")));
            }
            CommandBody::StartTLS => {
                if self.plaintext() {
                    self.starttls = Some(self.server.enqueue_status(ok(tag, None, "Begin TLS")));
                } else {
                    self.server.enqueue_status(bad(tag, "TLS is already on"));
                }
            }
            CommandBody::Login { .. } if self.plaintext() => {
                self.server.enqueue_status(no(tag, STARTTLS_FIRST));
            }
            CommandBody::Login { .. } if self.authenticated => {
                self.server.enqueue_status(bad(tag, "Already logged in"));
            }
            CommandBody::Login { username, password } => {
                let status =
                    self.check_login(tag, username.as_ref(), password.declassify().as_ref());
                if self.authenticated {
                    self.shared().backend.poll().await;
                }
                self.server.enqueue_status(status);
            }
            CommandBody::Id { .. } => {
                let parameters = vec![(
                    IString::try_from("name").expect("valid"),
                    NString::try_from("Pont").expect("valid"),
                )];
                self.server.enqueue_data(Data::Id {
                    parameters: Some(parameters),
                });
                self.server.enqueue_status(ok(tag, None, "ID done"));
            }
            CommandBody::Namespace => {
                let personal = vec![Namespace {
                    prefix: IString::try_from("").expect("valid"),
                    delimiter: Some(QuotedChar::try_from('/').expect("valid")),
                    extensions: Vec::new(),
                }];
                self.server.enqueue_data(Data::Namespace {
                    personal,
                    other: Vec::new(),
                    shared: Vec::new(),
                });
                self.server.enqueue_status(ok(tag, None, "NAMESPACE done"));
            }
            CommandBody::List {
                reference,
                mailbox_wildcard,
            } => self.list(tag, &reference, &mailbox_wildcard, false)?,
            // Every mailbox counts as subscribed.
            CommandBody::Lsub {
                reference,
                mailbox_wildcard,
            } => self.list(tag, &reference, &mailbox_wildcard, true)?,
            CommandBody::Subscribe { .. } | CommandBody::Unsubscribe { .. } => {
                self.server.enqueue_status(ok(tag, None, "Done"));
            }
            CommandBody::Status {
                mailbox,
                item_names,
            } => {
                self.shared().backend.poll().await;
                self.status(tag, &mailbox, &item_names)?;
            }
            CommandBody::Select { mailbox, .. } => {
                self.shared().backend.poll().await;
                self.select(tag, &mailbox, false)?;
            }
            CommandBody::Examine { mailbox, .. } => {
                self.shared().backend.poll().await;
                self.select(tag, &mailbox, true)?;
            }
            CommandBody::Unselect => {
                self.selected = None;
                self.server.enqueue_status(ok(tag, None, "Done"));
            }
            // CLOSE expunges silently (RFC 3501 6.4.2); UNSELECT does not.
            CommandBody::Close => {
                if self.selected.as_ref().is_some_and(|s| !s.read_only) {
                    self.expunge(tag, None, false).await?;
                    self.selected = None;
                } else {
                    self.selected = None;
                    self.server.enqueue_status(ok(tag, None, "Done"));
                }
            }
            CommandBody::Fetch {
                sequence_set,
                macro_or_item_names,
                uid,
                ..
            } => {
                self.fetch(tag, &sequence_set, macro_or_item_names, uid)
                    .await?
            }
            CommandBody::Search { criteria, uid, .. } => self.search(tag, &criteria, uid)?,
            CommandBody::Store {
                sequence_set,
                kind,
                response,
                flags,
                uid,
                ..
            } => {
                self.store(tag, &sequence_set, kind, response, flags, uid)
                    .await?
            }
            CommandBody::Copy {
                sequence_set,
                mailbox,
                uid,
            } => self.copy(tag, &sequence_set, &mailbox, uid, false).await?,
            CommandBody::Move {
                sequence_set,
                mailbox,
                uid,
            } => self.copy(tag, &sequence_set, &mailbox, uid, true).await?,
            CommandBody::Expunge => self.expunge(tag, None, true).await?,
            CommandBody::ExpungeUid { sequence_set } => {
                self.expunge(tag, Some(&sequence_set), true).await?
            }
            CommandBody::Create { mailbox } => self.create(tag, &mailbox).await?,
            CommandBody::Delete { mailbox } => self.delete(tag, &mailbox).await?,
            CommandBody::Rename { from, to } => self.rename(tag, &from, &to).await?,
            CommandBody::Append {
                mailbox,
                flags,
                message,
                ..
            } => {
                let literal: Vec<u8> = match &message {
                    imap_next::imap_types::extensions::binary::LiteralOrLiteral8::Literal(l) => {
                        l.data().to_vec()
                    }
                    imap_next::imap_types::extensions::binary::LiteralOrLiteral8::Literal8(l) => {
                        l.data.to_vec()
                    }
                };
                self.append(tag, &mailbox, &flags, &literal).await?
            }
            _ => {
                self.server
                    .enqueue_status(bad(tag, "Pont does not support this command"));
            }
        }
        Ok(())
    }

    fn mailboxes(&self) -> Result<Vec<MailboxInfo>> {
        self.shared().store.lock().expect("store lock").mailboxes()
    }

    fn find_mailbox(&self, mailbox: &Mailbox<'_>) -> Result<Option<MailboxInfo>> {
        let wanted = mailbox_bytes(mailbox);
        Ok(self.mailboxes()?.into_iter().find(|m| {
            let encoded = encode_mailbox_name(&m.name);
            if encoded == "INBOX" {
                wanted.eq_ignore_ascii_case(b"INBOX")
            } else {
                encoded.as_bytes() == wanted.as_slice()
            }
        }))
    }

    fn list(
        &mut self,
        tag: Tag<'static>,
        reference: &Mailbox<'_>,
        pattern: &ListMailbox<'_>,
        lsub: bool,
    ) -> Result<()> {
        let pattern: Vec<u8> = match pattern {
            ListMailbox::Token(t) => t.as_ref().to_vec(),
            ListMailbox::String(s) => s.as_ref().to_vec(),
        };
        let reference = match reference {
            Mailbox::Inbox => b"INBOX".to_vec(),
            Mailbox::Other(o) => o.inner().as_ref().to_vec(),
        };
        if pattern.is_empty() {
            // The delimiter query.
            self.server.enqueue_data(Data::List {
                items: vec![FlagNameAttribute::Noselect],
                delimiter: Some(QuotedChar::try_from('/').expect("valid")),
                mailbox: Mailbox::try_from("").unwrap_or(Mailbox::Inbox),
            });
        } else {
            for entry in listing(&self.mailboxes()?) {
                if list_matches(&reference, &pattern, &entry.encoded) {
                    let items = entry.attributes;
                    let delimiter = Some(QuotedChar::try_from('/').expect("valid"));
                    let mailbox = response_mailbox(&entry.encoded);
                    // Clients such as Camel ignore LIST lines answering LSUB.
                    self.server.enqueue_data(if lsub {
                        Data::Lsub {
                            items,
                            delimiter,
                            mailbox,
                        }
                    } else {
                        Data::List {
                            items,
                            delimiter,
                            mailbox,
                        }
                    });
                }
            }
        }
        let done = if lsub { "LSUB done" } else { "LIST done" };
        self.server.enqueue_status(ok(tag, None, done));
        Ok(())
    }

    fn mailbox_messages(&self, label_id: &str) -> Result<Vec<Msg>> {
        let store = self.shared().store.lock().expect("store lock");
        let local = store.local_flags(label_id)?;
        Ok(store
            .mailbox_entries(label_id)?
            .into_iter()
            .map(|(uid, id, names)| Msg {
                uid,
                id,
                flags: stored_flags(&names, local.get(&uid).map_or(&[], Vec::as_slice)),
            })
            .collect())
    }

    fn status(
        &mut self,
        tag: Tag<'static>,
        mailbox: &Mailbox<'_>,
        names: &[StatusDataItemName],
    ) -> Result<()> {
        let Some(info) = self.find_mailbox(mailbox)? else {
            self.server.enqueue_status(no(tag, "No such mailbox"));
            return Ok(());
        };
        let (validity, next) = self
            .shared()
            .store
            .lock()
            .expect("store lock")
            .mailbox_state(&info.label_id)?
            .unwrap_or((1, 1));
        let (count, unseen, deleted) = self
            .shared()
            .store
            .lock()
            .expect("store lock")
            .mailbox_counts(&info.label_id)?;
        let nz = |n: u32| NonZeroU32::new(n).unwrap_or(NonZeroU32::MIN);
        let items: Vec<StatusDataItem> = names
            .iter()
            .filter_map(|n| match n {
                StatusDataItemName::Messages => Some(StatusDataItem::Messages(count)),
                StatusDataItemName::Recent => Some(StatusDataItem::Recent(0)),
                StatusDataItemName::UidNext => Some(StatusDataItem::UidNext(nz(next))),
                StatusDataItemName::UidValidity => Some(StatusDataItem::UidValidity(nz(validity))),
                StatusDataItemName::Unseen => Some(StatusDataItem::Unseen(unseen)),
                StatusDataItemName::Deleted => Some(StatusDataItem::Deleted(deleted)),
                _ => None,
            })
            .collect();
        self.server.enqueue_data(Data::Status {
            mailbox: response_mailbox(&encode_mailbox_name(&info.name)),
            items: items.into(),
        });
        self.server.enqueue_status(ok(tag, None, "STATUS done"));
        Ok(())
    }

    fn select(&mut self, tag: Tag<'static>, mailbox: &Mailbox<'_>, read_only: bool) -> Result<()> {
        self.selected = None;
        let Some(info) = self.find_mailbox(mailbox)? else {
            let name = mailbox_bytes(mailbox);
            let placeholder = [store::FOLDERS_PREFIX, store::LABELS_PREFIX]
                .iter()
                .any(|p| p.as_bytes() == name.as_slice());
            let text = if placeholder {
                "This mailbox only holds others and cannot be selected"
            } else {
                "No such mailbox"
            };
            self.server.enqueue_status(no(tag, text));
            return Ok(());
        };
        let (validity, next) = self
            .shared()
            .store
            .lock()
            .expect("store lock")
            .mailbox_state(&info.label_id)?
            .unwrap_or((1, 1));
        let messages = self.mailbox_messages(&info.label_id)?;
        let nz = |n: u32| NonZeroU32::new(n).unwrap_or(NonZeroU32::MIN);
        self.server.enqueue_data(Data::Flags(system_flags()));
        self.server.enqueue_data(Data::Exists(
            u32::try_from(messages.len()).unwrap_or(u32::MAX),
        ));
        self.server.enqueue_data(Data::Recent(0));
        for code in [
            Code::UidValidity(nz(validity)),
            Code::UidNext(nz(next)),
            Code::PermanentFlags(if read_only {
                Vec::new()
            } else {
                let mut perm: Vec<FlagPerm> = system_flags()
                    .into_iter()
                    .filter(|f| *f != Flag::Draft)
                    .map(FlagPerm::Flag)
                    .collect();
                perm.push(FlagPerm::Asterisk);
                perm
            }),
        ] {
            self.server
                .enqueue_status(Status::ok(None, Some(code), "Ok").expect("valid text"));
        }
        self.selected = Some(Selected {
            label_id: info.label_id,
            read_only,
            flags: messages.iter().map(|m| (m.uid, m.flags.clone())).collect(),
            messages: messages.into_iter().map(|m| (m.uid, m.id)).collect(),
        });
        let code = if read_only {
            Code::ReadOnly
        } else {
            Code::ReadWrite
        };
        self.server
            .enqueue_status(ok(tag, Some(code), "SELECT done"));
        Ok(())
    }

    /// Tells the client what changed in the selected mailbox since its last
    /// look. Expunges are sent highest sequence number first, so each
    /// number is still valid when the client reads it.
    fn report_changes(&mut self, may_expunge: bool) -> Result<()> {
        let Some(label_id) = self.selected.as_ref().map(|s| s.label_id.clone()) else {
            return Ok(());
        };
        let now = self.mailbox_messages(&label_id)?;
        let selected = self.selected.as_mut().expect("selected");
        let present: HashMap<u32, &Msg> = now.iter().map(|m| (m.uid, m)).collect();
        if may_expunge {
            for seq in (1..=selected.messages.len()).rev() {
                let uid = selected.messages[seq - 1].0;
                if !present.contains_key(&uid) {
                    selected.messages.remove(seq - 1);
                    selected.flags.remove(&uid);
                    let seq = NonZeroU32::new(u32::try_from(seq).unwrap_or(u32::MAX))
                        .expect("sequence numbers start at 1");
                    self.server.enqueue_data(Data::Expunge(seq));
                }
            }
        }
        for (seq, (uid, _)) in selected.messages.iter().enumerate() {
            let Some(msg) = present.get(uid) else {
                continue;
            };
            let new_flags = msg.flags.clone();
            if selected.flags.get(uid) != Some(&new_flags) {
                selected.flags.insert(*uid, new_flags.clone());
                let seq = NonZeroU32::new(u32::try_from(seq + 1).unwrap_or(u32::MAX))
                    .expect("sequence numbers start at 1");
                let items = vec![
                    MessageDataItem::Uid(NonZeroU32::new(*uid).expect("UIDs start at 1")),
                    MessageDataItem::Flags(new_flags.into_iter().map(FlagFetch::Flag).collect()),
                ];
                self.server.enqueue_data(Data::Fetch {
                    seq,
                    items: Vec1::try_from(items).expect("not empty"),
                });
            }
        }
        let last = selected.messages.last().map_or(0, |(uid, _)| *uid);
        let before = selected.messages.len();
        for m in &now {
            if m.uid > last {
                selected.messages.push((m.uid, m.id.clone()));
                selected.flags.insert(m.uid, m.flags.clone());
            }
        }
        if selected.messages.len() != before {
            self.server.enqueue_data(Data::Exists(
                u32::try_from(selected.messages.len()).unwrap_or(u32::MAX),
            ));
        }
        Ok(())
    }

    /// (sequence number, UID, message ID) for a set.
    fn resolve(&self, set: &SequenceSet, uid: bool) -> Vec<(u32, u32, String)> {
        let Some(selected) = &self.selected else {
            return Vec::new();
        };
        let largest = if uid {
            selected.messages.last().map_or(0, |(u, _)| *u)
        } else {
            u32::try_from(selected.messages.len()).unwrap_or(u32::MAX)
        };
        selected
            .messages
            .iter()
            .enumerate()
            .filter_map(|(i, (u, id))| {
                let seq = u32::try_from(i + 1).ok()?;
                let key = if uid { *u } else { seq };
                in_set(set, key, largest).then(|| (seq, *u, id.clone()))
            })
            .collect()
    }

    async fn fetch(
        &mut self,
        tag: Tag<'static>,
        set: &SequenceSet,
        names: MacroOrMessageDataItemNames<'static>,
        uid: bool,
    ) -> Result<()> {
        if self.selected.is_none() {
            self.server
                .enqueue_status(no(tag, "Select a mailbox first"));
            return Ok(());
        }
        let mut names = match names {
            MacroOrMessageDataItemNames::Macro(m) => {
                m.expand().into_iter().map(|n| n.into_static()).collect()
            }
            MacroOrMessageDataItemNames::MessageDataItemNames(n) => n,
        };
        if uid && !names.contains(&MessageDataItemName::Uid) {
            names.insert(0, MessageDataItemName::Uid);
        }
        let needs_body = names.iter().any(needs_full_message);
        let needs_prepared = needs_body || names.iter().any(needs_prepared_message);
        let label_id = self
            .selected
            .as_ref()
            .map(|s| s.label_id.clone())
            .unwrap_or_default();
        let local = self
            .shared()
            .store
            .lock()
            .expect("store lock")
            .local_flags(&label_id)?;
        let wanted = self.resolve(set, uid);
        if needs_prepared && !needs_body {
            // Several at once, each answered as soon as it is ready: a first
            // listing can cover a whole folder, and clients such as Geary
            // give up on a command that stays silent for 30 seconds.
            let backend = self.shared().backend.clone();
            let places: HashMap<String, (u32, u32)> = wanted
                .iter()
                .map(|(seq, uid, id)| (id.clone(), (*seq, *uid)))
                .collect();
            let ids: Vec<String> = wanted.into_iter().map(|(_, _, id)| id).collect();
            let mut pending = futures_util::stream::iter(ids.into_iter().map(move |id| {
                let backend = backend.clone();
                async move {
                    let result = backend.prepared(&id).await;
                    (id, result)
                }
            }))
            .buffer_unordered(PREPARE_AT_ONCE);
            while let Some((id, result)) = pending.next().await {
                let ready = match result {
                    Ok(p) => p,
                    Err(e) => {
                        crate::log!("Preparing message {id} failed: {e:#}");
                        self.server.enqueue_status(no(
                            tag,
                            "Pont could not fetch this message from Proton",
                        ));
                        return Ok(());
                    }
                };
                let (seq, uid_value) = places[&id];
                if !self
                    .fetch_one(
                        &tag,
                        &names,
                        &local,
                        seq,
                        uid_value,
                        &id,
                        Some(ready),
                        false,
                    )
                    .await?
                {
                    return Ok(());
                }
            }
        } else {
            for (seq, uid_value, id) in wanted {
                if !self
                    .fetch_one(&tag, &names, &local, seq, uid_value, &id, None, needs_body)
                    .await?
                {
                    return Ok(());
                }
            }
        }
        self.server.enqueue_status(ok(tag, None, "FETCH done"));
        Ok(())
    }

    /// One message's FETCH response, sent at once. False when the command
    /// already ended with NO.
    #[allow(clippy::too_many_arguments)]
    async fn fetch_one(
        &mut self,
        tag: &Tag<'static>,
        names: &[MessageDataItemName<'static>],
        local: &HashMap<u32, Vec<String>>,
        seq: u32,
        uid_value: u32,
        id: &str,
        ready: Option<Arc<mime::Prepared>>,
        needs_body: bool,
    ) -> Result<bool> {
        let Some(meta) = self
            .shared()
            .store
            .lock()
            .expect("store lock")
            .message(id)?
        else {
            return Ok(true);
        };
        let flags = all_flags(&meta, local.get(&uid_value).map_or(&[], Vec::as_slice));
        if let Some(s) = self.selected.as_mut() {
            s.flags.insert(uid_value, flags.clone());
        }
        let full = if needs_body {
            match self.shared().backend.body(id).await {
                Ok(b) => Some(b),
                Err(e) => {
                    crate::log!("Fetching message {id} failed: {e:#}");
                    self.server.enqueue_status(no(
                        tag.clone(),
                        "Pont could not fetch this message from Proton",
                    ));
                    return Ok(false);
                }
            }
        } else {
            None
        };
        let ready = ready.or_else(|| full.as_ref().map(|f| Arc::new(mime::Prepared::of(f))));
        // A preview that cannot be made is NIL, not a failed FETCH. If both
        // forms are asked for, the eager one wins.
        let lazy = names
            .iter()
            .filter_map(|n| match n {
                MessageDataItemName::Preview { lazy } => Some(*lazy),
                _ => None,
            })
            .reduce(|a, b| a && b);
        let preview = if let Some(lazy) = lazy {
            self.shared()
                .backend
                .preview(id, lazy)
                .await
                .unwrap_or_else(|e| {
                    crate::log!("Previewing message {id} failed: {e:#}");
                    None
                })
        } else {
            None
        };
        let items: Vec<MessageDataItem<'static>> = names
            .iter()
            .map(|name| {
                fetch_item(
                    name,
                    uid_value,
                    &meta,
                    &flags,
                    ready.as_deref(),
                    full.as_deref().map(Vec::as_slice),
                    preview.as_deref(),
                )
            })
            .collect();
        if let Ok(items) = Vec1::try_from(items) {
            let seq = NonZeroU32::new(seq).expect("sequence numbers start at 1");
            self.server.enqueue_data(Data::Fetch { seq, items });
            self.send_now().await;
        }
        Ok(true)
    }

    /// Writes the queued responses while a command is still running. A
    /// command the client pipelined meanwhile is kept for afterwards.
    async fn send_now(&mut self) {
        let Some(stream) = self.stream.as_mut() else {
            return;
        };
        loop {
            // Writing to 127.0.0.1 is immediate; the wait only ends the
            // read that follows once nothing is left to write.
            match tokio::time::timeout(Duration::from_millis(20), stream.next(&mut self.server))
                .await
            {
                Ok(Ok(Event::CommandReceived { command })) => self.stashed.push_back(command),
                Ok(Ok(_)) => {}
                Ok(Err(_)) | Err(_) => return,
            }
        }
    }

    fn search(
        &mut self,
        tag: Tag<'static>,
        criteria: &Vec1<SearchKey<'static>>,
        uid: bool,
    ) -> Result<()> {
        let Some(selected) = &self.selected else {
            self.server
                .enqueue_status(no(tag, "Select a mailbox first"));
            return Ok(());
        };
        let store = self.shared().store.lock().expect("store lock");
        let local = store.local_flags(&selected.label_id)?;
        let largest_uid = selected.messages.last().map_or(0, |(u, _)| *u);
        let count = u32::try_from(selected.messages.len()).unwrap_or(u32::MAX);
        let mut hits = Vec::new();
        for (i, (u, id)) in selected.messages.iter().enumerate() {
            let seq = u32::try_from(i + 1).unwrap_or(u32::MAX);
            let Some(meta) = store.message(id)? else {
                continue;
            };
            let flags = all_flags(&meta, local.get(u).map_or(&[], Vec::as_slice));
            let ctx = SearchCtx {
                seq,
                uid: *u,
                largest_uid,
                count,
                meta: &meta,
                flags: &flags,
            };
            let all = criteria.as_ref().iter().all(|k| ctx.matches(k));
            if all {
                let n = if uid { *u } else { seq };
                hits.push(NonZeroU32::new(n).expect("numbers start at 1"));
            }
        }
        drop(store);
        self.server.enqueue_data(Data::Search(hits));
        self.server.enqueue_status(ok(tag, None, "SEARCH done"));
        Ok(())
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Answered from the saved header, structure and size, or, for an eager
/// PREVIEW, from the copy kept with them.
fn needs_prepared_message(name: &MessageDataItemName<'_>) -> bool {
    matches!(
        name,
        MessageDataItemName::Rfc822Size
            | MessageDataItemName::Body
            | MessageDataItemName::BodyStructure
            | MessageDataItemName::Rfc822Header
            | MessageDataItemName::BodyExt { .. }
            | MessageDataItemName::Binary { .. }
            | MessageDataItemName::BinarySize { .. }
            | MessageDataItemName::Preview { lazy: false }
    )
}

/// Header-only sections are answered from the saved header.
fn needs_full_message(name: &MessageDataItemName<'_>) -> bool {
    match name {
        MessageDataItemName::BodyExt { section, .. } => !matches!(
            section,
            Some(Section::Header(None))
                | Some(Section::HeaderFields(None, _))
                | Some(Section::HeaderFieldsNot(None, _))
        ),
        MessageDataItemName::Rfc822 | MessageDataItemName::Rfc822Text => true,
        _ => false,
    }
}

fn field_names(names: &Vec1<AString<'_>>) -> Vec<String> {
    names
        .as_ref()
        .iter()
        .map(|n| String::from_utf8_lossy(n.as_ref()).into_owned())
        .collect()
}

fn section_bytes(section: Option<&Section<'_>>, header: &[u8], full: Option<&[u8]>) -> Vec<u8> {
    let full = full.unwrap_or(&[]);
    let part_entity = |part: &imap_next::imap_types::fetch::Part| -> Option<Vec<u8>> {
        let path: Vec<u32> = part.0.as_ref().iter().map(|n| n.get()).collect();
        mime::find_part(full, &path).map(<[u8]>::to_vec)
    };
    match section {
        None => full.to_vec(),
        Some(Section::Header(None)) => header.to_vec(),
        Some(Section::HeaderFields(None, names)) => {
            mime::filter_header(header, &field_names(names), false)
        }
        Some(Section::HeaderFieldsNot(None, names)) => {
            mime::filter_header(header, &field_names(names), true)
        }
        Some(Section::Text(None)) => mime::split_header(full).1.to_vec(),
        Some(Section::Part(part)) => part_entity(part)
            .map(|e| {
                // BODY[n] is the part's content without its MIME header.
                // Part 1 of a single-part message is the body.
                mime::split_header(&e).1.to_vec()
            })
            .unwrap_or_default(),
        Some(Section::Mime(part)) => part_entity(part)
            .map(|e| {
                let (h, _) = mime::split_header(&e);
                mime::filter_header(h, &[], true)
            })
            .unwrap_or_default(),
        Some(Section::Header(Some(part))) => part_entity(part)
            .map(|e| mime::split_header(mime::split_header(&e).1).0.to_vec())
            .unwrap_or_default(),
        Some(Section::HeaderFields(Some(part), names)) => part_entity(part)
            .map(|e| {
                let inner = mime::split_header(&e).1;
                mime::filter_header(mime::split_header(inner).0, &field_names(names), false)
            })
            .unwrap_or_default(),
        Some(Section::HeaderFieldsNot(Some(part), names)) => part_entity(part)
            .map(|e| {
                let inner = mime::split_header(&e).1;
                mime::filter_header(mime::split_header(inner).0, &field_names(names), true)
            })
            .unwrap_or_default(),
        Some(Section::Text(Some(part))) => part_entity(part)
            .map(|e| {
                let inner = mime::split_header(&e).1;
                mime::split_header(inner).1.to_vec()
            })
            .unwrap_or_default(),
    }
}

fn fetch_item(
    name: &MessageDataItemName<'static>,
    uid: u32,
    meta: &MessageMetadata,
    flags: &[Flag<'static>],
    prepared: Option<&mime::Prepared>,
    full: Option<&[u8]>,
    preview: Option<&str>,
) -> MessageDataItem<'static> {
    let size = u32::try_from(prepared.map_or(meta.size, |p| p.size)).unwrap_or(u32::MAX);
    let header: &[u8] = prepared.map_or(&[], |p| p.header.as_slice());
    let structure = || {
        prepared.map_or_else(
            || mime::body_structure(&mime::describe(b"")),
            |p| mime::body_structure(&p.structure),
        )
    };
    match name {
        MessageDataItemName::Preview { .. } => MessageDataItem::Preview(
            preview.map_or(NString::NIL, |p| mime::nstring(p.as_bytes().to_vec())),
        ),
        MessageDataItemName::Uid => {
            MessageDataItem::Uid(NonZeroU32::new(uid).expect("UIDs start at 1"))
        }
        MessageDataItemName::Flags => {
            MessageDataItem::Flags(flags.iter().cloned().map(FlagFetch::Flag).collect())
        }
        MessageDataItemName::InternalDate => {
            MessageDataItem::InternalDate(internal_date(meta.time))
        }
        MessageDataItemName::Rfc822Size => MessageDataItem::Rfc822Size(size),
        MessageDataItemName::Envelope => MessageDataItem::Envelope(mime::envelope(meta)),
        MessageDataItemName::Body => MessageDataItem::Body(structure()),
        MessageDataItemName::BodyStructure => MessageDataItem::BodyStructure(structure()),
        MessageDataItemName::Rfc822Header => MessageDataItem::Rfc822Header(mime::nstring(header)),
        MessageDataItemName::Rfc822 => {
            MessageDataItem::Rfc822(mime::nstring(full.unwrap_or_default()))
        }
        MessageDataItemName::Rfc822Text => MessageDataItem::Rfc822Text(mime::nstring(
            mime::split_header(full.unwrap_or_default()).1,
        )),
        MessageDataItemName::BodyExt {
            section, partial, ..
        } => {
            let mut data = section_bytes(section.as_ref(), header, full);
            let origin = partial.map(|(start, len)| {
                let start_i = usize::try_from(start).unwrap_or(usize::MAX).min(data.len());
                let end = start_i.saturating_add(usize::try_from(len.get()).unwrap_or(usize::MAX));
                data = data[start_i..end.min(data.len())].to_vec();
                start
            });
            MessageDataItem::BodyExt {
                section: section.clone(),
                origin,
                data: mime::nstring(data),
            }
        }
        // BINARY is not advertised, so clients do not ask for it.
        MessageDataItemName::Binary { .. } | MessageDataItemName::BinarySize { .. } => {
            MessageDataItem::Rfc822Size(size)
        }
    }
}

struct SearchCtx<'a> {
    seq: u32,
    uid: u32,
    largest_uid: u32,
    count: u32,
    meta: &'a MessageMetadata,
    flags: &'a [Flag<'static>],
}

fn contains_ci(hay: &str, needle: &[u8]) -> bool {
    let needle = String::from_utf8_lossy(needle).to_lowercase();
    hay.to_lowercase().contains(&needle)
}

fn addresses_text(list: &[crate::api::EmailAddress]) -> String {
    list.iter()
        .map(|a| format!("{} <{}>", a.name, a.address))
        .collect::<Vec<_>>()
        .join(", ")
}

impl SearchCtx<'_> {
    fn matches(&self, key: &SearchKey<'_>) -> bool {
        let m = self.meta;
        let f = self.flags;
        let date = date_of(m.time);
        match key {
            SearchKey::All | SearchKey::Old => true,
            SearchKey::Recent => false,
            SearchKey::Deleted => f.contains(&Flag::Deleted),
            SearchKey::Undeleted => !f.contains(&Flag::Deleted),
            SearchKey::New | SearchKey::Unseen => !f.contains(&Flag::Seen),
            SearchKey::Seen => f.contains(&Flag::Seen),
            SearchKey::Flagged => f.contains(&Flag::Flagged),
            SearchKey::Unflagged => !f.contains(&Flag::Flagged),
            SearchKey::Answered => f.contains(&Flag::Answered),
            SearchKey::Unanswered => !f.contains(&Flag::Answered),
            SearchKey::Draft => f.contains(&Flag::Draft),
            SearchKey::Undraft => !f.contains(&Flag::Draft),
            SearchKey::Keyword(k) => f.contains(&Flag::Keyword(k.clone())),
            SearchKey::Unkeyword(k) => !f.contains(&Flag::Keyword(k.clone())),
            SearchKey::Since(d) | SearchKey::SentSince(d) => date >= *d.as_ref(),
            SearchKey::Before(d) | SearchKey::SentBefore(d) => date < *d.as_ref(),
            SearchKey::On(d) | SearchKey::SentOn(d) => date == *d.as_ref(),
            SearchKey::Larger(n) => m.size > u64::from(*n),
            SearchKey::Smaller(n) => m.size < u64::from(*n),
            SearchKey::From(s) => contains_ci(
                &format!("{} <{}>", m.sender.name, m.sender.address),
                s.as_ref(),
            ),
            SearchKey::To(s) => contains_ci(&addresses_text(&m.to_list), s.as_ref()),
            SearchKey::Cc(s) => contains_ci(&addresses_text(&m.cc_list), s.as_ref()),
            SearchKey::Bcc(s) => contains_ci(&addresses_text(&m.bcc_list), s.as_ref()),
            SearchKey::Subject(s) => contains_ci(&m.subject, s.as_ref()),
            SearchKey::Header(name, value) => {
                let header = mime::header_from_metadata(m);
                let wanted = String::from_utf8_lossy(name.as_ref()).into_owned();
                mime::header_fields(header.as_bytes())
                    .iter()
                    .filter(|(n, _)| n.eq_ignore_ascii_case(&wanted))
                    .any(|(_, raw)| {
                        let value_part = raw.split_once(':').map_or("", |(_, v)| v);
                        contains_ci(value_part, value.as_ref())
                    })
            }
            SearchKey::Uid(set) => in_set(set, self.uid, self.largest_uid),
            SearchKey::SequenceSet(set) => in_set(set, self.seq, self.count),
            SearchKey::Not(k) => !self.matches(k),
            SearchKey::Or(a, b) => self.matches(a) || self.matches(b),
            SearchKey::And(keys) => keys.as_ref().iter().all(|k| self.matches(k)),
            // Most bodies are never downloaded, so none are searched: TEXT
            // looks at the header only, and BODY never matches.
            SearchKey::Text(s) => contains_ci(&mime::header_from_metadata(m), s.as_ref()),
            SearchKey::Body(_) => false,
            #[allow(unreachable_patterns)]
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    /// The matcher this replaced, as the reference for small inputs.
    fn backtracking(pattern: &[u8], name: &[u8]) -> bool {
        match pattern.split_first() {
            None => name.is_empty(),
            Some((b'*', rest)) => (0..=name.len()).any(|i| backtracking(rest, &name[i..])),
            Some((b'%', rest)) => (0..=name.len())
                .take_while(|&i| i == 0 || name[i - 1] != b'/')
                .any(|i| backtracking(rest, &name[i..])),
            Some((c, rest)) => name.first() == Some(c) && backtracking(rest, &name[1..]),
        }
    }

    #[test]
    fn wildcards_match_as_before_without_backtracking() {
        let alphabet = *b"a/*%";
        // Every pattern and name up to four symbols long.
        let all = |len: usize, symbols: &[u8]| -> Vec<Vec<u8>> {
            let mut out = vec![Vec::new()];
            for _ in 0..len {
                let more: Vec<Vec<u8>> = out
                    .iter()
                    .filter(|v| v.len() == out.last().unwrap().len())
                    .flat_map(|v| symbols.iter().map(move |c| [v.clone(), vec![*c]].concat()))
                    .collect();
                out.extend(more);
            }
            out
        };
        for pattern in all(4, &alphabet) {
            for name in all(4, b"a/") {
                assert_eq!(
                    wildcard_match(&pattern, &name),
                    backtracking(&pattern, &name),
                    "{:?} {:?}",
                    String::from_utf8_lossy(&pattern),
                    String::from_utf8_lossy(&name)
                );
            }
        }
        let started = std::time::Instant::now();
        let hostile = [b"*".repeat(200), b"x".to_vec()].concat();
        assert!(!wildcard_match(&hostile, &b"a".repeat(200)));
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    use super::*;

    #[test]
    fn mailbox_names_use_modified_utf7() {
        assert_eq!(encode_mailbox_name("Labels/Camping"), "Labels/Camping");
        assert_eq!(encode_mailbox_name("A&B"), "A&-B");
        // RFC 3501's example.
        assert_eq!(
            encode_mailbox_name("~peter/mail/台北/日本語"),
            "~peter/mail/&U,BTFw-/&ZeVnLIqe-"
        );
    }

    #[test]
    fn list_wildcards() {
        assert!(list_matches(b"", b"*", "Folders/A/B"));
        assert!(list_matches(b"", b"%", "Folders"));
        assert!(!list_matches(b"", b"%", "Folders/A"));
        assert!(list_matches(b"Folders/", b"%", "Folders/A"));
        assert!(list_matches(b"", b"inbox", "INBOX"));
    }
}
