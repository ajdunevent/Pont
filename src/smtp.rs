//! A small SMTP submission server on 127.0.0.1. Logins need STARTTLS
//! first, as on IMAP; GNOME Online Accounts offers only STARTTLS or TLS.

use crate::imap::BoxFuture;
use anyhow::Result;
use base64::Engine;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;

/// Larger messages are refused before they fill memory; Proton's own
/// limit is lower.
const MAX_MESSAGE: usize = 50 * 1024 * 1024;
/// RFC 5321 allows 512 bytes; this leaves room for long AUTH responses.
const MAX_COMMAND: usize = 4096;
/// Before logging in, a client gets this long in all.
const LOGIN_TIME: Duration = Duration::from_secs(60);
/// RFC 5321's suggested server timeout, for a logged-in client.
const IDLE_TIME: Duration = Duration::from_secs(5 * 60);

/// Why Pont ends a connection itself; the reply says so first.
#[derive(Debug)]
enum Stop {
    TooLong,
    TimedOut,
}

impl Stop {
    fn reply(&self) -> &'static str {
        match self {
            Stop::TooLong => "500 5.5.2 Line too long",
            Stop::TimedOut => "421 4.4.2 Timed out; closing the connection",
        }
    }
}

impl std::fmt::Display for Stop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reply())
    }
}

impl std::error::Error for Stop {}

/// Where submitted messages go.
pub trait Deliver: Send + Sync {
    fn deliver<'a>(
        &'a self,
        from: &'a str,
        to: &'a [String],
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<()>>;
}

/// How a connection finds its account: only AUTH says which one.
pub trait Accounts: Send + Sync {
    /// Where these credentials' account sends mail. `Err` says why that
    /// account cannot be served now; `Ok(None)` means no account matches.
    fn log_in(
        &self,
        user: &str,
        password: &[u8],
    ) -> std::result::Result<Option<Arc<dyn Deliver>>, &'static str>;
}

pub struct Config {
    pub accounts: Arc<dyn Accounts>,
    /// Without it, logins are accepted unencrypted; only the tests use that.
    pub tls: Option<Arc<ServerConfig>>,
}

/// A single account with fixed credentials, as the tests and the fixture
/// server use.
pub struct OneAccount {
    pub usernames: crate::identity::LoginNames,
    pub password: String,
    pub deliver: Arc<dyn Deliver>,
}

impl Accounts for OneAccount {
    fn log_in(
        &self,
        user: &str,
        password: &[u8],
    ) -> std::result::Result<Option<Arc<dyn Deliver>>, &'static str> {
        Ok(
            (self.usernames.accepts(user) && constant_time_eq(password, self.password.as_bytes()))
                .then(|| self.deliver.clone()),
        )
    }
}

pub async fn serve(listener: TcpListener, config: Arc<Config>) -> Result<()> {
    loop {
        let (socket, peer) = listener.accept().await?;
        tokio::spawn(connection(socket, peer, config.clone()));
    }
}

/// Serves one connection until it ends.
pub async fn connection(socket: TcpStream, peer: std::net::SocketAddr, config: Arc<Config>) {
    // A reply is often written in parts; without this, TCP holds each later
    // part until the client acknowledges the first, about 40 ms on Linux.
    let _ = socket.set_nodelay(true);
    if let Err(e) = session(socket, config).await {
        crate::log!("SMTP connection from {peer} ended: {e:#}");
    }
}

enum Next {
    Quit,
    StartTls,
}

struct State {
    login_deadline: tokio::time::Instant,
    /// Where the logged-in account sends mail.
    deliver: Option<Arc<dyn Deliver>>,
    from: Option<String>,
    to: Vec<String>,
}

async fn session(socket: TcpStream, config: Arc<Config>) -> Result<()> {
    let login_deadline = tokio::time::Instant::now() + LOGIN_TIME;
    let mut state = State {
        login_deadline,
        deliver: None,
        from: None,
        to: Vec::new(),
    };
    let mut plain = BufReader::new(socket);
    plain
        .get_mut()
        .write_all(b"220 127.0.0.1 Pont ESMTP ready\r\n")
        .await?;
    let secure = config.tls.is_none();
    let next = run(&mut plain, &config, &mut state, secure).await;
    match stopped(&mut plain, next).await? {
        Next::Quit => Ok(()),
        Next::StartTls => {
            let Some(tls) = config.tls.clone() else {
                return Ok(());
            };
            // RFC 3207: anything the client sent before the handshake is
            // discarded.
            let socket = plain.into_inner();
            let tls = TlsAcceptor::from(tls).accept(socket).await?;
            let mut secured = BufReader::new(tls);
            // RFC 3207: the session starts over after the handshake.
            state = State {
                login_deadline,
                deliver: None,
                from: None,
                to: Vec::new(),
            };
            let next = run(&mut secured, &config, &mut state, true).await;
            stopped(&mut secured, next).await?;
            Ok(())
        }
    }
}

/// Says why, when Pont itself ends the connection.
async fn stopped<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut BufReader<S>,
    next: Result<Next>,
) -> Result<Next> {
    match next {
        Err(e) => match e.downcast_ref::<Stop>() {
            Some(stop) => {
                let _ = reply(stream.get_mut(), stop.reply()).await;
                Ok(Next::Quit)
            }
            None => Err(e),
        },
        ok => ok,
    }
}

async fn reply<S: AsyncWrite + Unpin>(stream: &mut S, text: &str) -> Result<()> {
    stream.write_all(text.as_bytes()).await?;
    stream.write_all(b"\r\n").await?;
    stream.flush().await?;
    Ok(())
}

/// None when the client has gone. Clients often hang up without TLS's
/// close_notify, which rustls reports as an unexpected EOF.
async fn read_line<S: AsyncRead + Unpin>(
    stream: &mut BufReader<S>,
    deadline: tokio::time::Instant,
) -> Result<Option<String>> {
    let line = match read_limited(stream, MAX_COMMAND, deadline).await {
        Ok(None) => return Ok(None),
        Ok(Some((_, true))) => return Err(Stop::TooLong.into()),
        Ok(Some((line, false))) => line,
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => return Err(Stop::TimedOut.into()),
        Err(e) => return Err(e.into()),
    };
    let text = String::from_utf8_lossy(&line);
    Ok(Some(text.trim_end_matches(['\r', '\n']).to_owned()))
}

/// One line, through its newline, keeping at most `max` bytes and
/// discarding the rest, so a line without end cannot fill memory. The flag
/// is set when bytes were discarded; None at the end of the stream.
async fn read_limited<S: AsyncRead + Unpin>(
    stream: &mut BufReader<S>,
    max: usize,
    deadline: tokio::time::Instant,
) -> std::io::Result<Option<(Vec<u8>, bool)>> {
    let read = async {
        let mut line = Vec::new();
        let mut truncated = false;
        loop {
            let buf = stream.fill_buf().await?;
            if buf.is_empty() {
                return Ok((!line.is_empty() || truncated).then_some((line, truncated)));
            }
            let (chunk, done) = match buf.iter().position(|b| *b == b'\n') {
                Some(i) => (&buf[..=i], true),
                None => (buf, false),
            };
            let room = max.saturating_sub(line.len());
            if chunk.len() > room {
                truncated = true;
            }
            line.extend_from_slice(&chunk[..chunk.len().min(room)]);
            let used = chunk.len();
            stream.consume(used);
            if done {
                return Ok(Some((line, truncated)));
            }
        }
    };
    tokio::time::timeout_at(deadline, read)
        .await
        .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
}

fn decode(text: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .ok()
}

type Login = std::result::Result<Option<Arc<dyn Deliver>>, &'static str>;

fn check(config: &Config, user: &[u8], pass: &[u8]) -> Login {
    config.accounts.log_in(&String::from_utf8_lossy(user), pass)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The address inside "FROM:<addr> params" or "TO:<addr>".
fn path(arg: &str, prefix: &str) -> Option<String> {
    let rest = arg
        .get(..prefix.len())?
        .eq_ignore_ascii_case(prefix)
        .then(|| &arg[prefix.len()..])?;
    let rest = rest.trim_start();
    let inner = rest.strip_prefix('<')?;
    let end = inner.find('>')?;
    Some(inner[..end].to_owned())
}

async fn auth<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut BufReader<S>,
    config: &Config,
    arg: &str,
    deadline: tokio::time::Instant,
) -> Result<Login> {
    let mut words = arg.split_whitespace();
    let mechanism = words.next().unwrap_or("").to_ascii_uppercase();
    let initial = words.next().map(str::to_owned);
    match mechanism.as_str() {
        "PLAIN" => {
            let response = match initial {
                Some(r) => r,
                None => {
                    reply(stream.get_mut(), "334 ").await?;
                    read_line(stream, deadline).await?.unwrap_or_default()
                }
            };
            let Some(data) = decode(&response) else {
                return Ok(Ok(None));
            };
            let mut fields = data.split(|b| *b == 0);
            let (_, user, pass) = (fields.next(), fields.next(), fields.next());
            Ok(match (user, pass) {
                (Some(u), Some(p)) => check(config, u, p),
                _ => Ok(None),
            })
        }
        "LOGIN" => {
            let user = match initial {
                Some(u) => u,
                None => {
                    reply(stream.get_mut(), "334 VXNlcm5hbWU6").await?;
                    read_line(stream, deadline).await?.unwrap_or_default()
                }
            };
            reply(stream.get_mut(), "334 UGFzc3dvcmQ6").await?;
            let pass = read_line(stream, deadline).await?.unwrap_or_default();
            Ok(match (decode(&user), decode(&pass)) {
                (Some(u), Some(p)) => check(config, &u, &p),
                _ => Ok(None),
            })
        }
        _ => Ok(Ok(None)),
    }
}

/// Reads DATA up to the lone dot, undoing dot-stuffing. None if too big.
async fn read_data<S: AsyncRead + Unpin>(stream: &mut BufReader<S>) -> Result<Option<Vec<u8>>> {
    let mut data = Vec::new();
    let mut too_big = false;
    loop {
        // The limit counts the line being read, so one line without end
        // cannot get past it.
        // Once too big, lines are only checked for the closing dot.
        let room = if too_big {
            3
        } else {
            (MAX_MESSAGE + 3).saturating_sub(data.len())
        };
        let deadline = tokio::time::Instant::now() + IDLE_TIME;
        let (line, truncated) = match read_limited(stream, room, deadline).await {
            Ok(Some(read)) => read,
            Ok(None) => anyhow::bail!("the connection closed during DATA"),
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => return Err(Stop::TimedOut.into()),
            Err(e) => return Err(e.into()),
        };
        too_big |= truncated;
        let content = line.strip_suffix(b"\n").unwrap_or(&line);
        let content = content.strip_suffix(b"\r").unwrap_or(content);
        if content == b"." && !truncated {
            break;
        }
        if too_big {
            continue;
        }
        let content = content.strip_prefix(b".").unwrap_or(content);
        data.extend_from_slice(content);
        data.extend_from_slice(b"\r\n");
        too_big = data.len() > MAX_MESSAGE;
    }
    Ok((!too_big).then_some(data))
}

async fn run<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut BufReader<S>,
    config: &Config,
    state: &mut State,
    secure: bool,
) -> Result<Next> {
    loop {
        let deadline = if state.deliver.is_some() {
            tokio::time::Instant::now() + IDLE_TIME
        } else {
            state.login_deadline
        };
        let Some(line) = read_line(stream, deadline).await? else {
            return Ok(Next::Quit);
        };
        let (verb, arg) = line.split_once(' ').unwrap_or((&line, ""));
        let verb = verb.to_ascii_uppercase();
        let out = stream.get_mut();
        match verb.as_str() {
            "EHLO" => {
                let mut lines = vec!["250-127.0.0.1", "250-8BITMIME", "250-PIPELINING"];
                if secure {
                    lines.push("250 AUTH PLAIN LOGIN");
                } else {
                    lines.push("250 STARTTLS");
                }
                reply(out, &lines.join("\r\n")).await?;
            }
            "HELO" => reply(out, "250 127.0.0.1").await?,
            "STARTTLS" if !secure => {
                reply(out, "220 2.0.0 Ready to start TLS").await?;
                return Ok(Next::StartTls);
            }
            "STARTTLS" => reply(out, "503 5.5.1 TLS is already on").await?,
            "AUTH" | "MAIL" if !secure => {
                reply(out, "530 5.7.0 Must issue a STARTTLS command first").await?;
            }
            "AUTH" if state.deliver.is_some() => {
                reply(out, "503 5.5.1 Already authenticated").await?
            }
            "AUTH" => match auth(stream, config, arg, state.login_deadline).await? {
                Ok(Some(deliver)) => {
                    state.deliver = Some(deliver);
                    reply(stream.get_mut(), "235 2.7.0 Authentication successful").await?;
                }
                Ok(None) => {
                    reply(
                        stream.get_mut(),
                        "535 5.7.8 Wrong name or password; the password is on the account's page in Pont",
                    )
                    .await?;
                }
                // The account exists but cannot send now: a temporary
                // failure, so the client tries again later.
                Err(reason) => reply(stream.get_mut(), &format!("454 4.7.0 {reason}")).await?,
            },
            "MAIL" if state.deliver.is_none() => {
                reply(out, "530 5.7.0 Authentication required").await?
            }
            "MAIL" => match path(arg, "FROM:") {
                Some(from) => {
                    state.from = Some(from);
                    state.to.clear();
                    reply(out, "250 2.1.0 OK").await?;
                }
                None => reply(out, "501 5.5.4 Syntax: MAIL FROM:<address>").await?,
            },
            "RCPT" if state.from.is_none() => reply(out, "503 5.5.1 MAIL first").await?,
            "RCPT" => match path(arg, "TO:") {
                Some(to) if !to.is_empty() => {
                    state.to.push(to);
                    reply(out, "250 2.1.5 OK").await?;
                }
                _ => reply(out, "501 5.5.4 Syntax: RCPT TO:<address>").await?,
            },
            "DATA" if state.to.is_empty() => reply(out, "503 5.5.1 RCPT first").await?,
            "DATA" => {
                reply(out, "354 End data with <CR><LF>.<CR><LF>").await?;
                let data = read_data(stream).await?;
                let from = state.from.take().unwrap_or_default();
                let to = std::mem::take(&mut state.to);
                let answer = match data {
                    None => "552 5.3.4 The message is too large".to_owned(),
                    Some(data) => match state
                        .deliver
                        .clone()
                        .expect("MAIL needs a login")
                        .deliver(&from, &to, &data)
                        .await
                    {
                        Ok(()) => "250 2.0.0 Sent".to_owned(),
                        Err(e) if e.downcast_ref::<crate::send::StillSending>().is_some() => {
                            format!("451 4.4.0 {e}")
                        }
                        Err(e) => {
                            crate::log!("Sending failed: {e:#}");
                            let reason = format!("{e:#}").replace(['\r', '\n'], " ");
                            format!("554 5.0.0 Pont could not send this message: {reason}")
                        }
                    },
                };
                reply(stream.get_mut(), &answer).await?;
            }
            "RSET" => {
                state.from = None;
                state.to.clear();
                reply(out, "250 2.0.0 OK").await?;
            }
            "NOOP" => reply(out, "250 2.0.0 OK").await?,
            "QUIT" => {
                reply(out, "221 2.0.0 Bye").await?;
                return Ok(Next::Quit);
            }
            _ => reply(out, "502 5.5.2 Command not recognized").await?,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::io::AsyncReadExt;

    /// From, recipients and data per delivery.
    type Delivery = (String, Vec<String>, Vec<u8>);

    #[derive(Default)]
    struct Record(Mutex<Vec<Delivery>>);

    impl Deliver for Record {
        fn deliver<'a>(
            &'a self,
            from: &'a str,
            to: &'a [String],
            data: &'a [u8],
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                self.0
                    .lock()
                    .unwrap()
                    .push((from.to_owned(), to.to_vec(), data.to_vec()));
                Ok(())
            })
        }
    }

    #[test]
    fn paths() {
        assert_eq!(path("FROM:<a@b> SIZE=10", "FROM:").as_deref(), Some("a@b"));
        assert_eq!(path("to: <c@d>", "TO:").as_deref(), Some("c@d"));
        assert_eq!(path("FROM:a@b", "FROM:"), None);
    }

    #[tokio::test]
    async fn submits_a_message() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let record = Arc::new(Record::default());
        let config = Arc::new(Config {
            accounts: Arc::new(OneAccount {
                usernames: crate::identity::LoginNames::new(vec!["u@x".into()]),
                password: "p".into(),
                deliver: record.clone(),
            }),
            tls: None,
        });
        tokio::spawn(serve(listener, config));

        let mut s = TcpStream::connect(addr).await.unwrap();
        let plain = base64::engine::general_purpose::STANDARD.encode(b"\0u@x\0p");
        let script = format!(
            "EHLO me\r\nAUTH PLAIN {plain}\r\nMAIL FROM:<u@x>\r\nRCPT TO:<a@y>\r\nRCPT TO:<b@y>\r\nDATA\r\nSubject: hi\r\n\r\n..dotted\r\nbody\r\n.\r\nQUIT\r\n"
        );
        s.write_all(script.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert!(out.contains("235 2.7.0"), "{out}");
        assert!(out.contains("250 2.0.0 Sent"), "{out}");
        let got = record.0.lock().unwrap();
        assert_eq!(got[0].0, "u@x");
        assert_eq!(got[0].1, vec!["a@y", "b@y"]);
        assert_eq!(got[0].2, b"Subject: hi\r\n\r\n.dotted\r\nbody\r\n");
    }

    /// Two accounts and one that is turned off.
    struct Several(Arc<Record>, Arc<Record>);

    impl Accounts for Several {
        fn log_in(
            &self,
            user: &str,
            password: &[u8],
        ) -> std::result::Result<Option<Arc<dyn Deliver>>, &'static str> {
            Ok(match (user, password) {
                ("one@x", b"p1") => Some(self.0.clone()),
                ("two@x", b"p2") => Some(self.1.clone()),
                ("three@x", b"p3") => return Err("This account is turned off in Pont."),
                _ => None,
            })
        }
    }

    #[tokio::test]
    async fn mail_goes_out_through_the_account_that_logged_in() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (one, two) = (Arc::new(Record::default()), Arc::new(Record::default()));
        let config = Arc::new(Config {
            accounts: Arc::new(Several(one.clone(), two.clone())),
            tls: None,
        });
        tokio::spawn(serve(listener, config));

        let session = |login: &'static [u8]| async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let plain = base64::engine::general_purpose::STANDARD.encode(login);
            let script = format!(
                "EHLO me\r\nAUTH PLAIN {plain}\r\nMAIL FROM:<f@x>\r\nRCPT TO:<a@y>\r\nDATA\r\nhi\r\n.\r\nQUIT\r\n"
            );
            s.write_all(script.as_bytes()).await.unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            out
        };
        assert!(session(b"\0two@x\0p2").await.contains("250 2.0.0 Sent"));
        assert!(session(b"\0one@x\0p2").await.contains("535 "));
        let off = session(b"\0three@x\0p3").await;
        assert!(
            off.contains("454 4.7.0 This account is turned off in Pont.\r\n"),
            "{off}"
        );
        assert!(one.0.lock().unwrap().is_empty());
        assert_eq!(two.0.lock().unwrap().len(), 1);
    }

    async fn start_plain() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = Arc::new(Config {
            accounts: Arc::new(OneAccount {
                usernames: crate::identity::LoginNames::new(vec!["u@x".into()]),
                password: "p".into(),
                deliver: Arc::new(Record::default()),
            }),
            tls: None,
        });
        tokio::spawn(serve(listener, config));
        addr
    }

    #[tokio::test]
    async fn a_command_line_too_long_ends_the_connection() {
        let mut s = TcpStream::connect(start_plain().await).await.unwrap();
        let long = format!("EHLO {}\r\nNOOP\r\n", "x".repeat(10_000));
        s.write_all(long.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert!(out.ends_with("500 5.5.2 Line too long\r\n"), "{out}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_does_not_log_in_is_timed_out() {
        let mut s = TcpStream::connect(start_plain().await).await.unwrap();
        s.write_all(b"EHLO me\r\n").await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert!(
            out.ends_with("421 4.4.2 Timed out; closing the connection\r\n"),
            "{out}"
        );
    }

    #[tokio::test]
    async fn lines_are_read_only_up_to_the_limit() {
        let far = tokio::time::Instant::now() + Duration::from_secs(60);
        let mut r = BufReader::with_capacity(4, &b"abcdefgh\nij\nkl"[..]);
        assert_eq!(
            read_limited(&mut r, 3, far).await.unwrap(),
            Some((b"abc".to_vec(), true))
        );
        assert_eq!(
            read_limited(&mut r, 3, far).await.unwrap(),
            Some((b"ij\n".to_vec(), false))
        );
        assert_eq!(
            read_limited(&mut r, 3, far).await.unwrap(),
            Some((b"kl".to_vec(), false))
        );
        assert_eq!(read_limited(&mut r, 3, far).await.unwrap(), None);
    }

    struct Busy;

    impl Deliver for Busy {
        fn deliver<'a>(
            &'a self,
            _: &'a str,
            _: &'a [String],
            _: &'a [u8],
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async { Err(crate::send::StillSending.into()) })
        }
    }

    #[tokio::test]
    async fn a_send_still_in_progress_is_a_temporary_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = Arc::new(Config {
            accounts: Arc::new(OneAccount {
                usernames: crate::identity::LoginNames::new(vec!["u@x".into()]),
                password: "p".into(),
                deliver: Arc::new(Busy),
            }),
            tls: None,
        });
        tokio::spawn(serve(listener, config));

        let mut s = TcpStream::connect(addr).await.unwrap();
        let plain = base64::engine::general_purpose::STANDARD.encode(b"\0u@x\0p");
        let script = format!(
            "EHLO me\r\nAUTH PLAIN {plain}\r\nMAIL FROM:<u@x>\r\nRCPT TO:<a@y>\r\nDATA\r\nSubject: hi\r\n\r\nbody\r\n.\r\nQUIT\r\n"
        );
        s.write_all(script.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert!(out.contains("451 4.4.0 Still sending"), "{out}");
        assert!(!out.contains("250 2.0.0 Sent"), "{out}");
    }
}
