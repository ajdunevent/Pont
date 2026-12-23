//! Commands a client sends before the STARTTLS handshake are discarded,
//! not run once the connection is encrypted (RFC 3501 6.2.1).

mod common;

use common::Fake;
use pont::imap::{self, Front, OneAccount, Shared};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

/// A server with TLS; returns its address and certificate.
async fn start() -> (std::net::SocketAddr, String) {
    let (cert, key) = pont::tls::new_certificate().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let front = Arc::new(Front {
        accounts: Arc::new(OneAccount {
            shared: Arc::new(Shared {
                store: common::new_store(),
                backend: Arc::new(Fake::new()),
            }),
            usernames: pont::identity::LoginNames::new(vec!["u".into()]),
            password: "p".into(),
        }),
        tls: Some(pont::tls::server_config(&cert, &key).unwrap()),
    });
    tokio::spawn(imap::serve(listener, front));
    (addr, cert)
}

#[tokio::test]
async fn large_literals_are_refused_before_starttls() {
    let (addr, _) = start().await;
    let mut socket = TcpStream::connect(addr).await.unwrap();
    let mut r = BufReader::new(&mut socket);
    let mut line = String::new();
    r.read_line(&mut line).await.unwrap();
    r.get_mut()
        .write_all(b"a LOGIN {100000}\r\n")
        .await
        .unwrap();
    line.clear();
    r.read_line(&mut line).await.unwrap();
    assert!(!line.starts_with('+'), "{line}");
    assert!(
        line.starts_with("a BAD") || line.starts_with("a NO"),
        "{line}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_client_that_does_not_log_in_is_timed_out() {
    let (addr, _) = start().await;
    let mut socket = TcpStream::connect(addr).await.unwrap();
    let mut out = String::new();
    socket.read_to_string(&mut out).await.unwrap();
    assert!(out.contains("* BYE Took too long to log in"), "{out}");
}

#[tokio::test]
async fn commands_pipelined_before_the_handshake_are_dropped() {
    let (addr, cert) = start().await;

    let mut socket = TcpStream::connect(addr).await.unwrap();
    let mut greeting = [0u8; 1024];
    let n = socket.read(&mut greeting).await.unwrap();
    assert!(greeting[..n].starts_with(b"* OK"));
    // One write: an attacker able to inject plaintext would add the LOGIN.
    socket
        .write_all(b"a STARTTLS\r\nb LOGIN u p\r\n")
        .await
        .unwrap();
    let mut reply = Vec::new();
    while !reply.ends_with(b"\r\n") {
        let mut byte = [0u8; 1];
        socket.read_exact(&mut byte).await.unwrap();
        reply.push(byte[0]);
    }
    assert!(
        reply.starts_with(b"a OK"),
        "{}",
        String::from_utf8_lossy(&reply)
    );

    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(cert.as_bytes()).unwrap())
        .unwrap();
    let provider = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider();
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), socket)
        .await
        .unwrap();
    let (r, mut w) = tokio::io::split(tls);
    let mut r = BufReader::new(r);
    w.write_all(b"c NOOP\r\n").await.unwrap();
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(5), r.read_line(&mut line))
            .await
            .expect("a reply in time")
            .unwrap();
        let done = line.starts_with("c ");
        lines.push(line);
        if done {
            break;
        }
    }
    assert!(lines.iter().all(|l| !l.starts_with("b ")), "{lines:?}");
    assert!(lines.last().unwrap().starts_with("c OK"), "{lines:?}");
    // Still not logged in: a command needing a login is refused.
    w.write_all(b"d SELECT INBOX\r\n").await.unwrap();
    let mut line = String::new();
    r.read_line(&mut line).await.unwrap();
    assert!(
        line.starts_with("d BAD") || line.starts_with("d NO"),
        "{line}"
    );
}
