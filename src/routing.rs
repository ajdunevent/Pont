//! Bridge's alternative routing (internal/dialer/dialer_proxy*.go): when
//! Proton cannot be reached and the user allows it, Pont asks public
//! DNS-over-HTTPS resolvers for Proton's list of proxies and uses the first
//! that answers, for a day. Proxies present self-signed certificates, so
//! they are trusted by their pinned keys alone (`pinning::PinsOnly`).

use anyhow::{Context, Result, anyhow, bail};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

/// Bridge's `proxyQuery`: a TXT record listing the proxies' host names.
const QUERY: &str = "dMFYGSLTQOJXXI33ONVQWS3BOMNUA.protonpro.xyz";
/// Tried in order, stopping at the first that lists proxies, so later ones
/// are asked only when earlier ones are blocked or down. Bridge's
/// `DoHProviders` come first; the rest are the public addresses of
/// members of Mozilla's Trusted Recursive Resolver programme, for places
/// that block Bridge's three.
const PROVIDERS: [&str; 6] = [
    "https://dns11.quad9.net/dns-query",
    "https://dns11.quad9.net:5053/dns-query",
    "https://dns.google/dns-query",
    "https://cloudflare-dns.com/dns-query",
    "https://dns.nextdns.io/dns-query",
    "https://private.canadianshield.cira.ca/dns-query",
];
/// How long a proxy is used before Proton is tried directly again.
const USE_FOR: Duration = Duration::from_secs(24 * 60 * 60);
/// Lookups closer together than this reuse the last outcome.
const LOOKUP_WAIT: Duration = Duration::from_secs(5);
/// Bridge's timeouts, generous for the slow connections alternative
/// routing is most needed on.
const TIMEOUT: Duration = Duration::from_secs(20);

/// The API's host, which requests through a proxy still name.
pub const API_HOST: &str = "mail-api.proton.me";

pub static ROUTER: LazyLock<Router> = LazyLock::new(Router::default);

#[derive(Default)]
pub struct Router {
    allowed: AtomicBool,
    proxy: Mutex<Option<(String, Instant)>>,
    /// Bumped when Pont starts or stops using a proxy, for the window.
    changed: tokio::sync::watch::Sender<u64>,
    last_lookup: Mutex<Option<Instant>>,
    finding: tokio::sync::Mutex<()>,
}

impl Router {
    /// Off by default. Turning it off returns to Proton
    /// directly at once.
    pub fn set_allowed(&self, on: bool) {
        self.allowed.store(on, Ordering::SeqCst);
        if !on {
            self.set_proxy(None);
        }
    }

    fn set_proxy(&self, proxy: Option<String>) {
        let mut current = self.proxy.lock().expect("proxy lock");
        let changed = current.as_ref().map(|(h, _)| h) != proxy.as_ref();
        *current = proxy.map(|h| (h, Instant::now()));
        drop(current);
        if changed {
            self.changed.send_modify(|n| *n += 1);
        }
    }

    pub fn watch(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changed.subscribe()
    }

    pub fn allowed(&self) -> bool {
        self.allowed.load(Ordering::SeqCst)
    }

    /// The proxy in use, if any; after a day Proton is tried directly.
    pub fn proxy(&self) -> Option<String> {
        let expired = self
            .proxy
            .lock()
            .expect("proxy lock")
            .as_ref()
            .is_some_and(|(_, since)| since.elapsed() > USE_FOR);
        if expired {
            self.set_proxy(None);
        }
        self.proxy
            .lock()
            .expect("proxy lock")
            .as_ref()
            .map(|(host, _)| host.clone())
    }

    /// Whether requests should be retried after a connection to Proton
    /// failed, as in Bridge's `findReachableServer`. Proton itself is pinged
    /// while the proxy list is fetched; if Proton answers, the failure was
    /// passing and no proxy is used.
    pub async fn switch(&self, direct: &reqwest::Client, proxied: &reqwest::Client) -> bool {
        if !self.allowed() {
            return false;
        }
        let before = self.proxy();
        let _finding = self.finding.lock().await;
        // Another request may have switched while this one waited.
        if self.proxy() != before {
            return true;
        }
        {
            let mut last = self.last_lookup.lock().expect("lookup lock");
            if last.is_some_and(|t| t.elapsed() < LOOKUP_WAIT) {
                return false;
            }
            *last = Some(Instant::now());
        }
        let api = format!("https://{API_HOST}");
        let (reachable, proxies) = tokio::join!(ping(direct, &api), lookup());
        if reachable {
            self.set_proxy(None);
            return false;
        }
        let proxies = match proxies {
            Ok(p) => p,
            Err(e) => {
                crate::log!("Finding a proxy failed: {e:#}");
                return false;
            }
        };
        for host in proxies {
            if ping(proxied, &format!("https://{host}")).await {
                crate::log!("Proton is unreachable; using a proxy for the next 24 hours");
                self.set_proxy(Some(host));
                return true;
            }
        }
        crate::log!("Proton is unreachable and no proxy answered");
        false
    }
}

/// Whether `base` answers Proton's ping route.
async fn ping(client: &reqwest::Client, base: &str) -> bool {
    client
        .get(format!("{base}/tests/ping"))
        .header(reqwest::header::HOST, API_HOST)
        .timeout(TIMEOUT)
        .send()
        .await
        .is_ok_and(|r| r.status().is_success())
}

/// The proxies' host names, from the first resolver that answers.
pub async fn lookup() -> Result<Vec<String>> {
    let client = reqwest::Client::builder()
        .timeout(TIMEOUT)
        .build()
        .context("creating the DNS-over-HTTPS client")?;
    let query = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        dns_query(QUERY),
    );
    let mut last = anyhow!("no resolver to ask");
    for provider in PROVIDERS {
        let answer = async {
            let resp = client
                .get(format!("{provider}?dns={query}"))
                .header(reqwest::header::ACCEPT, "application/dns-message")
                .send()
                .await?
                .error_for_status()?;
            let body = resp.bytes().await?;
            txt_records(&body)
        };
        match answer.await {
            Ok(hosts) if !hosts.is_empty() => return Ok(hosts),
            Ok(_) => last = anyhow!("{provider} listed no proxies"),
            Err(e) => last = e.context(format!("asking {provider}")),
        }
    }
    Err(last)
}

/// An RFC 1035 query for `name`'s TXT records, ID 0 as RFC 8484 suggests.
fn dns_query(name: &str) -> Vec<u8> {
    // ID, flags (recursion desired), one question, no other records.
    let mut msg = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        msg.push(u8::try_from(label.len()).expect("a short label"));
        msg.extend_from_slice(label.as_bytes());
    }
    // End of name; type TXT (16); class IN (1).
    msg.extend_from_slice(&[0, 0, 16, 0, 1]);
    msg
}

/// The text of every TXT answer in a DNS response.
fn txt_records(msg: &[u8]) -> Result<Vec<String>> {
    let byte = |i: usize| {
        msg.get(i)
            .copied()
            .ok_or_else(|| anyhow!("a short DNS reply"))
    };
    let u16_at =
        |i: usize| Ok::<_, anyhow::Error>(u16::from(byte(i)?) << 8 | u16::from(byte(i + 1)?));
    if byte(3)? & 0x0f != 0 {
        bail!("the resolver reported error {}", byte(3)? & 0x0f);
    }
    let questions = u16_at(4)?;
    let answers = u16_at(6)?;
    // Skips a name, compressed or not.
    let skip_name = |mut i: usize| -> Result<usize> {
        loop {
            let len = byte(i)?;
            if len & 0xc0 == 0xc0 {
                return Ok(i + 2);
            }
            if len == 0 {
                return Ok(i + 1);
            }
            i += 1 + usize::from(len);
        }
    };
    let mut i = 12;
    for _ in 0..questions {
        i = skip_name(i)? + 4;
    }
    let mut out = Vec::new();
    for _ in 0..answers {
        i = skip_name(i)?;
        let kind = u16_at(i)?;
        let len = usize::from(u16_at(i + 8)?);
        let data = msg
            .get(i + 10..i + 10 + len)
            .ok_or_else(|| anyhow!("a short DNS reply"))?;
        i += 10 + len;
        if kind != 16 {
            continue;
        }
        let mut j = 0;
        while j < data.len() {
            let n = usize::from(data[j]);
            let text = data
                .get(j + 1..j + 1 + n)
                .ok_or_else(|| anyhow!("a short TXT record"))?;
            out.push(String::from_utf8_lossy(text).into_owned());
            j += 1 + n;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run by hand: every resolver must list Proton's proxies.
    #[tokio::test]
    #[ignore]
    async fn live_every_resolver_answers() {
        let client = reqwest::Client::builder().timeout(TIMEOUT).build().unwrap();
        let query = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            dns_query(QUERY),
        );
        let mut failed = Vec::new();
        for provider in PROVIDERS {
            let answer = async {
                let body = client
                    .get(format!("{provider}?dns={query}"))
                    .header(reqwest::header::ACCEPT, "application/dns-message")
                    .send()
                    .await?
                    .bytes()
                    .await?;
                txt_records(&body)
            };
            match answer.await {
                Ok(hosts) if !hosts.is_empty() => println!("{provider}: {hosts:?}"),
                other => {
                    println!("{provider}: FAILED {other:?}");
                    failed.push(provider);
                }
            }
        }
        // Some networks block a resolver; at least one must answer.
        assert!(failed.len() < PROVIDERS.len());
    }

    #[test]
    fn query_and_answer_round_trip() {
        let query = dns_query("a.example");
        assert_eq!(
            query,
            [
                0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 7, b'e', b'x', b'a', b'm', b'p', b'l',
                b'e', 0, 0, 16, 0, 1
            ]
        );
        // The reply repeats the question, then two TXT answers whose names
        // point back at it, as resolvers compress them.
        let mut reply = query.clone();
        reply[2] = 0x81;
        reply[3] = 0x80;
        reply[7] = 2;
        for text in ["proxy-one.example", "proxy-two.example"] {
            reply.extend_from_slice(&[0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60]);
            let len = u16::try_from(text.len() + 1).unwrap();
            reply.extend_from_slice(&len.to_be_bytes());
            reply.push(u8::try_from(text.len()).unwrap());
            reply.extend_from_slice(text.as_bytes());
        }
        assert_eq!(
            txt_records(&reply).unwrap(),
            ["proxy-one.example", "proxy-two.example"]
        );
        // A truncated reply is an error, not a panic.
        assert!(txt_records(&reply[..reply.len() - 3]).is_err());
        // A resolver error is reported.
        reply[3] = 0x83;
        assert!(txt_records(&reply).is_err());
    }
}
