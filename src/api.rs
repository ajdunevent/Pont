//! Proton does not document this API for outside clients. Endpoints, field
//! names and behaviour follow go-proton-api, which Proton Mail Bridge uses:
//! https://github.com/ProtonMail/go-proton-api

use anyhow::{Context, Result};
use base64::Engine;
use proton_crypto_account::keys::LockedKey;
use proton_crypto_account::salts::Salt;
use reqwest::header::HeaderValue;
use reqwest::{Method, RequestBuilder, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc::UnboundedSender;

/// Bridge's API address (internal/constants). go-proton-api's default is
/// mail.proton.me/api; Bridge's TLS pins and alternative routing are made
/// for this one.
const HOST: &str = "https://mail-api.proton.me";
const COOKIE_URL: &str = "https://mail-api.proton.me";

/// Any other "Code" in a response body is an error.
const CODE_OK: i64 = 1000;
/// Several results, each with its own code.
const CODE_MULTI: i64 = 1001;

pub const CODE_HUMAN_VERIFICATION: i64 = 9001;
pub const CODE_PAID_PLAN_REQUIRED: i64 = 10004;
pub const CODE_PASSWORD_WRONG: i64 = 8002;
/// The app-version header names a product Proton does not recognise.
pub const CODE_UNKNOWN_PRODUCT: i64 = 2064;

/// Proton's page-size limit (go-proton-api's `maxPageSize`).
pub const MAX_PAGE_SIZE: u32 = 150;

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: i64,
    pub message: String,
    pub details: Value,
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Proton API error {} (HTTP {}): {}",
            self.code,
            self.status.as_u16(),
            self.message
        )
    }
}

impl std::error::Error for ApiError {}

#[derive(Debug, Clone, Deserialize)]
pub struct HumanVerification {
    #[serde(rename = "HumanVerificationMethods")]
    pub methods: Vec<String>,
    #[serde(rename = "HumanVerificationToken")]
    pub token: String,
}

impl HumanVerification {
    /// Bridge's URL format (internal/hv/hv_default.go).
    pub fn url(&self) -> String {
        reqwest::Url::parse_with_params(
            "https://verify.proton.me/",
            [
                ("methods", self.methods.join(",")),
                ("token", self.token.clone()),
            ],
        )
        .expect("a valid base URL")
        .into()
    }
}

impl ApiError {
    pub fn human_verification(&self) -> Option<HumanVerification> {
        if self.code != CODE_HUMAN_VERIFICATION {
            return None;
        }
        serde_json::from_value(self.details.clone()).ok()
    }

    /// go-proton-api drops the session when a refresh is refused with
    /// either status.
    pub fn session_ended(&self) -> bool {
        matches!(
            self.status,
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
        )
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AuthInfo {
    pub version: u8,
    pub modulus: String,
    pub server_ephemeral: String,
    pub salt: String,
    #[serde(rename = "SRPSession")]
    pub srp_session: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
struct AuthReq<'a> {
    username: &'a str,
    client_ephemeral: &'a str,
    client_proof: &'a str,
    #[serde(rename = "SRPSession")]
    srp_session: &'a str,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Auth {
    #[serde(rename = "UID")]
    pub uid: String,
    pub access_token: String,
    pub refresh_token: String,
    pub server_proof: String,
    #[serde(rename = "2FA")]
    pub two_factor: TwoFactor,
    pub password_mode: u8,
}

pub const TWO_PASSWORD_MODE: u8 = 2;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct TwoFactor {
    /// Bit set: 1 is TOTP, 2 is a security key.
    pub enabled: u8,
}

impl TwoFactor {
    pub fn totp(&self) -> bool {
        self.enabled & 1 != 0
    }

    pub fn security_key(&self) -> bool {
        self.enabled & 2 != 0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tokens {
    pub uid: String,
    pub access: String,
    pub refresh: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct User {
    pub name: String,
    pub keys: Vec<LockedKey>,
    /// Bit set of the products the account pays for.
    pub subscribed: u32,
}

impl User {
    /// Bit 1 is Mail: a paid Mail account reports `Subscribed` 1.
    pub fn has_paid_mail(&self) -> bool {
        self.subscribed & 1 != 0
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Address {
    #[serde(rename = "ID")]
    pub id: String,
    pub email: String,
    pub keys: Vec<LockedKey>,
    /// 1 if the address may send.
    #[serde(default)]
    pub send: u8,
    /// 1 if the address is enabled.
    #[serde(default)]
    pub status: u8,
    #[serde(default)]
    pub display_name: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct EmailAddress {
    pub name: String,
    pub address: String,
}

/// The fields Pont reads from a message-list entry. The store keeps the
/// entry's full JSON.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct MessageMetadata {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "AddressID")]
    pub address_id: String,
    #[serde(rename = "ConversationID")]
    pub conversation_id: String,
    #[serde(rename = "ExternalID")]
    pub external_id: Option<String>,
    #[serde(rename = "LabelIDs")]
    pub label_ids: Vec<String>,
    pub subject: String,
    pub sender: EmailAddress,
    pub to_list: Vec<EmailAddress>,
    #[serde(rename = "CCList")]
    pub cc_list: Vec<EmailAddress>,
    #[serde(rename = "BCCList")]
    pub bcc_list: Vec<EmailAddress>,
    pub time: i64,
    pub size: u64,
    pub unread: u8,
    pub is_replied: u8,
    pub is_replied_all: u8,
    pub is_forwarded: u8,
    pub num_attachments: u32,
    pub attachments_metadata: Vec<AttachmentMetadata>,
    /// `MESSAGE_FLAG_*` bits.
    pub flags: u64,
}

pub const MESSAGE_FLAG_RECEIVED: u64 = 1;
pub const MESSAGE_FLAG_SENT: u64 = 1 << 1;
pub const MESSAGE_FLAG_REPLIED: u64 = 1 << 5;

impl MessageMetadata {
    /// go-proton-api's `IsDraft`: neither received nor sent.
    pub fn is_draft(&self) -> bool {
        self.flags & (MESSAGE_FLAG_RECEIVED | MESSAGE_FLAG_SENT) == 0
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct MailSettings {
    #[serde(rename = "DraftMIMEType")]
    pub draft_mime_type: String,
    pub attach_public_key: u8,
    /// 1: sign messages to outside recipients.
    pub sign: u8,
    /// `SCHEME_*`.
    #[serde(rename = "PGPScheme")]
    pub pgp_scheme: u32,
}

/// go-proton-api's `EncryptionScheme`.
pub const SCHEME_INTERNAL: u32 = 1;
pub const SCHEME_CLEAR: u32 = 4;
pub const SCHEME_PGP_INLINE: u32 = 8;
pub const SCHEME_PGP_MIME: u32 = 16;
pub const SCHEME_CLEAR_MIME: u32 = 32;

pub const RECIPIENT_INTERNAL: u8 = 1;

fn usable_key_flags() -> u32 {
    proton_crypto_account::keys::KeyFlag::default().to_u32()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PublicKey {
    /// Proton's key flags; absent counts as usable, as in
    /// proton-crypto-account's `KeyFlag::default`.
    #[serde(default = "usable_key_flags")]
    pub flags: u32,
    /// Armored.
    pub public_key: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ContactEmail {
    pub email: String,
    #[serde(rename = "ContactID")]
    pub contact_id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Card {
    #[serde(rename = "Type")]
    pub kind: u8,
    pub data: String,
    #[serde(default)]
    pub signature: Option<String>,
}

/// go-proton-api's `CardTypeSigned`.
pub const CARD_SIGNED: u8 = 2;

/// An address as Proton's draft and send calls take it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Recipient {
    pub name: String,
    pub address: String,
}

/// Field names follow `Attachment` in go-proton-api; Pont has not seen a
/// populated `AttachmentsMetadata` entry, so every field is optional.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct AttachmentMetadata {
    pub name: String,
    pub size: u64,
    #[serde(rename = "MIMEType")]
    pub mime_type: String,
    pub disposition: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Message {
    #[serde(flatten)]
    pub metadata: MessageMetadata,
    /// The original header block, as plain text.
    pub header: String,
    /// Armored OpenPGP message.
    pub body: String,
    #[serde(rename = "MIMEType")]
    pub mime_type: String,
    #[serde(default)]
    pub attachments: Vec<Attachment>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Attachment {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(rename = "MIMEType", default)]
    pub mime_type: String,
    #[serde(default)]
    pub disposition: String,
    /// Size of the attachment's data, used to prepare the message's
    /// structure without downloading it; the real download corrects it.
    #[serde(default)]
    pub size: u64,
    /// Base64. Prepended to the downloaded data, it forms the OpenPGP
    /// message.
    pub key_packets: String,
    /// Values are a string or a list of strings.
    #[serde(default)]
    pub headers: serde_json::Map<String, Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Label {
    #[serde(rename = "ID")]
    pub id: String,
    pub name: String,
    /// Slash-separated; folders nest.
    #[serde(default)]
    pub path: String,
    #[serde(rename = "Type")]
    pub kind: u8,
    #[serde(default)]
    pub color: String,
}

/// Bridge gives every folder and label it creates this colour
/// (connector.go, `createLabel`).
pub const NEW_LABEL_COLOR: &str = "#f66";

pub const LABEL_TYPE_LABEL: u8 = 1;
pub const LABEL_TYPE_FOLDER: u8 = 3;

pub const EVENT_DELETE: u8 = 0;
pub const EVENT_CREATE: u8 = 1;

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Event {
    #[serde(rename = "EventID")]
    pub event_id: String,
    /// Bit 1: the client must resynchronise all mail.
    pub refresh: u8,
    pub more: u8,
    pub messages: Vec<MessageEvent>,
    pub labels: Vec<LabelEvent>,
    /// The whole user, keys included, when it changed.
    pub user: Option<User>,
    pub addresses: Vec<AddressEvent>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AddressEvent {
    #[serde(rename = "ID")]
    pub id: String,
    pub action: u8,
    /// The whole address, keys included; absent on deletion.
    #[serde(default)]
    pub address: Option<Address>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MessageEvent {
    #[serde(rename = "ID")]
    pub id: String,
    pub action: u8,
    /// Absent on deletion. Kept as JSON for the store.
    #[serde(default)]
    pub message: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct LabelEvent {
    #[serde(rename = "ID")]
    pub id: String,
    pub action: u8,
    #[serde(default)]
    pub label: Option<Label>,
}

pub struct AttachmentUpload {
    pub message_id: String,
    pub filename: String,
    pub mime_type: String,
    pub disposition: String,
    pub content_id: String,
    pub key_packets: Vec<u8>,
    pub data_packet: Vec<u8>,
    /// Binary detached signature of the plaintext.
    pub signature: Vec<u8>,
}

/// A cookie store that can be saved and restored, so a restarted daemon
/// presents the same session cookies as the sign-in did.
pub struct Cookies(Mutex<cookie_store::CookieStore>);

impl Cookies {
    /// Bridge sets time-zone and language cookies before its first request
    /// (`setDeviceCookies`, internal/app/app.go). See `with_hv` for why Pont
    /// matches it.
    pub fn for_device() -> Self {
        let mut store = cookie_store::CookieStore::default();
        let url = cookie_url();
        if let Some(tz) = time_zone() {
            let _ = store.parse(&format!("tz={tz}; Secure"), &url);
        }
        if let Some(lang) = language() {
            let _ = store.parse(&format!("lng={lang}; Secure"), &url);
        }
        Self(Mutex::new(store))
    }

    pub fn load(json: &str) -> Result<Self> {
        let store = cookie_store::serde::json::load_all(json.as_bytes())
            .map_err(|e| anyhow::anyhow!("reading saved cookies: {e}"))?;
        Ok(Self(Mutex::new(store)))
    }

    /// Session cookies are included: Proton's session cookie has no expiry.
    pub fn save(&self) -> String {
        let mut out = Vec::new();
        let store = self.0.lock().expect("cookie lock");
        let _ = cookie_store::serde::json::save_incl_expired_and_nonpersistent(&store, &mut out);
        String::from_utf8(out).unwrap_or_default()
    }
}

/// Cookies for the API, whether a request went to it or through a proxy.
fn cookie_scope(url: &reqwest::Url) -> std::borrow::Cow<'_, reqwest::Url> {
    match crate::routing::ROUTER.proxy() {
        Some(proxy) if url.host_str() == Some(proxy.as_str()) => {
            let mut api = url.clone();
            let _ = api.set_host(Some(crate::routing::API_HOST));
            std::borrow::Cow::Owned(api)
        }
        _ => std::borrow::Cow::Borrowed(url),
    }
}

impl reqwest::cookie::CookieStore for Cookies {
    fn set_cookies(&self, headers: &mut dyn Iterator<Item = &HeaderValue>, url: &reqwest::Url) {
        let url = &*cookie_scope(url);
        let cookies = headers.filter_map(|h| {
            let s = h.to_str().ok()?;
            cookie_store::RawCookie::parse(s.to_owned()).ok()
        });
        self.0
            .lock()
            .expect("cookie lock")
            .store_response_cookies(cookies, url);
    }

    fn cookies(&self, url: &reqwest::Url) -> Option<HeaderValue> {
        let url = &*cookie_scope(url);
        let store = self.0.lock().expect("cookie lock");
        let joined = store
            .get_request_values(url)
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ");
        (!joined.is_empty())
            .then(|| HeaderValue::from_str(&joined).ok())
            .flatten()
    }
}

fn cookie_url() -> reqwest::Url {
    COOKIE_URL.parse().expect("a valid URL")
}

fn time_zone() -> Option<String> {
    if let Ok(tz) = std::env::var("TZ")
        && !tz.is_empty()
    {
        return Some(tz.trim_start_matches(':').to_owned());
    }
    let target = std::fs::read_link("/etc/localtime").ok()?;
    let target = target.to_string_lossy();
    target
        .split_once("zoneinfo/")
        .map(|(_, name)| name.to_owned())
}

/// "en_US.UTF-8" becomes "en-US".
fn language() -> Option<String> {
    let locale = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .find_map(|v| std::env::var(v).ok().filter(|l| !l.is_empty()))?;
    let tag = locale.split(['.', '@']).next()?.replace('_', "-");
    (tag != "C" && tag != "POSIX").then_some(tag)
}

/// Only the sign-in and the first user fetch carry the verification, as in
/// go-proton-api and Bridge. A sign-in that sent it on every request, with
/// no cookies and no user agent, was refused with error 2028 ("unusual
/// activity"); matching Bridge on all three signed in.
fn with_hv(req: RequestBuilder, hv: Option<&HumanVerification>) -> RequestBuilder {
    match hv {
        Some(hv) => req
            .header("x-pm-human-verification-token", &hv.token)
            .header("x-pm-human-verification-token-type", hv.methods.join(",")),
        None => req,
    }
}

pub struct Client {
    http: reqwest::Client,
    /// For Proton's proxies, used only while alternative routing has
    /// switched to one (`routing::ROUTER`).
    proxied: reqwest::Client,
    app_version: String,
    cookies: Arc<Cookies>,
    tokens: Mutex<Option<Tokens>>,
    /// Receives the new tokens after each refresh, for saving.
    on_refresh: Option<UnboundedSender<Tokens>>,
    /// One refresh at a time; the others wait and reuse its result.
    refreshing: tokio::sync::Mutex<()>,
    /// Set when Proton refuses a refresh: the session is over.
    ended: tokio::sync::watch::Sender<bool>,
}

impl Client {
    pub fn new(app_version: String, cookies: Arc<Cookies>) -> Result<Self> {
        let agent = format!(
            "Pont/{} ({})",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS
        );
        let http = reqwest::Client::builder()
            .user_agent(&agent)
            .cookie_provider(cookies.clone())
            .tls_backend_preconfigured(crate::pinning::client_config()?)
            .build()
            .context("creating the HTTP client")?;
        let proxied = reqwest::Client::builder()
            .user_agent(&agent)
            .cookie_provider(cookies.clone())
            .tls_backend_preconfigured(crate::pinning::proxy_config()?)
            .http1_only()
            .build()
            .context("creating the proxy HTTP client")?;
        Ok(Self {
            http,
            proxied,
            app_version,
            cookies,
            tokens: Mutex::new(None),
            on_refresh: None,
            refreshing: tokio::sync::Mutex::new(()),
            ended: tokio::sync::watch::Sender::new(false),
        })
    }

    pub fn resume(&mut self, tokens: Tokens, on_refresh: UnboundedSender<Tokens>) {
        *self.tokens.get_mut().expect("token lock") = Some(tokens);
        self.on_refresh = Some(on_refresh);
    }

    pub fn tokens(&self) -> Option<Tokens> {
        self.tokens.lock().expect("token lock").clone()
    }

    pub fn session_ended(&self) -> tokio::sync::watch::Receiver<bool> {
        self.ended.subscribe()
    }

    pub fn cookies(&self) -> &Cookies {
        &self.cookies
    }

    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.http
            .request(method, format!("{HOST}{path}"))
            .header("x-pm-appversion", &self.app_version)
    }

    fn request_query(&self, method: Method, path: &str, params: &[(&str, &str)]) -> RequestBuilder {
        let url =
            reqwest::Url::parse_with_params(&format!("{HOST}{path}"), params).expect("a valid URL");
        self.http
            .request(method, url)
            .header("x-pm-appversion", &self.app_version)
    }

    fn authorize(&self, req: RequestBuilder) -> RequestBuilder {
        match &*self.tokens.lock().expect("token lock") {
            Some(t) => req.header("x-pm-uid", &t.uid).bearer_auth(&t.access),
            None => req,
        }
    }

    /// A 401 refreshes the access token and retries once, as go-proton-api
    /// does.
    async fn execute(&self, req: RequestBuilder) -> Result<reqwest::Response> {
        let retry = req.try_clone();
        let used = self.tokens().map(|t| t.access);
        let mut resp = self
            .dispatch(self.authorize(req.try_clone().unwrap_or(req)))
            .await
            .context("contacting Proton")?;
        // Proton asks clients that send too much to wait; at most a few
        // times, so a stuck limit still ends in an error.
        for _ in 0..4 {
            if resp.status() != StatusCode::TOO_MANY_REQUESTS {
                break;
            }
            let Some(again) = retry.as_ref().and_then(RequestBuilder::try_clone) else {
                break;
            };
            let wait = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(5)
                .min(60);
            tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
            resp = self
                .dispatch(self.authorize(again))
                .await
                .context("contacting Proton")?;
        }
        if resp.status() != StatusCode::UNAUTHORIZED {
            return Ok(resp);
        }
        let (Some(retry), Some(used)) = (retry, used) else {
            return Ok(resp);
        };
        self.refresh(&used).await?;
        self.dispatch(self.authorize(retry))
            .await
            .context("contacting Proton")
    }

    async fn refresh(&self, rejected_access: &str) -> Result<()> {
        let _guard = self.refreshing.lock().await;
        let Some(current) = self.tokens() else {
            anyhow::bail!("not signed in");
        };
        if current.access != rejected_access {
            return Ok(());
        }
        let mut state = [0u8; 32];
        getrandom::fill(&mut state).map_err(|e| anyhow::anyhow!("random state: {e}"))?;
        let body = serde_json::json!({
            "UID": current.uid,
            "RefreshToken": current.refresh,
            "ResponseType": "token",
            "GrantType": "refresh_token",
            "RedirectURI": "https://protonmail.ch",
            "State": base64::engine::general_purpose::STANDARD.encode(state),
            "AccessToken": current.access,
        });
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Res {
            #[serde(rename = "UID")]
            uid: String,
            access_token: String,
            refresh_token: String,
        }
        let resp = self
            .dispatch(self.request(Method::POST, "/auth/v4/refresh").json(&body))
            .await
            .context("contacting Proton")?;
        let res: Res = match parse(resp).await {
            Ok(res) => res,
            Err(e) => {
                if e.downcast_ref::<ApiError>()
                    .is_some_and(ApiError::session_ended)
                {
                    self.ended.send_replace(true);
                }
                return Err(e.context("refreshing the session"));
            }
        };
        let tokens = Tokens {
            uid: res.uid,
            access: res.access_token,
            refresh: res.refresh_token,
        };
        *self.tokens.lock().expect("token lock") = Some(tokens.clone());
        if let Some(tx) = &self.on_refresh {
            let _ = tx.send(tokens);
        }
        Ok(())
    }

    /// Sends through the proxy alternative routing chose, if any. A request
    /// that cannot reach its server lets the router look for a proxy, then
    /// goes once more if it found one.
    async fn dispatch(&self, req: RequestBuilder) -> reqwest::Result<reqwest::Response> {
        let request = req.build()?;
        let again = request.try_clone();
        match self.send_routed(request).await {
            Err(e) if e.is_connect() || e.is_timeout() => {
                let router = &crate::routing::ROUTER;
                match again {
                    Some(again) if router.switch(&self.http, &self.proxied).await => {
                        self.send_routed(again).await
                    }
                    _ => Err(e),
                }
            }
            other => other,
        }
    }

    async fn send_routed(
        &self,
        mut request: reqwest::Request,
    ) -> reqwest::Result<reqwest::Response> {
        let Some(proxy) = crate::routing::ROUTER.proxy() else {
            return self.http.execute(request).await;
        };
        // The proxy is named in TLS; the API, in the Host header.
        let _ = request.url_mut().set_host(Some(&proxy));
        request.headers_mut().insert(
            reqwest::header::HOST,
            HeaderValue::from_static(crate::routing::API_HOST),
        );
        self.proxied.execute(request).await
    }

    async fn send<T: DeserializeOwned>(&self, req: RequestBuilder) -> Result<T> {
        parse(self.execute(req).await?).await
    }

    pub async fn auth_info(&self, username: &str) -> Result<AuthInfo> {
        #[derive(Serialize)]
        struct Req<'a> {
            #[serde(rename = "Username")]
            username: &'a str,
        }
        self.send(
            self.request(Method::POST, "/auth/v4/info")
                .json(&Req { username }),
        )
        .await
    }

    pub async fn auth(
        &self,
        username: &str,
        ephemeral: &str,
        proof: &str,
        srp_session: &str,
        hv: Option<&HumanVerification>,
    ) -> Result<Auth> {
        let req = AuthReq {
            username,
            client_ephemeral: ephemeral,
            client_proof: proof,
            srp_session,
        };
        let auth: Auth = self
            .send(with_hv(self.request(Method::POST, "/auth/v4"), hv).json(&req))
            .await?;
        *self.tokens.lock().expect("token lock") = Some(Tokens {
            uid: auth.uid.clone(),
            access: auth.access_token.clone(),
            refresh: auth.refresh_token.clone(),
        });
        Ok(auth)
    }

    pub async fn auth_2fa(&self, code: &str) -> Result<()> {
        #[derive(Serialize)]
        struct Req<'a> {
            #[serde(rename = "TwoFactorCode")]
            code: &'a str,
        }
        let _: Value = self
            .send(
                self.request(Method::POST, "/auth/v4/2fa")
                    .json(&Req { code }),
            )
            .await?;
        Ok(())
    }

    pub async fn logout(&self) -> Result<()> {
        let _: Value = self.send(self.request(Method::DELETE, "/auth/v4")).await?;
        Ok(())
    }

    /// Bridge resends the verification on the first user fetch
    /// (`GetUserWithHV`).
    pub async fn user(&self, hv: Option<&HumanVerification>) -> Result<User> {
        #[derive(Deserialize)]
        struct Res {
            #[serde(rename = "User")]
            user: User,
        }
        let res: Res = self
            .send(with_hv(self.request(Method::GET, "/core/v4/users"), hv))
            .await?;
        Ok(res.user)
    }

    pub async fn addresses(&self) -> Result<Vec<Address>> {
        #[derive(Deserialize)]
        struct Res {
            #[serde(rename = "Addresses")]
            addresses: Vec<Address>,
        }
        let res: Res = self
            .send(self.request(Method::GET, "/core/v4/addresses"))
            .await?;
        Ok(res.addresses)
    }

    pub async fn key_salts(&self) -> Result<Vec<Salt>> {
        #[derive(Deserialize)]
        struct Res {
            #[serde(rename = "KeySalts")]
            salts: Vec<Salt>,
        }
        let res: Res = self
            .send(self.request(Method::GET, "/core/v4/keys/salts"))
            .await?;
        Ok(res.salts)
    }

    /// Folders and user labels; system labels have fixed IDs.
    pub async fn labels(&self) -> Result<Vec<Label>> {
        #[derive(Deserialize)]
        struct Res {
            #[serde(rename = "Labels")]
            labels: Vec<Label>,
        }
        let mut all = Vec::new();
        for kind in [LABEL_TYPE_FOLDER, LABEL_TYPE_LABEL] {
            let res: Res = self
                .send(self.request(Method::GET, &format!("/core/v4/labels?Type={kind}")))
                .await?;
            all.extend(res.labels);
        }
        Ok(all)
    }

    /// Every message, newest first, as raw JSON. `end_id` continues after
    /// the previous page; Proton repeats that message first, so Bridge's
    /// sync (stage_metadata.go) drops it, and so does this.
    pub async fn metadata_page(&self, end_id: Option<&str>) -> Result<Vec<Value>> {
        #[derive(Deserialize)]
        struct Res {
            #[serde(rename = "Messages")]
            messages: Vec<Value>,
        }
        let mut req = serde_json::json!({
            "Page": 0,
            "PageSize": MAX_PAGE_SIZE,
            "Sort": "ID",
            "Desc": 1,
        });
        if let Some(end) = end_id {
            req["EndID"] = Value::from(end);
        }
        // Proton expects this listing as a POST with a GET override header,
        // as go-proton-api sends it.
        let res: Res = self
            .send(
                self.request(Method::POST, "/mail/v4/messages")
                    .header("X-HTTP-Method-Override", "GET")
                    .json(&req),
            )
            .await?;
        let mut messages = res.messages;
        if let (Some(end), Some(first)) = (end_id, messages.first())
            && first.get("ID").and_then(Value::as_str) == Some(end)
        {
            messages.remove(0);
        }
        Ok(messages)
    }

    pub async fn metadata_for(&self, ids: &[String]) -> Result<Vec<Value>> {
        #[derive(Deserialize)]
        struct Res {
            #[serde(rename = "Messages")]
            messages: Vec<Value>,
        }
        let mut out = Vec::new();
        for chunk in ids.chunks(MAX_PAGE_SIZE as usize) {
            let req = serde_json::json!({
                "ID": chunk,
                "Page": 0,
                "PageSize": MAX_PAGE_SIZE,
                "Sort": "ID",
                "Desc": 1,
            });
            let res: Res = self
                .send(
                    self.request(Method::POST, "/mail/v4/messages")
                        .header("X-HTTP-Method-Override", "GET")
                        .json(&req),
                )
                .await?;
            out.extend(res.messages);
        }
        Ok(out)
    }

    /// The message as Proton sends it, body still encrypted, for keeping.
    pub async fn message_raw(&self, id: &str) -> Result<String> {
        let res: Value = self
            .send(self.request(Method::GET, &format!("/mail/v4/messages/{id}")))
            .await?;
        Ok(res
            .get("Message")
            .ok_or_else(|| anyhow::anyhow!("Proton sent no message"))?
            .to_string())
    }

    /// The encrypted data packet, without its key packets.
    pub async fn attachment(&self, id: &str) -> Result<Vec<u8>> {
        let resp = self
            .execute(self.request(Method::GET, &format!("/mail/v4/attachments/{id}")))
            .await?;
        if !resp.status().is_success() {
            return parse::<Value>(resp).await.map(|_| Vec::new());
        }
        Ok(resp
            .bytes()
            .await
            .context("downloading an attachment")?
            .to_vec())
    }

    /// `PUT /mail/v4/messages/read` or `/unread`, in batches. Batches that
    /// succeeded before a failure stay applied; Proton gives no undo for
    /// these, as in go-proton-api.
    pub async fn mark_read(&self, ids: &[String], read: bool) -> Result<()> {
        let path = if read {
            "/mail/v4/messages/read"
        } else {
            "/mail/v4/messages/unread"
        };
        self.message_action(path, ids).await
    }

    pub async fn mark_forwarded(&self, ids: &[String], forwarded: bool) -> Result<()> {
        let path = if forwarded {
            "/mail/v4/messages/forward"
        } else {
            "/mail/v4/messages/unforward"
        };
        self.message_action(path, ids).await
    }

    /// Permanent; called only for messages left in no mailbox.
    pub async fn delete_messages(&self, ids: &[String]) -> Result<()> {
        self.message_action("/mail/v4/messages/delete", ids).await
    }

    async fn message_action(&self, path: &str, ids: &[String]) -> Result<()> {
        for chunk in ids.chunks(MAX_PAGE_SIZE as usize) {
            let _: Value = self
                .send(
                    self.request(Method::PUT, path)
                        .json(&serde_json::json!({ "IDs": chunk })),
                )
                .await?;
        }
        Ok(())
    }

    /// Adds (or removes) a label in batches. If any message fails, the
    /// batches applied so far are undone with Proton's undo tokens, as
    /// go-proton-api's `LabelMessages` does, so the call is all or nothing
    /// unless the undo fails too.
    pub async fn label_messages(&self, ids: &[String], label_id: &str, add: bool) -> Result<()> {
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Res {
            #[serde(default)]
            responses: Vec<Item>,
            #[serde(default)]
            undo_token: Option<Value>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Item {
            #[serde(rename = "ID")]
            id: String,
            response: Outcome,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Outcome {
            code: i64,
            #[serde(default)]
            error: String,
        }
        let path = if add {
            "/mail/v4/messages/label"
        } else {
            "/mail/v4/messages/unlabel"
        };
        let mut tokens: Vec<Value> = Vec::new();
        for chunk in ids.chunks(MAX_PAGE_SIZE as usize) {
            let result: Result<Res> = self
                .send(
                    self.request(Method::PUT, path)
                        .json(&serde_json::json!({ "LabelID": label_id, "IDs": chunk })),
                )
                .await;
            let failure = match result {
                Ok(res) => {
                    let failed = res.responses.iter().find(|r| r.response.code != CODE_OK);
                    let failure =
                        failed.map(|f| anyhow::anyhow!("message {}: {}", f.id, f.response.error));
                    // A batch with some failures still applied the rest.
                    tokens.extend(res.undo_token.filter(|t| !t.is_null()));
                    failure
                }
                Err(e) => Some(e),
            };
            if let Some(failure) = failure {
                if let Err(undo) = self.undo(&tokens).await {
                    return Err(failure
                        .context(format!("undoing the earlier batches also failed: {undo:#}")));
                }
                return Err(failure);
            }
        }
        Ok(())
    }

    async fn undo(&self, tokens: &[Value]) -> Result<()> {
        for token in tokens {
            let _: Value = self
                .send(
                    self.request(Method::POST, "/mail/v4/undoactions")
                        .json(token),
                )
                .await?;
        }
        Ok(())
    }

    pub async fn create_label(
        &self,
        name: &str,
        kind: u8,
        parent_id: Option<&str>,
    ) -> Result<Label> {
        #[derive(Deserialize)]
        struct Res {
            #[serde(rename = "Label")]
            label: Label,
        }
        let mut req = serde_json::json!({ "Name": name, "Color": NEW_LABEL_COLOR, "Type": kind });
        if let Some(parent) = parent_id {
            req["ParentID"] = parent.into();
        }
        let res: Res = self
            .send(self.request(Method::POST, "/core/v4/labels").json(&req))
            .await?;
        Ok(res.label)
    }

    /// Proton requires the colour with every rename; the current one is
    /// kept.
    pub async fn update_label(
        &self,
        id: &str,
        name: &str,
        color: &str,
        parent_id: Option<&str>,
    ) -> Result<Label> {
        #[derive(Deserialize)]
        struct Res {
            #[serde(rename = "Label")]
            label: Label,
        }
        let mut req = serde_json::json!({ "Name": name, "Color": color });
        if let Some(parent) = parent_id {
            req["ParentID"] = parent.into();
        }
        let res: Res = self
            .send(
                self.request(Method::PUT, &format!("/core/v4/labels/{id}"))
                    .json(&req),
            )
            .await?;
        Ok(res.label)
    }

    pub async fn delete_label(&self, id: &str) -> Result<()> {
        let _: Value = self
            .send(self.request(Method::DELETE, &format!("/core/v4/labels/{id}")))
            .await?;
        Ok(())
    }

    pub async fn mail_settings(&self) -> Result<MailSettings> {
        #[derive(Deserialize)]
        struct Res {
            #[serde(rename = "MailSettings")]
            settings: MailSettings,
        }
        let res: Res = self
            .send(self.request(Method::GET, "/mail/v4/settings"))
            .await?;
        Ok(res.settings)
    }

    /// A recipient's keys and whether Proton hosts the address.
    pub async fn public_keys(&self, email: &str) -> Result<(Vec<PublicKey>, u8)> {
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Res {
            #[serde(default)]
            keys: Vec<PublicKey>,
            recipient_type: u8,
        }
        let res: Res = self
            .send(self.request_query(Method::GET, "/core/v4/keys", &[("Email", email)]))
            .await?;
        Ok((res.keys, res.recipient_type))
    }

    /// The first page is enough, since only an exact match is used.
    pub async fn contact_emails(&self, email: &str) -> Result<Vec<ContactEmail>> {
        #[derive(Deserialize)]
        struct Res {
            #[serde(rename = "ContactEmails", default)]
            emails: Vec<ContactEmail>,
        }
        let res: Res = self
            .send(self.request_query(
                Method::GET,
                "/contacts/v4/emails",
                &[("Email", email), ("Page", "0"), ("PageSize", "150")],
            ))
            .await?;
        Ok(res.emails)
    }

    pub async fn contact_cards(&self, contact_id: &str) -> Result<Vec<Card>> {
        #[derive(Deserialize)]
        struct Res {
            #[serde(rename = "Contact")]
            contact: Contact,
        }
        #[derive(Deserialize)]
        struct Contact {
            #[serde(rename = "Cards", default)]
            cards: Vec<Card>,
        }
        let res: Res = self
            .send(self.request(Method::GET, &format!("/contacts/v4/{contact_id}")))
            .await?;
        Ok(res.contact.cards)
    }

    /// Message entries matching a filter (`ID` or `ExternalID`), first
    /// page only.
    pub async fn metadata_matching(&self, filter: Value) -> Result<Vec<MessageMetadata>> {
        #[derive(Deserialize)]
        struct Res {
            #[serde(rename = "Messages")]
            messages: Vec<MessageMetadata>,
        }
        let mut req = filter;
        req["Page"] = 0.into();
        req["PageSize"] = MAX_PAGE_SIZE.into();
        req["Sort"] = "ID".into();
        req["Desc"] = 1.into();
        let res: Res = self
            .send(
                self.request(Method::POST, "/mail/v4/messages")
                    .header("X-HTTP-Method-Override", "GET")
                    .json(&req),
            )
            .await?;
        Ok(res.messages)
    }

    /// `POST /mail/v4/messages`; the body in `req` is already encrypted.
    pub async fn create_draft(&self, req: &Value) -> Result<MessageMetadata> {
        #[derive(Deserialize)]
        struct Res {
            #[serde(rename = "Message")]
            message: MessageMetadata,
        }
        let res: Res = self
            .send(self.request(Method::POST, "/mail/v4/messages").json(req))
            .await?;
        Ok(res.message)
    }

    /// Returns the attachment's ID.
    pub async fn upload_attachment(&self, fields: AttachmentUpload) -> Result<String> {
        #[derive(Deserialize)]
        struct Res {
            #[serde(rename = "Attachment")]
            attachment: Created,
        }
        #[derive(Deserialize)]
        struct Created {
            #[serde(rename = "ID")]
            id: String,
        }
        let blob = |data: Vec<u8>| {
            reqwest::multipart::Part::bytes(data)
                .file_name("blob")
                .mime_str("application/octet-stream")
                .expect("a valid MIME type")
        };
        let form = reqwest::multipart::Form::new()
            .text("MessageID", fields.message_id)
            .text("Filename", fields.filename)
            .text("MIMEType", fields.mime_type)
            .text("Disposition", fields.disposition)
            .text("ContentID", fields.content_id)
            .part("KeyPackets", blob(fields.key_packets))
            .part("DataPacket", blob(fields.data_packet))
            .part("Signature", blob(fields.signature));
        // A multipart body cannot be replayed, so a 401 here is not retried.
        let res: Res = self
            .send(
                self.request(Method::POST, "/mail/v4/attachments")
                    .multipart(form),
            )
            .await?;
        Ok(res.attachment.id)
    }

    /// Sends a draft; returns the sent message.
    pub async fn send_draft(&self, draft_id: &str, packages: &Value) -> Result<MessageMetadata> {
        #[derive(Deserialize)]
        struct Res {
            #[serde(rename = "Sent")]
            sent: MessageMetadata,
        }
        let res: Res = self
            .send(
                self.request(Method::POST, &format!("/mail/v4/messages/{draft_id}"))
                    .json(packages),
            )
            .await?;
        Ok(res.sent)
    }

    /// Imports one message already encrypted for the account; returns its
    /// ID. As go-proton-api builds the request: a part named "0" with the
    /// message and a "Metadata" part keyed by that name.
    pub async fn import(&self, encrypted: Vec<u8>, metadata: &Value) -> Result<String> {
        #[derive(Deserialize)]
        struct Res {
            #[serde(rename = "Responses")]
            responses: Vec<Named>,
        }
        #[derive(Deserialize)]
        struct Named {
            #[serde(rename = "Response")]
            response: Outcome,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Outcome {
            code: i64,
            #[serde(default)]
            error: String,
            #[serde(rename = "MessageID", default)]
            message_id: String,
        }
        let mut body = encrypted;
        body.extend_from_slice(b"\r\n");
        let message = reqwest::multipart::Part::bytes(body)
            .file_name("0.eml")
            .mime_str("message/rfc822")
            .expect("a valid MIME type");
        let meta = reqwest::multipart::Part::text(serde_json::json!({ "0": metadata }).to_string())
            .mime_str("application/json")
            .expect("a valid MIME type");
        let form = reqwest::multipart::Form::new()
            .part("0", message)
            .part("Metadata", meta);
        let res: Res = self
            .send(
                self.request(Method::POST, "/mail/v4/messages/import")
                    .multipart(form),
            )
            .await?;
        let outcome = res
            .responses
            .into_iter()
            .next()
            .context("Proton returned no import result")?
            .response;
        if outcome.code != CODE_OK {
            anyhow::bail!("Proton refused the import: {}", outcome.error);
        }
        Ok(outcome.message_id)
    }

    pub async fn latest_event_id(&self) -> Result<String> {
        #[derive(Deserialize)]
        struct Res {
            #[serde(rename = "EventID")]
            event_id: String,
        }
        let res: Res = self
            .send(self.request(Method::GET, "/core/v4/events/latest"))
            .await?;
        Ok(res.event_id)
    }

    pub async fn event(&self, id: &str) -> Result<Event> {
        self.send(self.request(Method::GET, &format!("/core/v4/events/{id}")))
            .await
    }
}

async fn parse<T: DeserializeOwned>(resp: reqwest::Response) -> Result<T> {
    let status = resp.status();
    let body: Value = resp
        .json()
        .await
        .with_context(|| format!("reading Proton's answer (HTTP {})", status.as_u16()))?;
    let code = body.get("Code").and_then(Value::as_i64).unwrap_or_default();
    if !status.is_success() || (code != CODE_OK && code != CODE_MULTI) {
        return Err(ApiError {
            status,
            code,
            message: body
                .get("Error")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            details: body.get("Details").cloned().unwrap_or(Value::Null),
        }
        .into());
    }
    serde_json::from_value(body).context("reading Proton's answer")
}

#[cfg(test)]
mod tests {
    /// Run by hand: with Proton made unreachable, a request must find a
    /// proxy through DNS-over-HTTPS and reach Proton through it.
    #[tokio::test]
    #[ignore]
    async fn live_alternative_routing() {
        use crate::routing::ROUTER;
        let client = super::Client::new(
            crate::app_version(),
            std::sync::Arc::new(super::Cookies::for_device()),
        )
        .unwrap();
        // Proton "blocked": its address leads nowhere.
        let blocked = reqwest::Client::builder()
            .resolve("mail-api.proton.me", "127.0.0.1:9".parse().unwrap())
            .no_proxy()
            .build()
            .unwrap();
        assert!(
            !ROUTER.switch(&blocked, &client.proxied).await,
            "off by default"
        );
        ROUTER.set_allowed(true);
        assert!(ROUTER.switch(&blocked, &client.proxied).await);
        let proxy = ROUTER.proxy().unwrap();
        println!("using {proxy}");
        let resp = client
            .dispatch(client.request(reqwest::Method::GET, "/tests/ping"))
            .await
            .unwrap();
        println!("through the proxy: {} {}", resp.status(), resp.url());
        assert!(resp.status().is_success());
        assert_eq!(resp.url().host_str(), Some(proxy.as_str()));
        ROUTER.set_allowed(false);
        assert!(ROUTER.proxy().is_none());
    }

    #[test]
    fn verification_link_is_percent_encoded() {
        let hv = super::HumanVerification {
            methods: vec!["captcha".into(), "email".into()],
            token: "a&b=c d".into(),
        };
        assert_eq!(
            hv.url(),
            "https://verify.proton.me/?methods=captcha%2Cemail&token=a%26b%3Dc+d"
        );
    }
}
