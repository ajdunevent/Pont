//! Pont: a lightweight IMAP and SMTP shim for Proton Mail.

pub mod account;
pub mod api;
pub mod busy;
pub mod daemon;
pub mod dbus;
pub mod identity;
pub mod imap;
pub mod keys;
pub mod log;
pub mod login;
pub mod mime;
pub mod pinning;
pub mod ports;
pub mod routing;
pub mod secrets;
pub mod send;
pub mod settings;
pub mod smtp;
pub mod status;
pub mod store;
pub mod sync;
pub mod tls;
pub mod update;

/// Proton rejects product names it does not know (error 2064). Pont must
/// not claim a Proton app's identity (Bridge's is "<os>-bridge@<version>"),
/// so it sends the generic "Other", as hydroxide does.
pub fn app_version() -> String {
    std::env::var("PONT_APP_VERSION").unwrap_or_else(|_| "Other".to_owned())
}
