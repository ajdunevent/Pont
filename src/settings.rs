//! Settings that are not secret, in settings.json under the user's config
//! directory.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Whether the window asked for pontd to start at login.
    pub autostart: bool,
    /// Chosen once by `ports::choose`; 0 until then.
    pub imap_port: u16,
    pub smtp_port: u16,
    /// False when the user typed the ports in.
    pub ports_auto: bool,
    /// Whether Proton may be reached through its proxies when it cannot
    /// be reached directly. Off by default, since finding the proxies asks a
    /// public resolver.
    pub alternative_routing: bool,
    /// Whether the window shows each server's address and port apart
    /// rather than as `host:port`.
    pub separate_ports: bool,
    /// The number the next account added gets; numbers are not reused.
    pub next_account: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            autostart: false,
            imap_port: 0,
            smtp_port: 0,
            ports_auto: true,
            alternative_routing: false,
            separate_ports: false,
            next_account: 1,
        }
    }
}

impl Settings {
    /// The ports to serve on: the environment's overrides, else the saved
    /// ones.
    pub fn ports(&self) -> Result<(u16, u16)> {
        let env = |name: &str, saved: u16| -> Result<u16> {
            match std::env::var(name) {
                Ok(v) => v
                    .parse()
                    .with_context(|| format!("{name} must be a port number")),
                Err(_) => Ok(saved),
            }
        };
        Ok((
            env("PONT_IMAP_PORT", self.imap_port)?,
            env("PONT_SMTP_PORT", self.smtp_port)?,
        ))
    }
}

pub fn path() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("pont")
        .join("settings.json")
}

pub fn load() -> Settings {
    std::fs::read(path())
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Creates `dir` if needed and makes it, new or existing, readable by the
/// user alone.
pub fn private_dir(dir: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("restricting {}", dir.display()))
}

/// Makes an existing file readable by the user alone.
pub fn private_file(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("restricting {}", path.display()))
}

pub fn save(settings: &Settings) -> Result<()> {
    let path = path();
    if let Some(dir) = path.parent() {
        private_dir(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(settings)?)?;
    private_file(&tmp)?;
    std::fs::rename(&tmp, &path).with_context(|| format!("saving {}", path.display()))
}
