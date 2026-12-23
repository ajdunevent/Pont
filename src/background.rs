//! Starting pontd at login. In a Flatpak only the Background portal can
//! add an autostart entry; outside one, Pont writes the entry itself.

use anyhow::{Context, Result, anyhow};
use futures_util::StreamExt;
use std::collections::HashMap;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

const AUTOSTART_FILE: &str = "net.dunevent.Pont.Daemon.desktop";

/// Returns whether pontd now starts at login.
pub async fn request(autostart: bool) -> Result<bool> {
    if std::path::Path::new("/.flatpak-info").exists() {
        portal(autostart).await
    } else {
        autostart_file(autostart)
    }
}

async fn portal(autostart: bool) -> Result<bool> {
    let connection = zbus::Connection::session().await?;
    let mut random = [0u8; 4];
    getrandom::fill(&mut random).map_err(|e| anyhow!("random token: {e}"))?;
    let token = format!("pont{}", u32::from_ne_bytes(random));
    let sender = connection
        .unique_name()
        .ok_or_else(|| anyhow!("no unique bus name"))?
        .trim_start_matches(':')
        .replace('.', "_");
    // The reply arrives as a signal on a path known in advance from the
    // token; listening starts before the call so it cannot be missed.
    let path = format!("/org/freedesktop/portal/desktop/request/{sender}/{token}");
    let request = zbus::Proxy::new(
        &connection,
        "org.freedesktop.portal.Desktop",
        path.as_str(),
        "org.freedesktop.portal.Request",
    )
    .await?;
    let mut responses = request.receive_signal("Response").await?;
    let background = zbus::Proxy::new(
        &connection,
        "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.Background",
    )
    .await?;
    let options: HashMap<&str, Value<'_>> = HashMap::from([
        ("handle_token", Value::from(token.as_str())),
        (
            "reason",
            Value::from(
                "Pont gives mail clients access to Proton Mail while its window is closed.",
            ),
        ),
        ("autostart", Value::from(autostart)),
        ("commandline", Value::from(vec!["pontd"])),
    ]);
    let _: OwnedObjectPath = background
        .call("RequestBackground", &("", options))
        .await
        .context("asking the Background portal")?;
    let reply = responses
        .next()
        .await
        .ok_or_else(|| anyhow!("the portal did not answer"))?;
    let (code, results): (u32, HashMap<String, OwnedValue>) = reply.body().deserialize()?;
    if code != 0 {
        return Ok(false);
    }
    Ok(results
        .get("autostart")
        .and_then(|v| bool::try_from(v.clone()).ok())
        .unwrap_or(false))
}

fn autostart_file(autostart: bool) -> Result<bool> {
    let dir = std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config")))
        .ok_or_else(|| anyhow!("no home directory"))?
        .join("autostart");
    let path = dir.join(AUTOSTART_FILE);
    if !autostart {
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("removing {}", path.display())),
        }
        return Ok(false);
    }
    let pontd = std::env::current_exe()?.with_file_name("pontd");
    let exec = exec_quote(&pontd.display().to_string());
    std::fs::create_dir_all(&dir)?;
    std::fs::write(
        &path,
        format!(
            "[Desktop Entry]\nType=Application\nName=Pont\nExec={exec}\nNoDisplay=true\nX-GNOME-Autostart-enabled=true\n",
        ),
    )
    .with_context(|| format!("writing {}", path.display()))?;
    Ok(true)
}

/// The Desktop Entry spec's quoting for an `Exec` argument, so a path with
/// spaces still runs. A backslash takes four, since the string escapes
/// apply first.
fn exec_quote(arg: &str) -> String {
    let escaped = arg
        .replace('\\', "\\\\\\\\")
        .replace('"', "\\\"")
        .replace('`', "\\`")
        .replace('$', "\\$");
    format!("\"{escaped}\"")
}

#[cfg(test)]
mod tests {
    #[test]
    fn exec_paths_are_quoted() {
        assert_eq!(super::exec_quote("/home/a b/pontd"), "\"/home/a b/pontd\"");
        assert_eq!(super::exec_quote("/x/$y\\z"), "\"/x/\\$y\\\\\\\\z\"");
    }
}
