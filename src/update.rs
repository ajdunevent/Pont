//! Replacing pontd with the newest installed version, since a Flatpak
//! update leaves the old one running until it quits or the user logs out.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use rustix::fs::inotify;
use zbus::zvariant::{OwnedFd, Value};

use crate::daemon::Daemon;

/// Mail apps send commands in bursts; this long without work means a burst
/// has ended.
const QUIET: Duration = Duration::from_secs(10);
/// A replacement that has not taken over by then has failed, and a later
/// update or window may try again.
const TAKEOVER: Duration = Duration::from_secs(60);
/// Flatpak creates the marker before it has finished the update.
const SETTLE: Duration = Duration::from_secs(5);

/// Created in the running version's /app once a newer version is installed.
/// /app/.removed, made on uninstalling, is not an update.
const UPDATED: &str = "/app/.updated";

const PORTAL: &str = "org.freedesktop.portal.Flatpak";
const PORTAL_PATH: &str = "/org/freedesktop/portal/Flatpak";
/// Spawn's flag for running the newest installed version of the app.
const SPAWN_LATEST_VERSION: u32 = 2;

fn is_flatpak() -> bool {
    Path::new("/.flatpak-info").exists()
}

/// Inside the Flatpak, replaces pontd once an update is installed, with no
/// window needed. Flatpak's own update monitor was not used: it checks the
/// network every 30 minutes, reacts late, and skips metered connections.
pub fn watch(daemon: Arc<Daemon>) {
    if !is_flatpak() {
        return;
    }
    tokio::spawn(async move {
        if let Err(e) = wait_for(Path::new(UPDATED)).await {
            crate::log!("Not watching for updates: {e}");
            return;
        }
        tokio::time::sleep(SETTLE).await;
        crate::log!("A newer version of Pont is installed.");
        replace_when_idle(daemon);
    });
}

/// Returns once `path` exists. The watch starts before the first look, so a
/// file made in between is not missed; any event in its directory leads to
/// another look, since other files there change too. The wait blocks a
/// thread of its own, which cannot hold up pontd's exit.
async fn wait_for(path: &Path) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("/"));
    let fd = inotify::init(inotify::CreateFlags::CLOEXEC)?;
    inotify::add_watch(
        &fd,
        dir,
        inotify::WatchFlags::CREATE | inotify::WatchFlags::MOVED_TO | inotify::WatchFlags::ATTRIB,
    )?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let path = path.to_owned();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let result = loop {
            if path.exists() {
                break Ok(());
            }
            if let Err(e) = rustix::io::read(&fd, &mut buf) {
                break Err(std::io::Error::from(e));
            }
        };
        let _ = tx.send(result);
    });
    rx.await.unwrap_or(Ok(()))
}

/// Hands over to the installed version once nothing is busy. Inside the
/// Flatpak the portal starts it with `--replace`, and it takes the bus name;
/// elsewhere pontd only quits, and the window starts the installed one.
pub fn replace_when_idle(daemon: Arc<Daemon>) {
    if daemon.replacing.swap(true, Ordering::SeqCst) {
        return;
    }
    tokio::spawn(async move {
        crate::busy::quiet(QUIET).await;
        if !is_flatpak() {
            daemon.quit.notify_one();
            return;
        }
        let posted = daemon.notes.lock().expect("notes lock").all();
        match spawn_latest(&posted).await {
            Ok(()) => crate::log!("Starting the newer version."),
            Err(e) => crate::log!("Could not start the newer version: {e:#}"),
        }
        // Normally the new pontd takes the name long before this, and this
        // one has quit.
        tokio::time::sleep(TAKEOVER).await;
        daemon.replacing.store(false, Ordering::SeqCst);
    });
}

/// Starts the newest installed pontd through the portal, which keeps it
/// running after this pontd exits.
async fn spawn_latest(posted: &[String]) -> zbus::Result<()> {
    let bytes = |s: &str| {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        v
    };
    let mut argv = vec![bytes("pontd"), bytes("--replace")];
    for id in posted {
        argv.push(bytes("--posted"));
        argv.push(bytes(id));
    }
    let bus = zbus::Connection::session().await?;
    bus.call_method(
        Some(PORTAL),
        PORTAL_PATH,
        Some(PORTAL),
        "Spawn",
        &(
            bytes("/"),
            argv,
            HashMap::<u32, OwnedFd>::new(),
            HashMap::<&str, &str>::new(),
            SPAWN_LATEST_VERSION,
            HashMap::<&str, Value>::new(),
        ),
    )
    .await?;
    Ok(())
}

/// Whether version `a` is older than `b`, comparing the numbers in order, so
/// 0.1.10 is newer than 0.1.9.
pub fn older(a: &str, b: &str) -> bool {
    let parts = |v: &str| -> Vec<u64> { v.split('.').map(|p| p.parse().unwrap_or(0)).collect() };
    parts(a) < parts(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_versions_number_by_number() {
        assert!(older("0.1.9", "0.1.10"));
        assert!(!older("0.1.10", "0.1.9"));
        assert!(older("0.1.0", "0.1.1"));
        assert!(older("0.9.9", "1.0.0"));
        assert!(!older("0.1.1", "0.1.1"));
        assert!(!older("0.2.0", "0.1.1"));
        assert!(older("0.1", "0.1.1"));
    }

    #[tokio::test]
    async fn waits_for_the_marker_and_ignores_other_files() {
        let dir = std::env::temp_dir().join(format!("pont-update-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join(".updated");

        // Already there: returns at once.
        std::fs::write(&marker, "").unwrap();
        tokio::time::timeout(Duration::from_secs(1), wait_for(&marker))
            .await
            .expect("returns at once")
            .unwrap();
        std::fs::remove_file(&marker).unwrap();

        // Other files do not end the wait; the marker does.
        let waiting = tokio::spawn({
            let marker = marker.clone();
            async move { wait_for(&marker).await }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        std::fs::write(dir.join(".removed"), "").unwrap();
        std::fs::write(dir.join("other"), "").unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!waiting.is_finished(), "returned before the marker existed");
        std::fs::write(&marker, "").unwrap();
        tokio::time::timeout(Duration::from_secs(2), waiting)
            .await
            .expect("returns once the marker exists")
            .unwrap()
            .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
