//! Work that a restart must not cut into: open SMTP connections, running
//! IMAP commands, listings and polls, and sessions not yet in the keyring.

use std::sync::LazyLock;
use std::time::Duration;

use tokio::sync::watch;

#[derive(Debug, Clone, Copy, Default)]
struct Count {
    work: usize,
    saves: usize,
    /// Bumped by every guard, so work that starts and ends between two
    /// looks still counts as activity.
    started: u64,
}

static BUSY: LazyLock<watch::Sender<Count>> =
    LazyLock::new(|| watch::Sender::new(Count::default()));

/// Held while the work lasts.
pub struct Guard {
    save: bool,
}

impl Drop for Guard {
    fn drop(&mut self) {
        BUSY.send_modify(|c| {
            if self.save {
                c.saves -= 1;
            } else {
                c.work -= 1;
            }
        });
    }
}

fn take(save: bool) -> Guard {
    BUSY.send_modify(|c| {
        if save {
            c.saves += 1;
        } else {
            c.work += 1;
        }
        c.started += 1;
    });
    Guard { save }
}

/// Marks work in progress.
pub fn working() -> Guard {
    take(false)
}

/// Marks a session waiting to be written to the keyring.
pub fn saving() -> Guard {
    take(true)
}

/// Returns once nothing has been busy for `period`. Work that starts during
/// the period starts the wait over.
pub async fn quiet(period: Duration) {
    let mut rx = BUSY.subscribe();
    loop {
        let started = match rx.wait_for(|c| c.work == 0 && c.saves == 0).await {
            Ok(c) => c.started,
            Err(_) => return,
        };
        let deadline = tokio::time::sleep(period);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                () = &mut deadline => return,
                r = rx.changed() => {
                    if r.is_err() {
                        return;
                    }
                    if rx.borrow_and_update().started != started {
                        break;
                    }
                }
            }
        }
    }
}

/// Returns once every pending session is in the keyring, or after `limit`.
pub async fn saved(limit: Duration) -> bool {
    let mut rx = BUSY.subscribe();
    tokio::time::timeout(limit, rx.wait_for(|c| c.saves == 0))
        .await
        .is_ok()
}
