//! Fills the store from Proton and keeps it current by following events.

use crate::api::{self, Client};
use crate::identity::Identity;
use crate::store::Store;
use anyhow::Result;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub type SharedStore = Arc<Mutex<Store>>;

/// The first listing: every message entry and label. The event cursor is
/// taken first, so nothing that changes during the listing is missed.
pub async fn initial(client: &Client, store: &SharedStore) -> Result<()> {
    if store.lock().expect("store lock").event_id()?.is_some() {
        return Ok(());
    }
    let _busy = crate::busy::working();
    store.lock().expect("store lock").reset()?;
    let event_id = client.latest_event_id().await?;
    let labels = client.labels().await?;
    store.lock().expect("store lock").transaction(|s| {
        for label in &labels {
            s.upsert_label(label)?;
        }
        Ok(())
    })?;

    let mut end: Option<String> = None;
    let mut count = 0usize;
    loop {
        let page = client.metadata_page(end.as_deref()).await?;
        let Some(last) = page.last() else { break };
        end = last.get("ID").and_then(|v| v.as_str()).map(str::to_owned);
        count += page.len();
        store.lock().expect("store lock").transaction(|s| {
            for entry in &page {
                s.insert_unplaced(entry)?;
            }
            Ok(())
        })?;
        crate::log!("Listed {count} messages");
        if end.is_none() {
            break;
        }
    }
    store.lock().expect("store lock").transaction(|s| {
        s.place_all_oldest_first()?;
        s.set_event_id(&event_id)
    })?;
    Ok(())
}

/// Proton asked for everything to be listed again: the listing fills a
/// fresh store while the current one keeps serving, and only a complete
/// listing replaces it, ending open IMAP sessions so clients reconnect to
/// the new UIDs. A failed listing leaves the current store, and the next
/// poll meets the same event and tries again.
async fn resync(client: &Client, store: &SharedStore) -> Result<()> {
    let fresh = store.lock().expect("store lock").fresh_sibling()?;
    let fresh: SharedStore = Arc::new(Mutex::new(fresh));
    let listed = initial(client, &fresh).await;
    let fresh = Arc::try_unwrap(fresh)
        .map_err(|_| anyhow::anyhow!("the resynced store is still in use"))?
        .into_inner()
        .expect("store lock");
    if let Err(e) = listed {
        let _ = fresh.discard();
        return Err(e.context("listing mail again for Proton's resync"));
    }
    store.lock().expect("store lock").replace_with(fresh)?;
    crate::log!("Resynced with Proton; open IMAP sessions will reconnect");
    Ok(())
}

/// Applies one batch of events. Returns whether a mailbox changed.
async fn apply_events(
    client: &Client,
    store: &SharedStore,
    identity: Option<&Identity>,
) -> Result<bool> {
    let mut changed = false;
    loop {
        let Some(cursor) = store.lock().expect("store lock").event_id()? else {
            initial(client, store).await?;
            return Ok(true);
        };
        let mut event = client.event(&cursor).await?;
        // Keys first: new messages may be encrypted to a key the event adds.
        if let Some(identity) = identity {
            if event.refresh & 1 != 0 {
                if let Err(e) = identity.reload(client).await {
                    crate::log!("Fetching the account's keys and addresses failed: {e:#}");
                }
            } else {
                identity.apply(event.user.take(), &event.addresses);
            }
        }
        if event.refresh & 1 != 0 {
            resync(client, store).await?;
            return Ok(true);
        }

        // Update events for messages Pont has not seen may be partial.
        let mut missing = Vec::new();
        {
            let s = store.lock().expect("store lock");
            for m in &event.messages {
                if m.action != api::EVENT_DELETE
                    && m.action != api::EVENT_CREATE
                    && !s.has_message(&m.id)?
                {
                    missing.push(m.id.clone());
                }
            }
        }
        let fetched = if missing.is_empty() {
            Vec::new()
        } else {
            client.metadata_for(&missing).await?
        };

        changed |= store.lock().expect("store lock").transaction(|s| {
            let mut changed = false;
            for l in &event.labels {
                match &l.label {
                    Some(label) if l.action != api::EVENT_DELETE => s.upsert_label(label)?,
                    _ => s.delete_label(&l.id)?,
                }
                changed = true;
            }
            for entry in &fetched {
                changed |= s.upsert_message(entry)?;
            }
            for m in &event.messages {
                if m.action == api::EVENT_DELETE {
                    changed |= s.delete_message(&m.id)?;
                } else if let Some(entry) = &m.message
                    && !missing.contains(&m.id)
                {
                    let mut entry = entry.clone();
                    entry["ID"] = m.id.clone().into();
                    changed |= s.upsert_message(&entry)?;
                }
            }
            s.set_event_id(&event.event_id)?;
            Ok(changed)
        })?;
        if event.more == 0 {
            return Ok(changed);
        }
    }
}

/// Polls Proton's events only when a mail client asks, at most once per
/// `floor`. Mailbox changes are announced on `changes`.
pub struct Poller {
    client: Arc<Client>,
    store: SharedStore,
    floor: Duration,
    last: tokio::sync::Mutex<Option<Instant>>,
    identity: Option<Arc<Identity>>,
}

impl Poller {
    pub fn new(
        client: Arc<Client>,
        store: SharedStore,
        floor: Duration,
        identity: Option<Arc<Identity>>,
    ) -> Self {
        Self {
            client,
            store,
            floor,
            identity,
            last: tokio::sync::Mutex::new(None),
        }
    }

    /// Concurrent callers wait for the poll in progress rather than
    /// starting another. `force` ignores the floor.
    pub async fn poll(&self, force: bool) {
        let mut last = self.last.lock().await;
        if !force && last.is_some_and(|t| t.elapsed() < self.floor) {
            return;
        }
        *last = Some(Instant::now());
        let _busy = crate::busy::working();
        if let Err(e) = apply_events(&self.client, &self.store, self.identity.as_deref()).await {
            crate::log!("Checking Proton for changes failed: {e:#}");
        }
    }
}
