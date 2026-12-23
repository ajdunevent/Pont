//! What Pont keeps: message-list entries, folders and labels, the IMAP UID
//! map, the event cursor, and each message downloaded so far, its body
//! still encrypted.

use crate::api::{self, Label, MessageMetadata};
use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;
use std::path::Path;

pub const LABEL_INBOX: &str = "0";
pub const LABEL_ALL_DRAFTS: &str = "1";
pub const LABEL_TRASH: &str = "3";
pub const LABEL_SPAM: &str = "4";
pub const LABEL_ALL_MAIL: &str = "5";
pub const LABEL_ARCHIVE: &str = "6";
pub const LABEL_SENT: &str = "7";
pub const LABEL_DRAFTS: &str = "8";
pub const LABEL_STARRED: &str = "10";

/// Bridge's system mailboxes (`WantLabel`, imapservice/helpers.go) with its
/// names and special-use attributes.
pub const SYSTEM_MAILBOXES: [(&str, &str, Option<&str>); 8] = [
    (LABEL_INBOX, "INBOX", None),
    (LABEL_DRAFTS, "Drafts", Some("Drafts")),
    (LABEL_SENT, "Sent", Some("Sent")),
    (LABEL_STARRED, "Starred", Some("Flagged")),
    (LABEL_ARCHIVE, "Archive", Some("Archive")),
    (LABEL_SPAM, "Spam", Some("Junk")),
    (LABEL_TRASH, "Trash", Some("Trash")),
    (LABEL_ALL_MAIL, "All Mail", Some("All")),
];

pub const FOLDERS_PREFIX: &str = "Folders";
pub const LABELS_PREFIX: &str = "Labels";

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS labels (
    id TEXT PRIMARY KEY, kind INTEGER NOT NULL, path TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS mailboxes (
    label_id TEXT PRIMARY KEY, uidvalidity INTEGER NOT NULL, uidnext INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY, json TEXT NOT NULL, flags TEXT NOT NULL DEFAULT '');
-- Lets mailbox reads skip the JSON, which is most of each row.
CREATE INDEX IF NOT EXISTS messages_flags ON messages (id, flags);
-- Each message as Pont builds it, once a client asked about it: header,
-- structure and size (JSON), and Proton's message with its body still
-- encrypted, so the text is downloaded only once.
CREATE TABLE IF NOT EXISTS prepared (
    id TEXT PRIMARY KEY, prepared TEXT NOT NULL, message TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS uids (
    label_id TEXT NOT NULL, uid INTEGER NOT NULL, message_id TEXT NOT NULL,
    PRIMARY KEY (label_id, uid));
CREATE UNIQUE INDEX IF NOT EXISTS uids_by_message ON uids (message_id, label_id);
CREATE TABLE IF NOT EXISTS flags (
    label_id TEXT NOT NULL, uid INTEGER NOT NULL, flag TEXT NOT NULL,
    PRIMARY KEY (label_id, uid, flag));
CREATE TRIGGER IF NOT EXISTS flags_follow_uids AFTER DELETE ON uids BEGIN
    DELETE FROM flags WHERE label_id = old.label_id AND uid = old.uid;
END;
";

#[derive(Debug, Clone)]
pub struct MailboxInfo {
    pub label_id: String,
    /// Slash-separated, not yet encoded for IMAP.
    pub name: String,
    pub special_use: Option<&'static str>,
}

/// The IMAP flags Proton's metadata implies, by name.
pub fn proton_flags(m: &MessageMetadata) -> Vec<&'static str> {
    let mut f = Vec::new();
    if m.unread == 0 {
        f.push("\\Seen");
    }
    if m.label_ids.iter().any(|l| l == LABEL_STARRED) {
        f.push("\\Flagged");
    }
    if m.is_replied != 0 || m.is_replied_all != 0 {
        f.push("\\Answered");
    }
    if m.label_ids
        .iter()
        .any(|l| l == LABEL_DRAFTS || l == LABEL_ALL_DRAFTS)
    {
        f.push("\\Draft");
    }
    if m.is_forwarded != 0 {
        f.push("$Forwarded");
    }
    f
}

pub struct Store {
    db: Connection,
    /// The database file; None in memory.
    path: Option<std::path::PathBuf>,
    /// Bumped each time a resync replaces the store, so IMAP sessions
    /// holding UIDs from before can tell and end.
    generation: u64,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(dir) = path.parent() {
            crate::settings::private_dir(dir)?;
        }
        let db = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        Self::restrict(path)?;
        let mut store = Self::init(db, None)?;
        store.path = Some(path.to_owned());
        Ok(store)
    }

    fn restrict(path: &Path) -> Result<()> {
        // SQLite gives its -wal and -shm files the database's permissions.
        crate::settings::private_file(path)?;
        for suffix in ["-wal", "-shm"] {
            let mut side = path.as_os_str().to_owned();
            side.push(suffix);
            let side = std::path::PathBuf::from(side);
            if side.exists() {
                crate::settings::private_file(&side)?;
            }
        }
        Ok(())
    }

    /// An empty store beside this one, for a resync to fill while this one
    /// keeps serving. Its UIDVALIDITY values start above every one this
    /// store has handed out, so clients see each mailbox as new.
    pub fn fresh_sibling(&self) -> Result<Self> {
        let floor: u32 = self
            .meta("last_uidvalidity")?
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let mut store = match &self.path {
            Some(path) => {
                let sibling = Self::sibling_path(path);
                Self::remove_files(&sibling)?;
                let db = Connection::open(&sibling)
                    .with_context(|| format!("opening {}", sibling.display()))?;
                Self::restrict(&sibling)?;
                let mut store = Self::init(db, Some(floor))?;
                store.path = Some(sibling);
                store
            }
            None => Self::init(Connection::open_in_memory()?, Some(floor))?,
        };
        store.generation = self.generation + 1;
        Ok(store)
    }

    /// Puts `fresh`, filled from `fresh_sibling`, in this store's place and
    /// file. The caller holds the shared store's lock throughout.
    pub fn replace_with(&mut self, fresh: Store) -> Result<()> {
        let (Some(path), Some(fresh_path)) = (self.path.clone(), fresh.path.clone()) else {
            *self = fresh;
            return Ok(());
        };
        let generation = fresh.generation;
        // Both connections close first, so no -wal file is left behind.
        fresh.db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        drop(fresh);
        let old = std::mem::replace(self, Self::init(Connection::open_in_memory()?, None)?);
        drop(old);
        Self::remove_files(&path)?;
        std::fs::rename(&fresh_path, &path)
            .with_context(|| format!("moving {} into place", fresh_path.display()))?;
        Self::remove_files(&fresh_path)?;
        *self = Self::open(&path)?;
        self.generation = generation;
        Ok(())
    }

    /// Removes a store left by a resync that did not finish.
    pub fn discard(self) -> Result<()> {
        let path = self.path.clone();
        drop(self);
        match path {
            Some(path) => Self::remove_files(&path),
            None => Ok(()),
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    fn sibling_path(path: &Path) -> std::path::PathBuf {
        let mut name = path.as_os_str().to_owned();
        name.push(".resync");
        name.into()
    }

    fn remove_files(path: &Path) -> Result<()> {
        for suffix in ["", "-wal", "-shm"] {
            let mut name = path.as_os_str().to_owned();
            name.push(suffix);
            match std::fs::remove_file(std::path::PathBuf::from(&name)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).context("removing an old store file"),
            }
        }
        Ok(())
    }

    pub fn in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?, None)
    }

    /// `uidvalidity_floor` is set before any mailbox exists, so a fresh
    /// store's UIDVALIDITY values continue from the old one's.
    fn init(db: Connection, uidvalidity_floor: Option<u32>) -> Result<Self> {
        db.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")?;
        db.execute_batch(SCHEMA)?;
        let store = Self {
            db,
            path: None,
            generation: 0,
        };
        if let Some(floor) = uidvalidity_floor {
            store.set_meta("last_uidvalidity", &floor.to_string())?;
        }
        store.ensure_system_mailboxes()?;
        Ok(store)
    }

    fn meta(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .db
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        self.db.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Set once the first full listing is stored.
    pub fn event_id(&self) -> Result<Option<String>> {
        self.meta("event_id")
    }

    pub fn set_event_id(&self, id: &str) -> Result<()> {
        self.set_meta("event_id", id)
    }

    /// A new UIDVALIDITY must differ from every earlier one, or a client
    /// would keep UIDs that now name other messages.
    fn next_uidvalidity(&self) -> Result<u32> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u32::try_from(d.as_secs()).unwrap_or(u32::MAX));
        let last: u32 = self
            .meta("last_uidvalidity")?
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let next = now.max(last.saturating_add(1));
        self.set_meta("last_uidvalidity", &next.to_string())?;
        Ok(next)
    }

    fn ensure_mailbox(&self, label_id: &str) -> Result<()> {
        let exists: bool = self.db.query_row(
            "SELECT EXISTS (SELECT 1 FROM mailboxes WHERE label_id = ?1)",
            [label_id],
            |r| r.get(0),
        )?;
        if !exists {
            let validity = self.next_uidvalidity()?;
            self.db.execute(
                "INSERT INTO mailboxes (label_id, uidvalidity, uidnext) VALUES (?1, ?2, 1)",
                params![label_id, validity],
            )?;
        }
        Ok(())
    }

    fn ensure_system_mailboxes(&self) -> Result<()> {
        for (id, _, _) in SYSTEM_MAILBOXES {
            self.ensure_mailbox(id)?;
        }
        Ok(())
    }

    /// Proton asked for a full resynchronisation, or the first listing was
    /// interrupted. Every mailbox gets a new UIDVALIDITY.
    pub fn reset(&self) -> Result<()> {
        self.db.execute_batch(
            "DELETE FROM labels; DELETE FROM mailboxes; DELETE FROM messages;
             DELETE FROM uids; DELETE FROM flags; DELETE FROM meta WHERE key = 'event_id';",
        )?;
        self.ensure_system_mailboxes()
    }

    pub fn transaction<T>(&mut self, f: impl FnOnce(&Store) -> Result<T>) -> Result<T> {
        self.db.execute_batch("BEGIN")?;
        match f(self) {
            Ok(v) => {
                self.db.execute_batch("COMMIT")?;
                Ok(v)
            }
            Err(e) => {
                let _ = self.db.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn upsert_label(&self, label: &Label) -> Result<()> {
        if label.kind != api::LABEL_TYPE_FOLDER && label.kind != api::LABEL_TYPE_LABEL {
            return Ok(());
        }
        let path = if label.path.is_empty() {
            &label.name
        } else {
            &label.path
        };
        self.db.execute(
            "INSERT INTO labels (id, kind, path) VALUES (?1, ?2, ?3)
             ON CONFLICT (id) DO UPDATE SET kind = excluded.kind, path = excluded.path",
            params![label.id, label.kind, path],
        )?;
        self.ensure_mailbox(&label.id)
    }

    pub fn delete_label(&self, id: &str) -> Result<()> {
        self.db.execute("DELETE FROM labels WHERE id = ?1", [id])?;
        self.db
            .execute("DELETE FROM mailboxes WHERE label_id = ?1", [id])?;
        self.db
            .execute("DELETE FROM uids WHERE label_id = ?1", [id])?;
        Ok(())
    }

    pub fn mailboxes(&self) -> Result<Vec<MailboxInfo>> {
        let mut out: Vec<MailboxInfo> = SYSTEM_MAILBOXES
            .iter()
            .map(|(id, name, special)| MailboxInfo {
                label_id: (*id).to_owned(),
                name: (*name).to_owned(),
                special_use: *special,
            })
            .collect();
        let mut stmt = self
            .db
            .prepare("SELECT id, kind, path FROM labels ORDER BY kind DESC, path")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, u8>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (id, kind, path) = row?;
            let prefix = if kind == api::LABEL_TYPE_FOLDER {
                FOLDERS_PREFIX
            } else {
                LABELS_PREFIX
            };
            out.push(MailboxInfo {
                label_id: id,
                name: format!("{prefix}/{path}"),
                special_use: None,
            });
        }
        Ok(out)
    }

    /// (UIDVALIDITY, UIDNEXT).
    pub fn mailbox_state(&self, label_id: &str) -> Result<Option<(u32, u32)>> {
        Ok(self
            .db
            .query_row(
                "SELECT uidvalidity, uidnext FROM mailboxes WHERE label_id = ?1",
                [label_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    /// (UID, message ID), ascending.
    pub fn uids(&self, label_id: &str) -> Result<Vec<(u32, String)>> {
        let mut stmt = self
            .db
            .prepare_cached("SELECT uid, message_id FROM uids WHERE label_id = ?1 ORDER BY uid")?;
        let rows = stmt.query_map([label_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn message(&self, id: &str) -> Result<Option<MessageMetadata>> {
        let json: Option<String> = self
            .db
            .prepare_cached("SELECT json FROM messages WHERE id = ?1")?
            .query_row([id], |r| r.get(0))
            .optional()?;
        json.map(|j| serde_json::from_str(&j).context("reading a stored message entry"))
            .transpose()
    }

    fn raw_message(&self, id: &str) -> Result<Option<Value>> {
        let json: Option<String> = self
            .db
            .prepare_cached("SELECT json FROM messages WHERE id = ?1")?
            .query_row([id], |r| r.get(0))
            .optional()?;
        json.map(|j| serde_json::from_str(&j).context("reading a stored message entry"))
            .transpose()
    }

    /// The mailboxes a message belongs in: its labels that Pont lists.
    fn wanted_mailboxes(&self, meta: &MessageMetadata) -> Result<Vec<String>> {
        let mut wanted = Vec::new();
        for id in &meta.label_ids {
            if self.mailbox_state(id)?.is_some() && !wanted.contains(id) {
                wanted.push(id.clone());
            }
        }
        Ok(wanted)
    }

    /// Stores the entry without placing it in mailboxes; `place` does that.
    /// Used by the first listing, which arrives newest first while UIDs
    /// must ascend from the oldest.
    pub fn insert_unplaced(&self, json: &Value) -> Result<()> {
        let id = json
            .get("ID")
            .and_then(Value::as_str)
            .context("a message entry without an ID")?;
        let flags = serde_json::from_value::<MessageMetadata>(json.clone())
            .map(|m| proton_flags(&m).join(" "))
            .unwrap_or_default();
        self.db
            .prepare_cached(
                "INSERT INTO messages (id, json, flags) VALUES (?1, ?2, ?3)
                 ON CONFLICT (id) DO UPDATE SET json = excluded.json, flags = excluded.flags",
            )?
            .execute(params![id, json.to_string(), flags])?;
        Ok(())
    }

    /// (messages, unseen, marked \\Deleted) in a mailbox, counted by the
    /// database, for STATUS.
    pub fn mailbox_counts(&self, label_id: &str) -> Result<(u32, u32, u32)> {
        let (messages, unseen): (u32, u32) = self
            .db
            .prepare_cached(
                "SELECT COUNT(*), COALESCE(SUM(instr(' ' || m.flags || ' ', ' \\Seen ') = 0), 0)
             FROM uids u JOIN messages m ON m.id = u.message_id WHERE u.label_id = ?1",
            )?
            .query_row([label_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let deleted: u32 = self
            .db
            .prepare_cached(
                "SELECT COUNT(*) FROM flags WHERE label_id = ?1 AND flag = '\\Deleted'",
            )?
            .query_row([label_id], |r| r.get(0))?;
        Ok((messages, unseen, deleted))
    }

    /// Each message in a mailbox, by UID, with the flags Proton's metadata
    /// gives it: one query, without parsing each entry, since every mail
    /// check reads the whole mailbox.
    pub fn mailbox_entries(&self, label_id: &str) -> Result<Vec<(u32, String, String)>> {
        let mut stmt = self.db.prepare_cached(
            "SELECT u.uid, u.message_id, m.flags FROM uids u
             JOIN messages m ON m.id = u.message_id
             WHERE u.label_id = ?1 ORDER BY u.uid",
        )?;
        let rows = stmt.query_map([label_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn place_all_oldest_first(&self) -> Result<()> {
        let ids: Vec<String> = {
            let mut stmt = self
                .db
                .prepare("SELECT id FROM messages ORDER BY rowid DESC")?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        for id in ids {
            self.place(&id)?;
        }
        Ok(())
    }

    /// Brings the message's UIDs in line with its labels. Returns whether
    /// any mailbox changed.
    fn place(&self, id: &str) -> Result<bool> {
        let Some(meta) = self.message(id)? else {
            return Ok(false);
        };
        let wanted = self.wanted_mailboxes(&meta)?;
        let current: Vec<String> = {
            let mut stmt = self
                .db
                .prepare_cached("SELECT label_id FROM uids WHERE message_id = ?1")?;
            let rows = stmt.query_map([id], |r| r.get(0))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        let mut changed = false;
        for label in current.iter().filter(|l| !wanted.contains(l)) {
            self.db
                .prepare_cached("DELETE FROM uids WHERE message_id = ?1 AND label_id = ?2")?
                .execute(params![id, label])?;
            changed = true;
        }
        for label in wanted.iter().filter(|l| !current.contains(l)) {
            let uid: u32 = self.db.query_row(
                "UPDATE mailboxes SET uidnext = uidnext + 1 WHERE label_id = ?1
                 RETURNING uidnext - 1",
                [label],
                |r| r.get(0),
            )?;
            self.db
                .prepare_cached("INSERT INTO uids (label_id, uid, message_id) VALUES (?1, ?2, ?3)")?
                .execute(params![label, uid, id])?;
            changed = true;
        }
        Ok(changed)
    }

    /// Creates or updates an entry. An update event may carry only the
    /// changed fields, so they are merged into the stored entry.
    pub fn upsert_message(&self, json: &Value) -> Result<bool> {
        let id = json
            .get("ID")
            .and_then(Value::as_str)
            .context("a message entry without an ID")?
            .to_owned();
        let merged = match (self.raw_message(&id)?, json) {
            (Some(Value::Object(mut old)), Value::Object(new)) => {
                for (k, v) in new {
                    old.insert(k.clone(), v.clone());
                }
                Value::Object(old)
            }
            _ => json.clone(),
        };
        let before = self.raw_message(&id)?;
        // A draft edited elsewhere is a different message to build.
        let changed = |k: &str| before.as_ref().and_then(|b| b.get(k)) != merged.get(k);
        if before.is_some() && (changed("Size") || changed("NumAttachments") || changed("Subject"))
        {
            self.forget_prepared(&id)?;
        }
        self.insert_unplaced(&merged)?;
        let placed = self.place(&id)?;
        Ok(placed || before.as_ref() != Some(&merged))
    }

    /// Flags Proton does not keep (`\Deleted`, `\Answered`, keywords), by
    /// UID. Rows go with their UID.
    pub fn local_flags(
        &self,
        label_id: &str,
    ) -> Result<std::collections::HashMap<u32, Vec<String>>> {
        let mut stmt = self
            .db
            .prepare_cached("SELECT uid, flag FROM flags WHERE label_id = ?1 ORDER BY flag")?;
        let rows = stmt.query_map([label_id], |r| {
            Ok((r.get::<_, u32>(0)?, r.get::<_, String>(1)?))
        })?;
        let mut out: std::collections::HashMap<u32, Vec<String>> = std::collections::HashMap::new();
        for row in rows {
            let (uid, flag) = row?;
            out.entry(uid).or_default().push(flag);
        }
        Ok(out)
    }

    pub fn set_local_flag(&self, label_id: &str, uid: u32, flag: &str, on: bool) -> Result<()> {
        let sql = if on {
            "INSERT OR IGNORE INTO flags (label_id, uid, flag) VALUES (?1, ?2, ?3)"
        } else {
            "DELETE FROM flags WHERE label_id = ?1 AND uid = ?2 AND flag = ?3"
        };
        self.db
            .prepare_cached(sql)?
            .execute(params![label_id, uid, flag])?;
        Ok(())
    }

    pub fn uid_of(&self, label_id: &str, message_id: &str) -> Result<Option<u32>> {
        Ok(self
            .db
            .prepare_cached("SELECT uid FROM uids WHERE label_id = ?1 AND message_id = ?2")?
            .query_row(params![label_id, message_id], |r| r.get(0))
            .optional()?)
    }

    /// A folder's or label's type and path; None for system labels.
    pub fn label(&self, id: &str) -> Result<Option<(u8, String)>> {
        Ok(self
            .db
            .query_row("SELECT kind, path FROM labels WHERE id = ?1", [id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?)
    }

    pub fn label_by_path(&self, kind: u8, path: &str) -> Result<Option<String>> {
        Ok(self
            .db
            .query_row(
                "SELECT id FROM labels WHERE kind = ?1 AND path = ?2",
                params![kind, path],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Records a change Proton accepted, before its event arrives.
    fn edit(&self, id: &str, f: impl FnOnce(&mut serde_json::Map<String, Value>)) -> Result<()> {
        let Some(Value::Object(mut entry)) = self.raw_message(id)? else {
            return Ok(());
        };
        f(&mut entry);
        self.insert_unplaced(&Value::Object(entry))?;
        self.place(id)?;
        Ok(())
    }

    pub fn set_label(&self, id: &str, label_id: &str, on: bool) -> Result<()> {
        self.edit(id, |entry| {
            let mut labels: Vec<String> = entry
                .get("LabelIDs")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            labels.retain(|l| l != label_id);
            if on {
                labels.push(label_id.to_owned());
            }
            entry.insert("LabelIDs".into(), labels.into());
        })
    }

    pub fn set_field(&self, id: &str, field: &str, value: u8) -> Result<()> {
        self.edit(id, |entry| {
            entry.insert(field.into(), value.into());
        })
    }

    pub fn has_message(&self, id: &str) -> Result<bool> {
        Ok(self.db.query_row(
            "SELECT EXISTS (SELECT 1 FROM messages WHERE id = ?1)",
            [id],
            |r| r.get(0),
        )?)
    }

    pub fn delete_message(&self, id: &str) -> Result<bool> {
        let n = self
            .db
            .execute("DELETE FROM messages WHERE id = ?1", [id])?;
        self.db
            .execute("DELETE FROM uids WHERE message_id = ?1", [id])?;
        self.forget_prepared(id)?;
        Ok(n > 0)
    }

    pub fn prepared(&self, id: &str) -> Result<Option<crate::mime::Prepared>> {
        let text: Option<String> = self
            .db
            .query_row("SELECT prepared FROM prepared WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(text.and_then(|t| serde_json::from_str(&t).ok()))
    }

    /// Proton's message, body still encrypted.
    pub fn kept_message(&self, id: &str) -> Result<Option<String>> {
        Ok(self
            .db
            .query_row("SELECT message FROM prepared WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .optional()?)
    }

    pub fn save_prepared(
        &self,
        id: &str,
        prepared: &crate::mime::Prepared,
        message: &str,
    ) -> Result<()> {
        self.db.execute(
            "INSERT OR REPLACE INTO prepared (id, prepared, message) VALUES (?1, ?2, ?3)",
            params![id, serde_json::to_string(prepared)?, message],
        )?;
        Ok(())
    }

    pub fn forget_prepared(&self, id: &str) -> Result<()> {
        self.db
            .execute("DELETE FROM prepared WHERE id = ?1", [id])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_resync_builds_beside_the_store_and_swaps_in() {
        let dir = std::env::temp_dir().join(format!("pont-resync-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.sqlite");
        let mut store = Store::open(&path).unwrap();
        store
            .upsert_message(&json!({"ID": "old", "LabelIDs": ["0"]}))
            .unwrap();
        store.set_event_id("e1").unwrap();
        let (old_validity, _) = store.mailbox_state("0").unwrap().unwrap();

        // A listing that fails leaves nothing behind.
        let abandoned = store.fresh_sibling().unwrap();
        abandoned.discard().unwrap();
        assert!(!dir.join("store.sqlite.resync").exists());

        let fresh = store.fresh_sibling().unwrap();
        // The old store is untouched while the fresh one fills.
        assert!(store.has_message("old").unwrap());
        fresh
            .upsert_message(&json!({"ID": "new", "LabelIDs": ["0"]}))
            .unwrap();
        fresh.set_event_id("e2").unwrap();
        store.replace_with(fresh).unwrap();

        assert_eq!(store.generation(), 1);
        assert!(store.has_message("new").unwrap());
        assert!(!store.has_message("old").unwrap());
        let (new_validity, _) = store.mailbox_state("0").unwrap().unwrap();
        assert!(new_validity > old_validity);
        let left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.contains("resync"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
        drop(store);
        // The swapped-in data is what the file holds.
        let reopened = Store::open(&path).unwrap();
        assert_eq!(reopened.event_id().unwrap().as_deref(), Some("e2"));
        drop(reopened);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn files_are_private_to_the_user() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("pont-perm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.join("store.sqlite");
        let store = Store::open(&path).unwrap();
        store.event_id().unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&path), 0o600);
        let wal = dir.join("store.sqlite-wal");
        if wal.exists() {
            assert_eq!(mode(&wal), 0o600);
        }
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    use super::*;
    use serde_json::json;

    fn entry(id: &str, labels: &[&str]) -> Value {
        json!({"ID": id, "LabelIDs": labels, "Subject": id, "Time": 1, "Unread": 0})
    }

    #[test]
    fn uids_ascend_from_the_oldest() {
        let store = Store::in_memory().unwrap();
        // The listing arrives newest first.
        for id in ["c", "b", "a"] {
            store.insert_unplaced(&entry(id, &["0", "5"])).unwrap();
        }
        store.place_all_oldest_first().unwrap();
        let inbox: Vec<_> = store.uids("0").unwrap();
        assert_eq!(
            inbox,
            vec![(1, "a".into()), (2, "b".into()), (3, "c".into())]
        );
        assert_eq!(store.mailbox_state("0").unwrap().unwrap().1, 4);
    }

    #[test]
    fn label_changes_move_uids() {
        let store = Store::in_memory().unwrap();
        store.upsert_message(&entry("a", &["0", "5"])).unwrap();
        store.upsert_message(&entry("b", &["0", "5"])).unwrap();
        // Archived: leaves the Inbox, gains a new UID in Archive.
        assert!(
            store
                .upsert_message(&json!({"ID": "a", "LabelIDs": ["6", "5"]}))
                .unwrap()
        );
        assert_eq!(store.uids("0").unwrap(), vec![(2, "b".into())]);
        assert_eq!(store.uids("6").unwrap(), vec![(1, "a".into())]);
        // Back to the Inbox: a new UID, never the old one.
        store
            .upsert_message(&json!({"ID": "a", "LabelIDs": ["0", "5"]}))
            .unwrap();
        assert_eq!(
            store.uids("0").unwrap(),
            vec![(2, "b".into()), (3, "a".into())]
        );
        // The partial update kept the other fields.
        assert_eq!(store.message("a").unwrap().unwrap().subject, "a");
        // All Mail never changed.
        assert_eq!(
            store.uids("5").unwrap(),
            vec![(1, "a".into()), (2, "b".into())]
        );
    }

    #[test]
    fn unchanged_update_reports_no_change() {
        let store = Store::in_memory().unwrap();
        store.upsert_message(&entry("a", &["0"])).unwrap();
        assert!(!store.upsert_message(&entry("a", &["0"])).unwrap());
        assert!(
            store
                .upsert_message(&json!({"ID": "a", "Unread": 1}))
                .unwrap()
        );
    }

    #[test]
    fn local_flags_go_with_their_uid() {
        let store = Store::in_memory().unwrap();
        store.upsert_message(&entry("a", &["0", "5"])).unwrap();
        store.set_local_flag("0", 1, "\\Deleted", true).unwrap();
        store.set_local_flag("5", 1, "$Junk", true).unwrap();
        assert_eq!(
            store.local_flags("0").unwrap()[&1],
            vec!["\\Deleted".to_owned()]
        );
        store.set_label("a", "0", false).unwrap();
        assert!(store.local_flags("0").unwrap().is_empty());
        assert_eq!(
            store.local_flags("5").unwrap()[&1],
            vec!["$Junk".to_owned()]
        );
        store.set_field("a", "Unread", 1).unwrap();
        assert_eq!(store.message("a").unwrap().unwrap().unread, 1);
    }

    #[test]
    fn labels_become_mailboxes() {
        let store = Store::in_memory().unwrap();
        store
            .upsert_label(&Label {
                id: "L1".into(),
                name: "Camping".into(),
                path: "Camping".into(),
                kind: api::LABEL_TYPE_LABEL,
                ..Default::default()
            })
            .unwrap();
        store
            .upsert_label(&Label {
                id: "F1".into(),
                name: "Child".into(),
                path: "Parent/Child".into(),
                kind: api::LABEL_TYPE_FOLDER,
                ..Default::default()
            })
            .unwrap();
        let names: Vec<_> = store
            .mailboxes()
            .unwrap()
            .into_iter()
            .map(|m| m.name)
            .collect();
        assert!(names.contains(&"Labels/Camping".to_owned()));
        assert!(names.contains(&"Folders/Parent/Child".to_owned()));
        store.upsert_message(&entry("a", &["5", "L1"])).unwrap();
        assert_eq!(store.uids("L1").unwrap(), vec![(1, "a".into())]);
        store.delete_label("L1").unwrap();
        assert!(store.mailbox_state("L1").unwrap().is_none());
    }
}
