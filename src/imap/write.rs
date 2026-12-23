//! Commands that change mail, by the rules of Bridge's
//! internal/services/imapservice/connector.go. Each asks Proton first and
//! records the result in the store only once Proton accepts it; Proton's
//! own events later confirm the same state.

use super::*;
use crate::api;
use imap_next::imap_types::extensions::uidplus::{UidElement, UidSet};
use imap_next::imap_types::flag::{StoreResponse, StoreType};

/// Labels that do not count as a place a message is kept, when deciding
/// whether an expunge from Trash or Drafts deletes it for good (Bridge's
/// `removeMessagesFromMailboxWithUnlabelCallOnFolders`).
const NOT_A_PLACE: [&str; 4] = [
    store::LABEL_ALL_MAIL,
    store::LABEL_ALL_DRAFTS,
    "2",  // All Sent
    "12", // All Scheduled
];

/// RFC 3501 5.1.3: modified UTF-7.
pub fn decode_mailbox_name(encoded: &[u8]) -> Option<String> {
    use base64::Engine;
    let text = std::str::from_utf8(encoded).ok()?;
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let end = after.find('-')?;
        let chunk = &after[..end];
        if chunk.is_empty() {
            out.push('&');
        } else {
            let bytes = base64::engine::general_purpose::STANDARD_NO_PAD
                .decode(chunk.replace(',', "/"))
                .ok()?;
            let units: Vec<u16> = bytes
                .chunks(2)
                .map(|c| u16::from_be_bytes([c[0], *c.get(1)?]).into())
                .collect::<Option<_>>()?;
            out.push_str(&String::from_utf16(&units).ok()?);
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Some(out)
}

/// A folder or label named in IMAP: its type, its parent's path (folders
/// only) and its own name.
struct Target {
    kind: u8,
    parent: Option<String>,
    name: String,
}

fn parse_target(name: &str) -> Option<Target> {
    let name = name.trim_end_matches('/');
    if let Some(path) = name.strip_prefix(&format!("{}/", store::FOLDERS_PREFIX)) {
        let (parent, own) = match path.rsplit_once('/') {
            Some((p, o)) => (Some(p.to_owned()), o),
            None => (None, path),
        };
        return (!own.is_empty()).then(|| Target {
            kind: api::LABEL_TYPE_FOLDER,
            parent,
            name: own.to_owned(),
        });
    }
    let label = name.strip_prefix(&format!("{}/", store::LABELS_PREFIX))?;
    (!label.is_empty() && !label.contains('/')).then(|| Target {
        kind: api::LABEL_TYPE_LABEL,
        parent: None,
        name: label.to_owned(),
    })
}

fn uid_set(uids: &[u32]) -> Option<UidSet> {
    let elements: Vec<UidElement> = uids
        .iter()
        .filter_map(|u| NonZeroU32::new(*u).map(UidElement::Single))
        .collect();
    Vec1::try_from(elements).ok().map(UidSet)
}

impl Session {
    /// The selected mailbox, if it may be changed; otherwise answers NO.
    fn writable(&mut self, tag: &Tag<'static>) -> Option<String> {
        match &self.selected {
            Some(s) if !s.read_only => Some(s.label_id.clone()),
            Some(_) => {
                self.server.enqueue_status(no(
                    tag.clone(),
                    "The mailbox was opened read-only (EXAMINE)",
                ));
                None
            }
            None => {
                self.server
                    .enqueue_status(no(tag.clone(), "Select a mailbox first"));
                None
            }
        }
    }

    /// Proton refused part of a change. Some of it may have happened, so
    /// Proton's events are read at once and the client is told what Proton
    /// actually holds before the NO.
    async fn failed(
        &mut self,
        tag: Tag<'static>,
        what: &str,
        error: anyhow::Error,
        may_expunge: bool,
    ) -> Result<()> {
        crate::log!("{what} failed: {error:#}");
        self.shared().backend.refresh().await;
        self.report_changes(may_expunge)?;
        let reason = error.root_cause().to_string();
        self.server
            .enqueue_status(no(tag, &format!("{what} failed: {reason}")));
        Ok(())
    }

    /// Sends a change to Proton; on success, records it in the store.
    async fn change(&mut self, change: Change) -> Result<Option<api::Label>> {
        let label = self.shared().backend.apply(change.clone()).await?;
        let store = self.shared().store.lock().expect("store lock");
        match &change {
            Change::Read { ids, read } => {
                for id in ids {
                    store.set_field(id, "Unread", u8::from(!read))?;
                }
            }
            Change::Forwarded { ids, on } => {
                for id in ids {
                    store.set_field(id, "IsForwarded", u8::from(*on))?;
                }
            }
            Change::Label { ids, label_id, add } => {
                for id in ids {
                    store.set_label(id, label_id, *add)?;
                }
            }
            Change::Delete { ids } => {
                for id in ids {
                    store.delete_message(id)?;
                }
            }
            Change::CreateLabel { .. } | Change::UpdateLabel { .. } => {
                if let Some(label) = &label {
                    store.upsert_label(label)?;
                }
            }
            Change::DeleteLabel { id } => store.delete_label(id)?,
        }
        drop(store);
        Ok(label)
    }

    pub(super) async fn store(
        &mut self,
        tag: Tag<'static>,
        set: &SequenceSet,
        kind: StoreType,
        response: StoreResponse,
        requested: Vec<Flag<'static>>,
        uid: bool,
    ) -> Result<()> {
        let Some(label_id) = self.writable(&tag) else {
            return Ok(());
        };
        let targets = self.resolve(set, uid);
        let current: HashMap<u32, Vec<Flag<'static>>> = self
            .mailbox_messages(&label_id)?
            .into_iter()
            .map(|m| (m.uid, m.flags))
            .collect();
        let forwarded = Flag::Keyword(Atom::try_from(FORWARDED).expect("valid atom"));

        // Message IDs per Proton change: read, unread, star, unstar,
        // forwarded, not forwarded.
        let mut groups: [Vec<String>; 6] = Default::default();
        let mut local: Vec<(u32, String, bool)> = Vec::new();
        for (_, u, id) in &targets {
            let Some(now) = current.get(u) else { continue };
            let wanted: Vec<Flag<'static>> = match kind {
                StoreType::Replace => requested.clone(),
                StoreType::Add => now.iter().chain(&requested).cloned().collect(),
                StoreType::Remove => now
                    .iter()
                    .filter(|f| !requested.contains(f))
                    .cloned()
                    .collect(),
            };
            let had = |f: &Flag<'_>| now.contains(f);
            let has = |f: &Flag<'_>| wanted.contains(f);
            for (i, flag) in [Flag::Seen, Flag::Flagged, forwarded.clone()]
                .iter()
                .enumerate()
            {
                if had(flag) != has(flag) {
                    let group = 2 * i + usize::from(!has(flag));
                    groups[group].push(id.clone());
                }
            }
            // Everything else Proton does not keep. \Draft follows the
            // Drafts label and cannot be set.
            for flag in now.iter().chain(&wanted) {
                if matches!(flag, Flag::Seen | Flag::Flagged | Flag::Draft) || *flag == forwarded {
                    continue;
                }
                if had(flag) != has(flag) {
                    let entry = (*u, flag_name(flag), has(flag));
                    if !local.contains(&entry) {
                        local.push(entry);
                    }
                }
            }
        }

        let [read, unread, star, unstar, fwd, unfwd] = groups;
        let starred = |ids, add| Change::Label {
            ids,
            label_id: store::LABEL_STARRED.into(),
            add,
        };
        let changes = [
            Change::Read {
                ids: read,
                read: true,
            },
            Change::Read {
                ids: unread,
                read: false,
            },
            starred(star, true),
            starred(unstar, false),
            Change::Forwarded { ids: fwd, on: true },
            Change::Forwarded {
                ids: unfwd,
                on: false,
            },
        ];
        for change in changes {
            let empty = match &change {
                Change::Read { ids, .. }
                | Change::Forwarded { ids, .. }
                | Change::Label { ids, .. } => ids.is_empty(),
                _ => false,
            };
            if empty {
                continue;
            }
            if let Err(e) = self.change(change).await {
                return self.failed(tag, "Changing flags", e, false).await;
            }
        }
        {
            let store = self.shared().store.lock().expect("store lock");
            for (u, name, on) in &local {
                store.set_local_flag(&label_id, *u, name, *on)?;
            }
        }

        let now: HashMap<u32, Vec<Flag<'static>>> = self
            .mailbox_messages(&label_id)?
            .into_iter()
            .map(|m| (m.uid, m.flags))
            .collect();
        for (seq, u, _) in &targets {
            let Some(flags) = now.get(u) else { continue };
            if let Some(s) = self.selected.as_mut() {
                s.flags.insert(*u, flags.clone());
            }
            if response == StoreResponse::Answer {
                let mut items = Vec::new();
                if uid {
                    items.push(MessageDataItem::Uid(
                        NonZeroU32::new(*u).expect("UIDs start at 1"),
                    ));
                }
                items.push(MessageDataItem::Flags(
                    flags.iter().cloned().map(FlagFetch::Flag).collect(),
                ));
                self.server.enqueue_data(Data::Fetch {
                    seq: NonZeroU32::new(*seq).expect("sequence numbers start at 1"),
                    items: Vec1::try_from(items).expect("not empty"),
                });
            }
        }
        self.server.enqueue_status(ok(tag, None, "STORE done"));
        Ok(())
    }

    /// COPY adds the destination's label; MOVE also removes the source's
    /// when the source is a label or the destination is not one.
    pub(super) async fn copy(
        &mut self,
        tag: Tag<'static>,
        set: &SequenceSet,
        mailbox: &Mailbox<'_>,
        uid: bool,
        is_move: bool,
    ) -> Result<()> {
        let source = if is_move {
            let Some(source) = self.writable(&tag) else {
                return Ok(());
            };
            source
        } else {
            let Some(s) = &self.selected else {
                self.server
                    .enqueue_status(no(tag, "Select a mailbox first"));
                return Ok(());
            };
            s.label_id.clone()
        };
        let Some(dest) = self.find_mailbox(mailbox)? else {
            self.server.enqueue_status(
                Status::no(Some(tag), Some(Code::TryCreate), "No such mailbox")
                    .expect("valid text"),
            );
            return Ok(());
        };
        let dest = dest.label_id;
        let inbox_sent = [store::LABEL_INBOX, store::LABEL_SENT];
        if dest == store::LABEL_ALL_MAIL {
            self.server
                .enqueue_status(no(tag, "Messages cannot be copied or moved into All Mail"));
            return Ok(());
        }
        if is_move
            && (source == store::LABEL_ALL_MAIL
                || (inbox_sent.contains(&source.as_str())
                    && inbox_sent.contains(&dest.as_str())
                    && source != dest))
        {
            self.server.enqueue_status(no(
                tag,
                "Proton does not allow this move (out of All Mail, or between Inbox and Sent)",
            ));
            return Ok(());
        }
        let targets = self.resolve(set, uid);
        if targets.is_empty() {
            self.server.enqueue_status(ok(tag, None, "Nothing to do"));
            return Ok(());
        }
        let ids: Vec<String> = targets.iter().map(|(_, _, id)| id.clone()).collect();

        let what = if is_move { "Moving" } else { "Copying" };
        let add = Change::Label {
            ids: ids.clone(),
            label_id: dest.clone(),
            add: true,
        };
        if let Err(e) = self.change(add).await {
            return self.failed(tag, what, e, is_move).await;
        }
        let remove_source = is_move && source != dest && {
            let store = self.shared().store.lock().expect("store lock");
            let source_is_label = store
                .label(&source)?
                .is_some_and(|(k, _)| k == api::LABEL_TYPE_LABEL);
            let dest_is_label = store
                .label(&dest)?
                .is_some_and(|(k, _)| k == api::LABEL_TYPE_LABEL);
            source_is_label || !dest_is_label
        };
        if remove_source {
            let remove = Change::Label {
                ids: ids.clone(),
                label_id: source.clone(),
                add: false,
            };
            if let Err(e) = self.change(remove).await {
                return self.failed(tag, what, e, true).await;
            }
        }

        let (validity, dest_uids) = {
            let store = self.shared().store.lock().expect("store lock");
            let validity = store.mailbox_state(&dest)?.map_or(1, |(v, _)| v);
            let mut uids = Vec::new();
            for id in &ids {
                uids.push(store.uid_of(&dest, id)?.unwrap_or(0));
            }
            (validity, uids)
        };
        let source_uids: Vec<u32> = targets.iter().map(|(_, u, _)| *u).collect();
        let code = match (
            NonZeroU32::new(validity),
            uid_set(&source_uids),
            uid_set(&dest_uids),
        ) {
            (Some(uid_validity), Some(source), Some(destination)) if !dest_uids.contains(&0) => {
                Some(Code::CopyUid {
                    uid_validity,
                    source,
                    destination,
                })
            }
            _ => None,
        };
        if is_move {
            // RFC 6851: the COPYUID goes in an untagged OK before the
            // expunges.
            if let Some(code) = code {
                self.server
                    .enqueue_status(Status::ok(None, Some(code), "Moved").expect("valid text"));
            }
            self.report_changes(true)?;
            self.server.enqueue_status(ok(tag, None, "MOVE done"));
        } else {
            self.server.enqueue_status(ok(tag, code, "COPY done"));
        }
        Ok(())
    }

    /// Removes the mailbox's label from messages marked \Deleted (only
    /// those in `uids`, for UID EXPUNGE). In Trash and Drafts, a message
    /// left in no other place is deleted for good.
    pub(super) async fn expunge(
        &mut self,
        tag: Tag<'static>,
        uids: Option<&SequenceSet>,
        respond: bool,
    ) -> Result<()> {
        let Some(label_id) = self.writable(&tag) else {
            return Ok(());
        };
        let messages = self.mailbox_messages(&label_id)?;
        let largest = messages.last().map_or(0, |m| m.uid);
        let ids: Vec<String> = messages
            .iter()
            .filter(|m| m.flags.contains(&Flag::Deleted))
            .filter(|m| uids.is_none_or(|set| in_set(set, m.uid, largest)))
            .map(|m| m.id.clone())
            .collect();
        if !ids.is_empty() {
            if label_id == store::LABEL_ALL_MAIL {
                self.server.enqueue_status(no(
                    tag,
                    "Messages cannot be removed from All Mail; delete them from Trash",
                ));
                return Ok(());
            }
            let remove = Change::Label {
                ids: ids.clone(),
                label_id: label_id.clone(),
                add: false,
            };
            if let Err(e) = self.change(remove).await {
                return self.failed(tag, "Expunging", e, true).await;
            }
            if label_id == store::LABEL_TRASH || label_id == store::LABEL_DRAFTS {
                let homeless: Vec<String> = {
                    let store = self.shared().store.lock().expect("store lock");
                    let mut out = Vec::new();
                    for id in &ids {
                        // Unknown labels count as a place, so a message
                        // with a label Pont has not seen is kept.
                        let kept = store.message(id)?.is_none_or(|m| {
                            m.label_ids
                                .iter()
                                .any(|l| !NOT_A_PLACE.contains(&l.as_str()))
                        });
                        if !kept {
                            out.push(id.clone());
                        }
                    }
                    out
                };
                if !homeless.is_empty()
                    && let Err(e) = self.change(Change::Delete { ids: homeless }).await
                {
                    return self.failed(tag, "Deleting", e, true).await;
                }
            }
        }
        if respond {
            self.report_changes(true)?;
        }
        self.server.enqueue_status(ok(tag, None, "EXPUNGE done"));
        Ok(())
    }

    /// Drafts become Proton drafts, a copy of a message Pont just sent
    /// becomes that sent message, and anything else is imported (Bridge's
    /// `CreateMessage`).
    pub(super) async fn append(
        &mut self,
        tag: Tag<'static>,
        mailbox: &Mailbox<'_>,
        flags: &[Flag<'_>],
        literal: &[u8],
    ) -> Result<()> {
        let Some(info) = self.find_mailbox(mailbox)? else {
            self.server.enqueue_status(
                Status::no(Some(tag), Some(Code::TryCreate), "No such mailbox")
                    .expect("valid text"),
            );
            return Ok(());
        };
        if info.label_id == store::LABEL_ALL_MAIL {
            self.server
                .enqueue_status(no(tag, "Messages cannot be added to All Mail"));
            return Ok(());
        }
        let request = Append {
            label_id: &info.label_id,
            literal,
            seen: flags.contains(&Flag::Seen),
            flagged: flags.contains(&Flag::Flagged),
            answered: flags.contains(&Flag::Answered),
        };
        let entry = match self.shared().backend.append(request).await {
            Ok(entry) => entry,
            Err(e) => return self.failed(tag, "Adding the message", e, false).await,
        };
        let id = entry
            .get("ID")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let (validity, uid) = {
            let store = self.shared().store.lock().expect("store lock");
            store.upsert_message(&entry)?;
            let validity = store.mailbox_state(&info.label_id)?.map_or(1, |(v, _)| v);
            (validity, store.uid_of(&info.label_id, &id)?)
        };
        let code = match (NonZeroU32::new(validity), uid.and_then(NonZeroU32::new)) {
            (Some(uid_validity), Some(uid)) => Some(Code::AppendUid { uid_validity, uid }),
            _ => None,
        };
        self.server.enqueue_status(ok(tag, code, "APPEND done"));
        Ok(())
    }

    fn decoded(&mut self, tag: &Tag<'static>, mailbox: &Mailbox<'_>) -> Option<String> {
        let name = decode_mailbox_name(&mailbox_bytes(mailbox));
        if name.is_none() {
            self.server.enqueue_status(bad(
                tag.clone(),
                "The mailbox name is not valid modified UTF-7",
            ));
        }
        name
    }

    fn parent_id(&mut self, tag: &Tag<'static>, target: &Target) -> Result<Option<Option<String>>> {
        let Some(parent) = &target.parent else {
            return Ok(Some(None));
        };
        let id = self
            .shared()
            .store
            .lock()
            .expect("store lock")
            .label_by_path(api::LABEL_TYPE_FOLDER, parent)?;
        if id.is_none() {
            self.server.enqueue_status(no(
                tag.clone(),
                &format!("The parent folder {parent} does not exist"),
            ));
            return Ok(None);
        }
        Ok(Some(id))
    }

    pub(super) async fn create(&mut self, tag: Tag<'static>, mailbox: &Mailbox<'_>) -> Result<()> {
        let Some(name) = self.decoded(&tag, mailbox) else {
            return Ok(());
        };
        let Some(target) = parse_target(&name) else {
            self.server.enqueue_status(no(
                tag,
                "New mailboxes go under Folders/ or Labels/; labels cannot nest",
            ));
            return Ok(());
        };
        if self.find_mailbox(mailbox)?.is_some() {
            self.server
                .enqueue_status(no(tag, "That mailbox already exists"));
            return Ok(());
        }
        let Some(parent_id) = self.parent_id(&tag, &target)? else {
            return Ok(());
        };
        let change = Change::CreateLabel {
            name: target.name,
            kind: target.kind,
            parent_id,
        };
        match self.change(change).await {
            Ok(_) => self.server.enqueue_status(ok(tag, None, "CREATE done")),
            Err(e) => return self.failed(tag, "Creating the mailbox", e, false).await,
        };
        Ok(())
    }

    /// Only folders and labels can be deleted or renamed.
    fn user_mailbox(
        &mut self,
        tag: &Tag<'static>,
        mailbox: &Mailbox<'_>,
    ) -> Result<Option<(String, u8)>> {
        let Some(info) = self.find_mailbox(mailbox)? else {
            self.server
                .enqueue_status(no(tag.clone(), "No such mailbox"));
            return Ok(None);
        };
        let label = self
            .shared()
            .store
            .lock()
            .expect("store lock")
            .label(&info.label_id)?;
        match label {
            Some((kind, _)) => Ok(Some((info.label_id, kind))),
            None => {
                self.server.enqueue_status(no(
                    tag.clone(),
                    "Proton's own mailboxes cannot be deleted or renamed",
                ));
                Ok(None)
            }
        }
    }

    pub(super) async fn delete(&mut self, tag: Tag<'static>, mailbox: &Mailbox<'_>) -> Result<()> {
        let Some((id, _)) = self.user_mailbox(&tag, mailbox)? else {
            return Ok(());
        };
        if let Err(e) = self.change(Change::DeleteLabel { id: id.clone() }).await {
            return self.failed(tag, "Deleting the mailbox", e, false).await;
        }
        if self.selected.as_ref().is_some_and(|s| s.label_id == id) {
            self.selected = None;
        }
        self.server.enqueue_status(ok(tag, None, "DELETE done"));
        Ok(())
    }

    pub(super) async fn rename(
        &mut self,
        tag: Tag<'static>,
        from: &Mailbox<'_>,
        to: &Mailbox<'_>,
    ) -> Result<()> {
        let Some((id, kind)) = self.user_mailbox(&tag, from)? else {
            return Ok(());
        };
        let Some(name) = self.decoded(&tag, to) else {
            return Ok(());
        };
        let Some(target) = parse_target(&name).filter(|t| t.kind == kind) else {
            self.server.enqueue_status(no(
                tag,
                "A folder stays under Folders/ and a label under Labels/; labels cannot nest",
            ));
            return Ok(());
        };
        if self.find_mailbox(to)?.is_some() {
            self.server
                .enqueue_status(no(tag, "That mailbox already exists"));
            return Ok(());
        }
        let Some(parent_id) = self.parent_id(&tag, &target)? else {
            return Ok(());
        };
        let change = Change::UpdateLabel {
            id,
            name: target.name,
            parent_id,
        };
        if let Err(e) = self.change(change).await {
            return self.failed(tag, "Renaming the mailbox", e, false).await;
        }
        self.server.enqueue_status(ok(tag, None, "RENAME done"));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailbox_names_round_trip() {
        for name in [
            "Labels/Camping",
            "A&B",
            "~peter/mail/台北/日本語",
            "Folders/Ünïcode 😀",
        ] {
            assert_eq!(
                decode_mailbox_name(encode_mailbox_name(name).as_bytes()).as_deref(),
                Some(name)
            );
        }
        assert!(decode_mailbox_name(b"&broken").is_none());
    }

    #[test]
    fn targets() {
        let t = parse_target("Folders/Work/2026").unwrap();
        assert_eq!(
            (t.kind, t.parent.as_deref(), t.name.as_str()),
            (api::LABEL_TYPE_FOLDER, Some("Work"), "2026")
        );
        let t = parse_target("Labels/Camping/").unwrap();
        assert_eq!(
            (t.kind, t.parent, t.name.as_str()),
            (api::LABEL_TYPE_LABEL, None, "Camping")
        );
        assert!(parse_target("Labels/A/B").is_none());
        assert!(parse_target("Archive2").is_none());
        assert!(parse_target("Folders/").is_none());
    }
}
