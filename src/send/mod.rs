//! Sending, drafts and imports: the SMTP side of Pont, following Bridge's
//! internal/services/smtp and the message-creating parts of its IMAP
//! connector.

pub mod contacts;
pub mod import;
pub mod outgoing;
pub mod packages;
pub mod prefs;
pub mod recorder;

use crate::api::{self, Client, Recipient};
use crate::keys::{Crypto, PublicKeys, SessionKey};
use anyhow::{Context, Result, anyhow, bail};
use outgoing::{Attachment, Outgoing};
use prefs::SendPreferences;
use recorder::{Begin, Recorder};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Bridge's message IDs for messages without one; Pont's are the same
/// shape on its own domain.
const INTERNAL_ID_DOMAIN: &str = "pont.invalid";

/// go-proton-api's `CreateDraftAction`.
const ACTION_REPLY: u8 = 0;
const ACTION_FORWARD: u8 = 2;

/// Bridge's `SanitizeEmail`: the address without a "+tag".
fn sanitize(email: &str) -> String {
    match email.split_once('@') {
        Some((local, domain)) => {
            let base = local.split('+').next().unwrap_or(local);
            format!("{base}@{domain}").to_ascii_lowercase()
        }
        None => email.to_ascii_lowercase(),
    }
}

/// Bridge's `constructEmail`: keeps the "+tag" the client wrote on the
/// account's own address.
fn construct_email(header: &str, owned: &str) -> String {
    let (Some((local, _)), Some((owned_local, owned_domain))) =
        (header.split_once('@'), owned.split_once('@'))
    else {
        return owned.to_owned();
    };
    match local.split_once('+') {
        Some((_, tag)) if !tag.contains('+') => format!("{owned_local}+{tag}@{owned_domain}"),
        _ => owned.to_owned(),
    }
}

fn addresses_of(list: &[Recipient]) -> Vec<String> {
    list.iter().map(|r| r.address.clone()).collect()
}

/// The same message to the same recipients is still being sent, so the
/// client is asked to try again rather than told it went.
#[derive(Debug)]
pub struct StillSending;

impl std::fmt::Display for StillSending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Still sending this message; try again shortly")
    }
}

impl std::error::Error for StillSending {}

pub struct Outbox {
    pub client: Arc<Client>,
    pub crypto: Arc<dyn Crypto>,
    pub public: Arc<dyn PublicKeys>,
    /// The account's current addresses.
    pub addresses: Arc<dyn Fn() -> Vec<api::Address> + Send + Sync>,
    pub recorder: Recorder,
}

impl Outbox {
    fn address_for(&self, email: &str) -> Option<api::Address> {
        let wanted = sanitize(email);
        (self.addresses)()
            .into_iter()
            .find(|a| sanitize(&a.email) == wanted)
    }

    /// Bridge's `getImportAddress` in combined mode: the sender's address
    /// if it is the account's, else the first address.
    fn import_address(&self, message: &Outgoing) -> Result<api::Address> {
        message
            .sender
            .as_ref()
            .and_then(|s| self.address_for(&s.address))
            .or_else(|| (self.addresses)().into_iter().next())
            .ok_or_else(|| anyhow!("the account has no address"))
    }

    /// Sends a message the client submitted over SMTP. `to` is the
    /// envelope's recipients.
    pub async fn send(&self, envelope_from: &str, to: &[String], raw: &[u8]) -> Result<()> {
        if self.address_for(envelope_from).is_none() {
            bail!("{envelope_from} is not an address of this account");
        }
        let hash = recorder::message_hash(raw);
        let pending = match self.recorder.begin(&hash, to).await {
            Begin::Send(p) => p,
            Begin::AlreadySent => {
                crate::log!(
                    "The same message went to the same recipients recently; not sending it again."
                );
                return Ok(());
            }
            Begin::StillSending => return Err(StillSending.into()),
        };
        let mut message = outgoing::parse(raw)?;
        let from = match &message.sender {
            Some(sender) => self
                .address_for(&sender.address)
                .ok_or_else(|| anyhow!("{} is not an address of this account", sender.address))?,
            None => self.address_for(envelope_from).expect("checked above"),
        };
        if from.send != 1 || from.status != 1 {
            bail!("{} cannot send mail", from.email);
        }
        let settings = self.client.mail_settings().await?;
        if settings.attach_public_key == 1 {
            let (key, fingerprint) = self.crypto.primary_public_key(&from.id)?;
            let short: String = fingerprint
                .chars()
                .take(8)
                .collect::<String>()
                .to_uppercase();
            let name = if from.display_name.is_empty() {
                &from.email
            } else {
                &from.display_name
            };
            message.attachments.push(Attachment {
                name: format!("publickey - {name} - 0x{short}.asc"),
                mime_type: "application/pgp-keys".into(),
                content_id: String::new(),
                disposition: "attachment".into(),
                data: key.into_bytes(),
            });
        }

        let mut references = message.references.clone();
        if !message.in_reply_to.is_empty() {
            references.push(message.in_reply_to.clone());
        }
        let (parent_id, drafts_to_delete) = self.parent(&references).await.unwrap_or_else(|e| {
            crate::log!("Finding the message this replies to failed: {e:#}");
            (None, Vec::new())
        });

        let body = if message.mime_type == "text/html" {
            &message.rich_body
        } else {
            &message.plain_body
        };
        let draft = self
            .create_draft(&from, to, &message, body, parent_id.as_deref())
            .await
            .context("creating the draft")?;
        let attachments = self
            .upload_attachments(&from.id, &draft.id, &message.attachments)
            .await
            .context("uploading attachments")?;

        let mut recipients = BTreeMap::new();
        let all = draft
            .to_list
            .iter()
            .chain(&draft.cc_list)
            .chain(&draft.bcc_list);
        for address in all.map(|a| a.address.clone()) {
            let prefs = self
                .preferences(&settings, &message.mime_type, &address)
                .await
                .with_context(|| format!("deciding how to send to {address}"))?;
            recipients.insert(address, prefs);
        }
        let ctx = packages::Context {
            crypto: self.crypto.as_ref(),
            public: self.public.as_ref(),
            address_id: &from.id,
            attachments: &attachments,
        };
        let request = packages::send_request(&ctx, &message, &recipients)?;
        let sent = self
            .client
            .send_draft(&draft.id, &request)
            .await
            .context("sending the draft")?;
        if !drafts_to_delete.is_empty()
            && let Err(e) = self.client.delete_messages(&drafts_to_delete).await
        {
            crate::log!("Removing the replaced drafts failed: {e:#}");
        }
        pending.sent(&sent.id);
        Ok(())
    }

    /// Bridge's `getParentID`: a non-draft message among Pont's own IDs in
    /// the references; else the last outside reference, if it names one
    /// received or sent message (or one sent message among several).
    /// Drafts found among Pont's IDs are deleted once the send succeeds.
    async fn parent(&self, references: &[String]) -> Result<(Option<String>, Vec<String>)> {
        let suffix = format!("@{INTERNAL_ID_DOMAIN}");
        let (internal, external): (Vec<&String>, Vec<&String>) =
            references.iter().partition(|r| r.ends_with(&suffix));
        let mut parent = None;
        let mut drafts = Vec::new();
        for reference in internal {
            let id = reference.trim_end_matches(&suffix);
            for m in self.client.metadata_matching(json!({ "ID": [id] })).await? {
                if m.is_draft() {
                    drafts.push(m.id);
                } else {
                    parent = Some(m.id);
                }
            }
        }
        if parent.is_none()
            && let Some(last) = external.last()
        {
            let found = self
                .client
                .metadata_matching(json!({ "ExternalID": last }))
                .await?;
            parent = match found.as_slice() {
                [one] if one.flags & (api::MESSAGE_FLAG_SENT | api::MESSAGE_FLAG_RECEIVED) != 0 => {
                    Some(one.id.clone())
                }
                [] | [_] => None,
                many => many
                    .iter()
                    .find(|m| m.flags & api::MESSAGE_FLAG_SENT != 0)
                    .map(|m| m.id.clone()),
            };
        }
        Ok((parent, drafts))
    }

    /// Bridge's `createDraft`: the sender must be the account's; To keeps
    /// only envelope recipients, and envelope recipients in no list
    /// become Bcc.
    async fn create_draft(
        &self,
        from: &api::Address,
        to: &[String],
        message: &Outgoing,
        body: &str,
        parent_id: Option<&str>,
    ) -> Result<api::MessageMetadata> {
        let sender = match &message.sender {
            Some(s) => Recipient {
                name: s.name.clone(),
                address: construct_email(&s.address, &from.email),
            },
            None => Recipient {
                name: String::new(),
                address: from.email.clone(),
            },
        };
        let to_list: Vec<Recipient> = message
            .to
            .iter()
            .filter(|r| to.iter().any(|t| t.eq_ignore_ascii_case(&r.address)))
            .cloned()
            .collect();
        let mut bcc = message.bcc.clone();
        for recipient in to {
            let listed = to_list
                .iter()
                .chain(&message.cc)
                .chain(&bcc)
                .any(|r| r.address.eq_ignore_ascii_case(recipient));
            if !listed {
                bcc.push(Recipient {
                    name: String::new(),
                    address: recipient.clone(),
                });
            }
        }
        // Thunderbird marks forwards with both In-Reply-To and
        // X-Forwarded-Message-Id; Bridge treats a message without
        // In-Reply-To as a forward.
        let action = if !message.in_reply_to.is_empty() && message.in_reply_to != message.x_forward
        {
            ACTION_REPLY
        } else {
            ACTION_FORWARD
        };
        self.draft_request(
            from,
            sender,
            to_list,
            message.cc.clone(),
            bcc,
            message,
            body,
            parent_id,
            Some(action),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn draft_request(
        &self,
        from: &api::Address,
        sender: Recipient,
        to: Vec<Recipient>,
        cc: Vec<Recipient>,
        bcc: Vec<Recipient>,
        message: &Outgoing,
        body: &str,
        parent_id: Option<&str>,
        action: Option<u8>,
    ) -> Result<api::MessageMetadata> {
        // go-proton-api encrypts draft bodies without a signature.
        let encrypted = self
            .crypto
            .encrypt_armored(&from.id, body.as_bytes(), false)?;
        let mut draft = json!({
            "Subject": message.subject,
            "Sender": sender,
            "ToList": to,
            "CCList": cc,
            "BCCList": bcc,
            "Body": encrypted,
            "MIMEType": message.mime_type,
            "Unread": 0,
        });
        if !message.external_id.is_empty() {
            draft["ExternalID"] = message.external_id.clone().into();
        }
        let mut request = json!({
            "Message": draft,
            "AttachmentKeyPackets": [],
            "Action": action.unwrap_or(ACTION_REPLY),
        });
        if let Some(parent) = parent_id {
            request["ParentID"] = parent.into();
        }
        self.client.create_draft(&request).await
    }

    async fn upload_attachments(
        &self,
        address_id: &str,
        draft_id: &str,
        attachments: &[Attachment],
    ) -> Result<Vec<(String, SessionKey)>> {
        let mut out = Vec::new();
        for att in attachments {
            let signature = self.crypto.sign_detached(address_id, &att.data)?;
            let split = self.crypto.encrypt_split(address_id, &att.data, false)?;
            let id = self
                .client
                .upload_attachment(api::AttachmentUpload {
                    message_id: draft_id.to_owned(),
                    filename: att.name.clone(),
                    mime_type: att.mime_type.clone(),
                    disposition: att.disposition.clone(),
                    content_id: att.content_id.clone(),
                    key_packets: split.key_packets,
                    data_packet: split.data_packet,
                    signature,
                })
                .await
                .with_context(|| format!("uploading {}", att.name))?;
            out.push((id, split.session_key));
        }
        Ok(out)
    }

    /// Bridge's `getRecipients` for one address: Proton's keys for it, the
    /// contact's settings, and the account's mail settings.
    async fn preferences(
        &self,
        settings: &api::MailSettings,
        composer_mime_type: &str,
        address: &str,
    ) -> Result<SendPreferences> {
        let (keys, kind) = self.client.public_keys(address).await?;
        let contact = match self
            .client
            .contact_emails(address)
            .await?
            .into_iter()
            .find(|c| c.email == address)
        {
            Some(c) => {
                let cards = self.client.contact_cards(&c.contact_id).await?;
                contacts::settings(&cards, address, self.crypto.as_ref())?
            }
            None => prefs::ContactSettings::none(),
        };
        prefs::build(
            &contact,
            settings,
            &keys,
            composer_mime_type,
            kind == api::RECIPIENT_INTERNAL,
            self.public.as_ref(),
        )
    }

    /// A draft saved by the client: a Proton draft with its attachments
    /// (Bridge's `createDraftWithParser`). Returns its ID.
    pub async fn save_draft(&self, raw: &[u8]) -> Result<String> {
        let message = outgoing::parse(raw)?;
        let from = self.import_address(&message)?;
        let body = if message.rich_body.is_empty() {
            &message.plain_body
        } else {
            &message.rich_body
        };
        let sender = Recipient {
            name: from.display_name.clone(),
            address: from.email.clone(),
        };
        let draft = self
            .draft_request(
                &from,
                sender,
                message.to.clone(),
                message.cc.clone(),
                message.bcc.clone(),
                &message,
                body,
                None,
                None,
            )
            .await
            .context("creating the draft")?;
        self.upload_attachments(&from.id, &draft.id, &message.attachments)
            .await
            .context("adding attachments to the draft")?;
        Ok(draft.id)
    }

    /// Adds a message to a mailbox through Proton's import (Bridge's
    /// `importMessage`). Returns its ID.
    pub async fn import(
        &self,
        raw: &[u8],
        label_ids: Vec<String>,
        unread: bool,
        flags: u64,
    ) -> Result<String> {
        let message = outgoing::parse(raw)?;
        let address = self.import_address(&message)?;
        let encrypted = import::encrypt_rfc822(self.crypto.as_ref(), &address.id, raw)?;
        let metadata = json!({
            "AddressID": address.id,
            "LabelIDs": label_ids,
            "Unread": u8::from(unread),
            "Flags": flags,
        });
        self.client.import(encrypted, &metadata).await
    }

    /// The Proton ID of a message just sent through Pont that matches the
    /// copy the client saves in Sent (Bridge's `HasEntryWait`).
    pub async fn sent_copy(&self, raw: &[u8]) -> Option<String> {
        let message = outgoing::parse(raw).ok()?;
        let to: Vec<String> = addresses_of(&message.to)
            .into_iter()
            .chain(addresses_of(&message.cc))
            .chain(addresses_of(&message.bcc))
            .collect();
        self.recorder
            .sent_id(&recorder::message_hash(raw), &to)
            .await
    }
}

/// Bridge's flags for an imported message (connector.go, `CreateMessage`).
pub fn import_flags(label_id: &str, raw: &[u8], answered: bool) -> u64 {
    use crate::store::{LABEL_INBOX, LABEL_SENT};
    let received = || {
        mail_parser::MessageParser::default()
            .parse_headers(raw)
            .is_some_and(|m| m.header("Received").is_some())
    };
    let mut flags = if label_id == LABEL_INBOX {
        api::MESSAGE_FLAG_RECEIVED
    } else if label_id == LABEL_SENT {
        api::MESSAGE_FLAG_SENT
    } else if received() {
        api::MESSAGE_FLAG_RECEIVED
    } else {
        api::MESSAGE_FLAG_SENT
    };
    if answered {
        flags |= api::MESSAGE_FLAG_REPLIED;
    }
    flags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plus_addresses() {
        assert_eq!(sanitize("Me+news@Example.com"), "me@example.com");
        assert_eq!(
            construct_email("me+news@example.com", "me@example.com"),
            "me+news@example.com"
        );
        assert_eq!(
            construct_email("me@example.com", "me@example.com"),
            "me@example.com"
        );
    }

    #[test]
    fn imported_flags() {
        assert_eq!(
            import_flags("0", b"Subject: x\r\n\r\n", false),
            api::MESSAGE_FLAG_RECEIVED
        );
        assert_eq!(
            import_flags("7", b"Subject: x\r\n\r\n", true),
            api::MESSAGE_FLAG_SENT | api::MESSAGE_FLAG_REPLIED
        );
        assert_eq!(
            import_flags("6", b"Received: by x\r\nSubject: x\r\n\r\n", false),
            api::MESSAGE_FLAG_RECEIVED
        );
        assert_eq!(
            import_flags("6", b"Subject: x\r\n\r\n", false),
            api::MESSAGE_FLAG_SENT
        );
    }
}
