//! The message history a primary device hands to a newly linked one (link-and-sync).

use std::collections::HashMap;

use chrono::{TimeZone, Utc};
use futures::AsyncRead;
use libsignal_service::{
    content::{Content, ContentBody, Metadata},
    libsignal_account_keys::BackupKey,
    message_backup::MessageBackupReader,
    proto::{
        self,
        attachment_pointer::{AttachmentIdentifier, Flags},
        backups::{
            self, body_range, chat_item, file_pointer::locator_info::IntegrityCheck, frame,
            message_attachment, recipient,
        },
        data_message, sync_message, AttachmentPointer, DataMessage, EditMessage, GroupContextV2,
        SyncMessage,
    },
    protocol::Aci,
    push_service::{AttachmentDownload, DEFAULT_DEVICE_ID},
    zkgroup::GroupMasterKeyBytes,
};
use tracing::debug;

use crate::store::{Store, Thread};
use crate::{Error, Manager};

use super::Registered;

/// What the history held besides its messages.
#[derive(Debug, Default)]
pub struct History {
    /// How many messages, edits and reactions were saved.
    pub messages: usize,
    /// How each chat was kept on the primary device: archived, pinned, muted, marked unread.
    pub chats: Vec<(Thread, backups::Chat)>,
    /// The sent timestamp of the latest message read in each chat.
    pub read: HashMap<Thread, u64>,
}

impl<S: Store> Manager<S, Registered> {
    /// Downloads the history archive that [`Manager::transfer_archive`] points to.
    pub async fn download_history(
        &self,
        cdn: u32,
        key: &str,
    ) -> Result<AttachmentDownload<impl AsyncRead + Send + Unpin>, Error<S::Error>> {
        let mut service = self.state.identified_push_service();
        Ok(service.download_transfer_archive(cdn, key).await?)
    }

    /// Saves the messages of a downloaded history archive, which the ephemeral backup key of
    /// the linking decrypts (see [`RegistrationData::ephemeral_backup_key`]).
    ///
    /// [`RegistrationData::ephemeral_backup_key`]: super::RegistrationData::ephemeral_backup_key
    pub async fn import_history(&self, data: Vec<u8>) -> Result<History, Error<S::Error>> {
        let key = self
            .registration_data()
            .ephemeral_backup_key()
            .ok_or(Error::MissingKeyError("ephemeral backup key".into()))?;
        let me = self.registration_data().service_ids.aci();
        let reader = MessageBackupReader::new(&BackupKey(key), &me, data)?;
        debug!(version = reader.info.version, "reading message history");

        let mut import = Import::new(me);
        let mut history = History::default();
        let now = Utc::now().timestamp_millis() as u64;
        for frame in reader {
            match frame?.item {
                Some(frame::Item::Recipient(r)) => import.recipient(r),
                Some(frame::Item::Chat(c)) => {
                    if let Some(thread) = import.chat(&c) {
                        history.chats.push((thread, c));
                    }
                }
                Some(frame::Item::ChatItem(item)) => {
                    let gone = item.expire_start_date.zip(item.expires_in_ms);
                    if gone.is_some_and(|(start, ms)| start.saturating_add(ms) < now) {
                        continue;
                    }

                    let Some((thread, contents)) = import.item(&item) else {
                        continue;
                    };

                    if import.read(&item) {
                        let sent = item.revisions.first().unwrap_or(&item).date_sent;
                        let read = history.read.entry(thread.clone()).or_default();
                        *read = (*read).max(sent);
                    }

                    for content in contents {
                        self.store.save_message(&thread, content).await?;
                        history.messages += 1;
                    }
                }
                _ => {}
            }
        }

        Ok(history)
    }
}

/// Who and where the frames refer to, by their ids within the backup.
struct Import {
    me: Aci,
    people: HashMap<u64, Aci>,
    groups: HashMap<u64, GroupMasterKeyBytes>,
    chats: HashMap<u64, Thread>,
}

impl Import {
    fn new(me: Aci) -> Self {
        let (people, groups, chats) = Default::default();
        Self {
            me,
            people,
            groups,
            chats,
        }
    }

    fn recipient(&mut self, r: backups::Recipient) {
        match r.destination {
            Some(recipient::Destination::Contact(c)) => {
                let aci = c
                    .aci
                    .and_then(|a| a.try_into().ok())
                    .map(Aci::from_uuid_bytes);
                if let Some(aci) = aci {
                    self.people.insert(r.id, aci);
                }
            }
            Some(recipient::Destination::Self_(_)) => _ = self.people.insert(r.id, self.me),
            Some(recipient::Destination::Group(g)) => {
                if let Ok(key) = g.master_key.try_into() {
                    self.groups.insert(r.id, key);
                }
            }
            _ => {}
        }
    }

    fn chat(&mut self, c: &backups::Chat) -> Option<Thread> {
        let thread = match (
            self.people.get(&c.recipient_id),
            self.groups.get(&c.recipient_id),
        ) {
            (Some(&aci), _) => Thread::Contact(aci.into()),
            (_, Some(&key)) => Thread::Group(key),
            _ => return None,
        };

        self.chats.insert(c.id, thread.clone());
        Some(thread)
    }

    /// Whether the item counts as read: anything sent, or received and read.
    fn read(&self, item: &backups::ChatItem) -> bool {
        match &item.directional_details {
            Some(chat_item::DirectionalDetails::Incoming(i)) => i.read,
            Some(chat_item::DirectionalDetails::Outgoing(_)) => true,
            _ => false,
        }
    }

    /// The contents an item makes, as they would have come: the message, its edits, then its
    /// reactions.
    fn item(&self, item: &backups::ChatItem) -> Option<(Thread, Vec<Content>)> {
        let thread = self.chats.get(&item.chat_id)?.clone();
        let author = *self.people.get(&item.author_id)?;
        let first = item.revisions.first().unwrap_or(item);
        let mut out = Vec::new();
        for (i, rev) in item.revisions.iter().chain([item]).enumerate() {
            let Some(dm) = self.data_message(&thread, rev) else {
                continue;
            };

            let edit = (i > 0).then(|| EditMessage {
                target_sent_timestamp: Some(first.date_sent),
                data_message: Some(dm.clone()),
            });
            out.push(self.content(&thread, author, rev.date_sent, dm, edit));
        }

        if out.is_empty() {
            return None;
        }

        let target = Some(author.service_id_string());
        let reactions = match &item.item {
            Some(chat_item::Item::StandardMessage(m)) => m.reactions.as_slice(),
            _ => &[],
        };
        for r in reactions {
            let Some(&who) = self.people.get(&r.author_id) else {
                continue;
            };

            let dm = DataMessage {
                reaction: Some(data_message::Reaction {
                    emoji: Some(r.emoji.clone()),
                    remove: Some(false),
                    target_author_aci: target.clone(),
                    target_sent_timestamp: Some(first.date_sent),
                    ..Default::default()
                }),
                timestamp: Some(r.sent_timestamp),
                group_v2: group(&thread),
                ..Default::default()
            };
            out.push(self.content(&thread, who, r.sent_timestamp, dm, None));
        }

        Some((thread, out))
    }

    /// A message or edit from `author`; ours as a transcript of what the primary device sent.
    fn content(
        &self,
        thread: &Thread,
        author: Aci,
        ts: u64,
        dm: DataMessage,
        edit: Option<EditMessage>,
    ) -> Content {
        let at = Utc
            .timestamp_millis_opt(ts as i64)
            .single()
            .unwrap_or_default();
        let metadata = Metadata {
            sender: author.into(),
            destination: self.me.into(),
            sender_device: *DEFAULT_DEVICE_ID,
            pni_verified: None,
            client_timestamp: at,
            server_timestamp: at,
            needs_receipt: false,
            unidentified_sender: false,
            was_plaintext: false,
            server_guid: None,
        };

        let body = match (author == self.me, edit) {
            (false, None) => ContentBody::DataMessage(dm),
            (false, Some(edit)) => ContentBody::EditMessage(edit),
            (true, edit) => {
                let destination = match thread {
                    Thread::Contact(to) => Some(to.service_id_string()),
                    Thread::Group(_) => None,
                };
                let (message, edit_message) = match edit {
                    Some(edit) => (None, Some(edit)),
                    None => (Some(dm), None),
                };
                let sent = sync_message::Sent {
                    destination_service_id: destination,
                    timestamp: Some(ts),
                    message,
                    edit_message,
                    ..Default::default()
                };
                ContentBody::SynchronizeMessage(SyncMessage {
                    content: Some(sync_message::Content::Sent(sent)),
                    ..Default::default()
                })
            }
        };
        Content::from_body(body, metadata)
    }

    /// The data message of a standard message; other items have none.
    fn data_message(&self, thread: &Thread, item: &backups::ChatItem) -> Option<DataMessage> {
        let Some(chat_item::Item::StandardMessage(m)) = &item.item else {
            return None;
        };

        let text = m.text.as_ref();
        let quote = m.quote.as_ref().map(|q| data_message::Quote {
            id: q.target_sent_timestamp,
            author_aci: self.people.get(&q.author_id).map(|a| a.service_id_string()),
            text: q.text.as_ref().map(|t| t.body.clone()),
            body_ranges: q
                .text
                .iter()
                .flat_map(|t| &t.body_ranges)
                .map(body_range)
                .collect(),
            ..Default::default()
        });
        Some(DataMessage {
            body: text.map(|t| t.body.clone()),
            body_ranges: text
                .iter()
                .flat_map(|t| &t.body_ranges)
                .map(body_range)
                .collect(),
            attachments: m.attachments.iter().filter_map(attachment).collect(),
            quote,
            timestamp: Some(item.date_sent),
            group_v2: group(thread),
            expire_timer: item.expires_in_ms.map(|ms| (ms / 1000) as u32),
            ..Default::default()
        })
    }
}

fn group(thread: &Thread) -> Option<GroupContextV2> {
    match thread {
        Thread::Group(key) => Some(GroupContextV2 {
            master_key: Some(key.to_vec()),
            ..Default::default()
        }),
        Thread::Contact(_) => None,
    }
}

fn body_range(r: &backups::BodyRange) -> proto::BodyRange {
    let value = match &r.associated_value {
        Some(body_range::AssociatedValue::MentionAci(aci)) => {
            let aci = Aci::from_uuid_bytes(aci.as_slice().try_into().unwrap_or_default());
            Some(proto::body_range::AssociatedValue::MentionAci(
                aci.service_id_string(),
            ))
        }
        Some(body_range::AssociatedValue::Style(s)) => {
            Some(proto::body_range::AssociatedValue::Style(*s))
        }
        None => None,
    };
    proto::BodyRange {
        start: Some(r.start),
        length: Some(r.length),
        associated_value: value,
    }
}

/// An attachment still on the transit CDN, where the primary device's messages put it.
fn attachment(a: &backups::MessageAttachment) -> Option<AttachmentPointer> {
    let file = a.pointer.as_ref()?;
    let at = file.locator_info.as_ref()?;
    let digest = match &at.integrity_check {
        Some(IntegrityCheck::EncryptedDigest(d)) => Some(d.clone()),
        _ => None,
    };
    let flags = match a.flag() {
        message_attachment::Flag::VoiceMessage => Some(Flags::VoiceMessage as u32),
        message_attachment::Flag::Borderless => Some(Flags::Borderless as u32),
        message_attachment::Flag::Gif => Some(Flags::Gif as u32),
        message_attachment::Flag::None => None,
    };
    Some(AttachmentPointer {
        attachment_identifier: Some(AttachmentIdentifier::CdnKey(at.transit_cdn_key.clone()?)),
        cdn_number: at.transit_cdn_number,
        key: Some(at.key.clone()),
        digest,
        size: Some(at.size),
        content_type: file.content_type.clone(),
        file_name: file.file_name.clone(),
        width: file.width,
        height: file.height,
        caption: file.caption.clone(),
        blur_hash: file.blur_hash.clone(),
        upload_timestamp: at.transit_tier_upload_timestamp,
        incremental_mac: file.incremental_mac.clone(),
        chunk_size: file.incremental_mac_chunk_size,
        flags,
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use libsignal_service::proto::backups::{
        chat_item::{IncomingMessageDetails, OutgoingMessageDetails},
        Contact, Group, Quote, Reaction, Recipient, Self_, StandardMessage, Text,
    };

    use super::*;

    const ME: Aci = Aci::from_uuid_bytes([1; 16]);
    const BOB: Aci = Aci::from_uuid_bytes([2; 16]);
    const KEY: GroupMasterKeyBytes = [3; 32];

    fn import() -> Import {
        let mut import = Import::new(ME);
        let contact = Contact {
            aci: Some(vec![2; 16]),
            ..Default::default()
        };
        let people = [
            (1, recipient::Destination::Self_(Self_::default())),
            (2, recipient::Destination::Contact(contact)),
            (
                3,
                recipient::Destination::Group(Group {
                    master_key: KEY.to_vec(),
                    ..Default::default()
                }),
            ),
        ];
        for (id, d) in people {
            import.recipient(Recipient {
                id,
                destination: Some(d),
            });
        }

        for (id, recipient_id) in [(10, 2), (11, 3)] {
            import.chat(&backups::Chat {
                id,
                recipient_id,
                ..Default::default()
            });
        }

        import
    }

    fn text(body: &str) -> Option<chat_item::Item> {
        let text = Text {
            body: body.into(),
            ..Default::default()
        };
        let m = StandardMessage {
            text: Some(text),
            ..Default::default()
        };
        Some(chat_item::Item::StandardMessage(m))
    }

    fn incoming(read: bool) -> Option<chat_item::DirectionalDetails> {
        let details = IncomingMessageDetails {
            read,
            ..Default::default()
        };
        Some(chat_item::DirectionalDetails::Incoming(details))
    }

    fn outgoing() -> Option<chat_item::DirectionalDetails> {
        Some(chat_item::DirectionalDetails::Outgoing(
            OutgoingMessageDetails::default(),
        ))
    }

    #[test]
    fn an_edited_message_with_a_reaction() {
        let first = backups::ChatItem {
            chat_id: 10,
            author_id: 2,
            date_sent: 100,
            directional_details: incoming(true),
            item: text("helo"),
            ..Default::default()
        };
        let mut item = backups::ChatItem {
            date_sent: 200,
            revisions: vec![first],
            item: text("hello"),
            ..Default::default()
        };
        item.chat_id = 10;
        item.author_id = 2;
        item.directional_details = incoming(false);
        if let Some(chat_item::Item::StandardMessage(m)) = &mut item.item {
            m.reactions.push(Reaction {
                emoji: "👍".into(),
                author_id: 1,
                sent_timestamp: 300,
                ..Default::default()
            });
        }

        let import = import();
        let (thread, contents) = import.item(&item).unwrap();
        assert_eq!(thread, Thread::Contact(BOB.into()));
        assert!(!import.read(&item));
        assert_eq!(contents.len(), 3);

        let ContentBody::DataMessage(dm) = &contents[0].body else {
            panic!()
        };
        assert_eq!(
            (dm.body.as_deref(), contents[0].metadata.sender),
            (Some("helo"), BOB.into())
        );

        let ContentBody::EditMessage(edit) = &contents[1].body else {
            panic!()
        };
        assert_eq!(edit.target_sent_timestamp, Some(100));
        assert_eq!(
            edit.data_message.as_ref().unwrap().body.as_deref(),
            Some("hello")
        );
        assert_eq!(
            contents[1].metadata.client_timestamp.timestamp_millis(),
            200
        );

        let ContentBody::SynchronizeMessage(sync) = &contents[2].body else {
            panic!()
        };
        let Some(sync_message::Content::Sent(sent)) = &sync.content else {
            panic!()
        };
        assert_eq!(sent.destination_service_id, Some(BOB.service_id_string()));
        let reaction = sent.message.as_ref().unwrap().reaction.as_ref().unwrap();
        assert_eq!(reaction.target_sent_timestamp, Some(100));
        assert_eq!(reaction.target_author_aci, Some(BOB.service_id_string()));
    }

    #[test]
    fn our_group_message_with_a_quote() {
        let mut item = backups::ChatItem {
            chat_id: 11,
            author_id: 1,
            date_sent: 500,
            directional_details: outgoing(),
            item: text("yes"),
            ..Default::default()
        };
        if let Some(chat_item::Item::StandardMessage(m)) = &mut item.item {
            let text = Text {
                body: "ok?".into(),
                ..Default::default()
            };
            m.quote = Some(Quote {
                target_sent_timestamp: Some(400),
                author_id: 2,
                text: Some(text),
                ..Default::default()
            });
        }

        let import = import();
        let (thread, contents) = import.item(&item).unwrap();
        assert_eq!(thread, Thread::Group(KEY));
        assert!(import.read(&item));

        let ContentBody::SynchronizeMessage(sync) = &contents[0].body else {
            panic!()
        };
        let Some(sync_message::Content::Sent(sent)) = &sync.content else {
            panic!()
        };
        assert_eq!(sent.destination_service_id, None);
        let dm = sent.message.as_ref().unwrap();
        assert_eq!(
            dm.group_v2.as_ref().unwrap().master_key.as_deref(),
            Some(&KEY[..])
        );
        let quote = dm.quote.as_ref().unwrap();
        assert_eq!(
            (quote.id, quote.author_aci.clone()),
            (Some(400), Some(BOB.service_id_string()))
        );
    }

    #[test]
    fn an_item_of_an_unknown_chat_is_skipped() {
        let item = backups::ChatItem {
            chat_id: 99,
            author_id: 2,
            item: text("hi"),
            ..Default::default()
        };
        assert!(import().item(&item).is_none());
    }
}
