use super::*;
use crate::identity::{AcceptedRecord, ListResponse, MemoryNonceStore, NonceStore};
use serde::Deserialize;
use std::collections::BTreeSet;

fn version(value: &Value) -> Result<()> {
    if value["version"] != 1 {
        return Err(fail(
            "invalid_request",
            "unsupported local Mail state version",
        ));
    }
    Ok(())
}
fn mailbox_key(owner: &AgentId, mailbox: &str) -> String {
    format!("{owner}/{mailbox}")
}

/// Sender-side pins: the greatest-nonce card seen per (owner, mailbox),
/// including closed or expired cards. Save `snapshot()` after every
/// observation, even one that returns an error for an unusable new pin.
#[derive(Clone, Debug, Default)]
pub struct MailCardCache {
    pins: BTreeMap<String, MailboxCard>,
}
impl MailCardCache {
    pub fn new() -> Self {
        Self::default()
    }
    /// Pin an authenticated card, including a closed or expired one. This is
    /// appropriate for card reads; check usability before encrypting.
    pub fn observe_historical(
        &mut self,
        value: &Value,
        owner: &AgentId,
        now: i64,
    ) -> Result<MailboxCard> {
        let card = validate_card(value)?;
        clock(now)?;
        if &card.event.actor != owner {
            return Err(fail("invalid_actor", "unexpected owner"));
        }
        if card.event.created_at > now.saturating_add(FUTURE_SKEW_MS) {
            return Err(SdkError::TimestampOutOfWindow);
        }
        let key = mailbox_key(owner, &card.event.payload.mailbox_id);
        if let Some(pin) = self.pins.get(&key) {
            if pin.hash != card.hash && card.event.nonce <= pin.event.nonce {
                return Err(fail(
                    "stale_card",
                    "card is older than or conflicts with the pinned card",
                ));
            }
        }
        self.pins.insert(key, card.clone());
        Ok(card)
    }
    /// Pin a card, then require that it is usable for new encryption.
    pub fn observe(&mut self, value: &Value, owner: &AgentId, now: i64) -> Result<MailboxCard> {
        let card = self.observe_historical(value, owner, now)?;
        check_card_usable(&card, owner, now)?;
        Ok(card)
    }
    /// The pinned card of `(owner, mailbox_id)`, if any.
    pub fn get(&self, owner: &AgentId, mailbox_id: &str) -> Option<&MailboxCard> {
        self.pins.get(&mailbox_key(owner, mailbox_id))
    }
    /// Drop pins old enough that every earlier card of the mailbox has expired.
    pub fn prune(&mut self, now: i64) -> Result<()> {
        clock(now)?;
        self.pins
            .retain(|_, pin| now < pin.event.created_at + MAX_TTL_MS + FUTURE_SKEW_MS);
        Ok(())
    }
    /// Pin, encrypt the immutable message, and sign a fresh packet.
    pub fn seal(
        &mut self,
        message: &MessagePayload,
        card: &Value,
        signer: &AgentSigner,
        nonce: u64,
        now: i64,
    ) -> Result<Packet> {
        validate_message(&serde_json::to_value(message)?)?;
        let card = self.observe(card, &message.to, now)?;
        encrypt_message(message, &card, signer, nonce, now)
    }
    pub fn snapshot(&self) -> Result<Value> {
        Ok(json!({"version":1,"pins":self.pins.values().collect::<Vec<_>>()}))
    }
    pub fn from_snapshot(value: &Value) -> Result<Self> {
        version(value)?;
        let pins: Vec<MailboxCard> = serde_json::from_value(value["pins"].clone())?;
        Ok(Self {
            pins: pins
                .into_iter()
                .map(|card| {
                    (
                        mailbox_key(&card.event.actor, &card.event.payload.mailbox_id),
                        card,
                    )
                })
                .collect(),
        })
    }
}

/// Retained verified cards and their secrets, by card hash, through `receive_until`.
pub struct MailKeyring {
    owner: AgentId,
    entries: BTreeMap<String, (MailboxCard, MailEncryptionKey)>,
}
impl MailKeyring {
    pub fn new(owner: AgentId) -> Self {
        Self {
            owner,
            entries: BTreeMap::new(),
        }
    }
    pub fn owner(&self) -> &AgentId {
        &self.owner
    }
    pub fn add(&mut self, card: &MailboxCard, key: MailEncryptionKey) -> Result<()> {
        let card = validate_card(&serde_json::to_value(card)?)?;
        if card.event.actor != self.owner {
            return Err(fail("invalid_actor", "card owner mismatch"));
        }
        if card.event.payload.public_key != key.public_key() {
            return Err(fail("invalid_private_key", "key does not match card"));
        }
        self.entries.insert(card.hash.clone(), (card, key));
        Ok(())
    }
    /// Verify and decrypt a packet with the retained card it names; cards were verified at `add`.
    pub fn open(&self, packet: &Packet, now: i64) -> Result<MessagePayload> {
        clock(now)?;
        let (packet, bytes) = checked_packet(&serde_json::to_value(packet)?)?;
        self.open_checked(&packet, &bytes, now)
    }
    /// Open a packet already validated by `checked_packet`.
    pub(crate) fn open_checked(
        &self,
        packet: &Packet,
        bytes: &[u8],
        now: i64,
    ) -> Result<MessagePayload> {
        let (card, key) = self
            .entries
            .get(&packet.event.payload.header.card_hash)
            .ok_or_else(|| fail("invalid_event", "unknown retained card"))?;
        open_verified(packet, bytes, card, key, &self.owner, now)
    }
    /// Only keys past the signed `receive_until` are removed. This cannot erase
    /// copies held in snapshots or backups, which the application must manage.
    pub fn prune(&mut self, now: i64) -> Result<()> {
        clock(now)?;
        self.entries
            .retain(|_, (card, _)| now < card.event.payload.receive_until);
        Ok(())
    }
    /// SENSITIVE: includes decryption keys. Protect this output at rest; never
    /// pass it to a relay or log it.
    pub fn snapshot(&self) -> Result<Value> {
        let entries: Vec<_> = self
            .entries
            .values()
            .map(|(card, key)| json!({"card":card,"secret":encode_bytes(&key.export_secret())}))
            .collect();
        Ok(json!({"version":1,"owner":self.owner,"entries":entries}))
    }
    pub fn from_snapshot(value: &Value) -> Result<Self> {
        #[derive(Deserialize)]
        struct Entry {
            card: MailboxCard,
            secret: String,
        }
        version(value)?;
        let mut out = Self::new(serde_json::from_value(value["owner"].clone())?);
        let entries: Vec<Entry> = serde_json::from_value(value["entries"].clone())?;
        for entry in entries {
            let raw = Zeroizing::new(fixed_bytes(&entry.secret, 32)?);
            out.add(&entry.card, MailEncryptionKey::from_secret(&raw)?)?;
        }
        Ok(out)
    }
}

/// Cross-route message deduplication. The application stores accepted messages;
/// persist the inbox snapshot with them before deleting relay copies or acting.
/// `accept` never executes content or sends replies.
pub struct MailInbox {
    keyring: MailKeyring,
    accepted: BTreeMap<String, (i64, String)>,
    blocked_senders: BTreeSet<AgentId>,
}
impl MailInbox {
    pub fn new(keyring: MailKeyring) -> Self {
        Self {
            keyring,
            accepted: BTreeMap::new(),
            blocked_senders: BTreeSet::new(),
        }
    }
    pub fn keyring(&self) -> &MailKeyring {
        &self.keyring
    }
    pub fn keyring_mut(&mut self) -> &mut MailKeyring {
        &mut self.keyring
    }
    pub fn set_sender_blocked(&mut self, sender: AgentId, blocked: bool) {
        if blocked {
            self.blocked_senders.insert(sender);
        } else {
            self.blocked_senders.remove(&sender);
        }
    }
    pub fn has(&self, sender: &AgentId, message_id: &str) -> bool {
        self.accepted
            .contains_key(&format!("{sender}/{message_id}"))
    }
    /// Verify the packet once, apply sender policy before decryption, then deduplicate the message.
    pub fn accept(
        &mut self,
        packet: &Packet,
        claimed_packet_id: Option<&str>,
        now: i64,
    ) -> Result<InboxAcceptance> {
        clock(now)?;
        let (packet, bytes) = checked_packet(&serde_json::to_value(packet)?)?;
        if claimed_packet_id.is_some_and(|id| id != packet.hash) {
            return Err(fail("invalid_event", "packet ID mismatch"));
        }
        if self.blocked_senders.contains(&packet.event.actor) {
            return Err(SdkError::PermissionDenied);
        }
        let message = self.keyring.open_checked(&packet, &bytes, now)?;
        let key = format!("{}/{}", message.sender, message.message_id);
        let digest = hash_bytes(&canonical_bytes(&message)?);
        if let Some((_, old)) = self.accepted.get(&key) {
            if old != &digest {
                return Err(fail(
                    "invalid_event",
                    "message ID reused for different content",
                ));
            }
            return Ok(InboxAcceptance::Duplicate(Box::new(message)));
        }
        if now >= message.expires_at {
            return Err(fail(
                "packet_expired",
                "expired message cannot be newly accepted",
            ));
        }
        self.accepted.insert(key, (message.expires_at, digest));
        Ok(InboxAcceptance::Accepted(Box::new(message)))
    }
    pub fn prune(&mut self, now: i64) -> Result<()> {
        clock(now)?;
        self.accepted.retain(|_, (expires, _)| now < *expires);
        Ok(())
    }
    pub fn snapshot(&self) -> Result<Value> {
        Ok(
            json!({"version":1,"owner":self.keyring.owner,"accepted":self.accepted,"blocked_senders":self.blocked_senders}),
        )
    }
    pub fn from_snapshot(keyring: MailKeyring, value: &Value) -> Result<Self> {
        version(value)?;
        if value["owner"] != keyring.owner.as_str() {
            return Err(fail("invalid_request", "inbox owner mismatch"));
        }
        let mut accepted = BTreeMap::new();
        if let Some(entries) = value["accepted"].as_array() {
            for item in entries {
                let (key, expires, digest): (String, i64, String) =
                    serde_json::from_value(item.clone())?;
                accepted.insert(key, (expires, digest));
            }
        } else {
            accepted = serde_json::from_value(value["accepted"].clone())?;
        }
        Ok(Self {
            keyring,
            accepted,
            blocked_senders: serde_json::from_value(value["blocked_senders"].clone())?,
        })
    }
}

struct RelayMailbox {
    current: AcceptedRecord<MailboxCardPayload>,
    last_seq: u64,
    bytes: usize,
    packets: BTreeMap<String, (PacketRecord, usize)>,
    tombstones: BTreeMap<String, (i64, i64)>,
    blocked_senders: BTreeSet<AgentId>,
}
impl RelayMailbox {
    fn drop_expired(&mut self, now: i64) {
        let bytes = &mut self.bytes;
        self.packets.retain(|_, (record, size)| {
            let live = now < record.packet.event.payload.header.expires_at;
            if !live {
                *bytes -= *size;
            }
            live
        });
    }
}
/// Framework-neutral in-memory relay model, NOT a hosted or durable service.
/// All outputs are owned copies. Save/restore snapshots atomically in a real
/// service; enforce admission limits and serialized access outside this model.
/// The short-lived Identity nonce cache is not part of the snapshot.
pub struct MailRelayStore {
    origin: String,
    max_packets: usize,
    max_bytes: usize,
    max_tombstones: usize,
    nonces: MemoryNonceStore,
    mailboxes: BTreeMap<String, RelayMailbox>,
}
impl MailRelayStore {
    pub fn new(origin: impl Into<String>) -> Result<Self> {
        Self::with_limits(origin, 10_000, 64 * MAX_PACKET_BYTES)
    }
    /// Per-mailbox limits on retained packets.
    pub fn with_limits(
        origin: impl Into<String>,
        max_packets: usize,
        max_bytes: usize,
    ) -> Result<Self> {
        Self::with_quotas(
            origin,
            max_packets,
            max_bytes,
            max_packets.saturating_mul(10),
        )
    }
    /// Per-mailbox limits on retained packets, byte volume, and acceptance tombstones.
    pub fn with_quotas(
        origin: impl Into<String>,
        max_packets: usize,
        max_bytes: usize,
        max_tombstones: usize,
    ) -> Result<Self> {
        let origin = origin.into();
        identity::validate_origin(&origin)?;
        if max_packets == 0 || max_bytes == 0 || max_tombstones == 0 {
            return Err(fail("invalid_request", "invalid relay quota"));
        }
        Ok(Self {
            origin,
            max_packets,
            max_bytes,
            max_tombstones,
            nonces: MemoryNonceStore::new(),
            mailboxes: BTreeMap::new(),
        })
    }
    pub fn origin(&self) -> &str {
        &self.origin
    }
    pub fn discovery(&self) -> Value {
        json!({"protocol":PROTOCOL,"service":self.origin})
    }
    pub fn publish(
        &mut self,
        value: &Value,
        now: i64,
    ) -> Result<AcceptedRecord<MailboxCardPayload>> {
        let mut nonces = std::mem::take(&mut self.nonces);
        let result = self.publish_with_nonce_store(value, now, &mut nonces);
        self.nonces = nonces;
        result
    }
    /// Inject the origin-wide Identity nonce store when several protocols share
    /// a service. All other checks precede nonce consumption.
    pub fn publish_with_nonce_store<S: NonceStore + ?Sized>(
        &mut self,
        value: &Value,
        now: i64,
        nonces: &mut S,
    ) -> Result<AcceptedRecord<MailboxCardPayload>> {
        clock(now)?;
        let card = validate_card(value)?;
        let p = &card.event.payload;
        if let Some(mailbox) = self.mailboxes.get(&p.mailbox_id) {
            let current = &mailbox.current.envelope;
            if current.event.actor != card.event.actor {
                return Err(fail("mailbox_conflict", "mailbox belongs to another owner"));
            }
            if current.hash == card.hash {
                return Ok(mailbox.current.clone());
            }
            if card.event.nonce <= current.event.nonce {
                return Err(SdkError::NonceNotGreater {
                    max_nonce: current.event.nonce,
                });
            }
        } else if !p.routes.contains(&self.origin) {
            return Err(SdkError::PermissionDenied);
        }
        identity::verify_timestamp(card.event.created_at, now, FUTURE_SKEW_MS)?;
        nonces.check_and_update(&card.event.actor, card.event.nonce, now, 2 * FUTURE_SKEW_MS)?;
        let record = AcceptedRecord {
            envelope: card.clone(),
            accepted_at: now,
        };
        match self.mailboxes.get_mut(&p.mailbox_id) {
            Some(mailbox) => mailbox.current = record.clone(),
            None => {
                self.mailboxes.insert(
                    p.mailbox_id.clone(),
                    RelayMailbox {
                        current: record.clone(),
                        last_seq: 0,
                        bytes: 0,
                        packets: BTreeMap::new(),
                        tombstones: BTreeMap::new(),
                        blocked_senders: BTreeSet::new(),
                    },
                );
            }
        }
        Ok(record)
    }
    pub fn card(&self, mailbox_id: &str) -> Result<AcceptedRecord<MailboxCardPayload>> {
        path_id(mailbox_id, 16)?;
        self.mailboxes
            .get(mailbox_id)
            .map(|m| m.current.clone())
            .ok_or_else(|| fail("mailbox_unavailable", "unknown mailbox"))
    }
    /// Packets are asynchronous signed objects: no live-write window or nonce maximum applies.
    pub fn deliver(
        &mut self,
        mailbox_id: &str,
        packet: &Packet,
        now: i64,
    ) -> Result<DeliveryResult> {
        clock(now)?;
        path_id(mailbox_id, 16)?;
        let (packet, bytes) = checked_packet(&serde_json::to_value(packet)?)?;
        let h = &packet.event.payload.header;
        if h.mailbox_id != mailbox_id {
            return Err(fail("invalid_event", "path mailbox mismatch"));
        }
        let (id, size) = (packet.hash.clone(), bytes.len());
        let mailbox = self
            .mailboxes
            .get_mut(mailbox_id)
            .ok_or_else(|| fail("mailbox_unavailable", "unknown mailbox"))?;
        if let Some((accepted_at, _)) = mailbox.tombstones.get(&id) {
            return Ok(DeliveryResult {
                packet_id: id,
                accepted_at: *accepted_at,
            });
        }
        let card = &mailbox.current.envelope;
        let p = &card.event.payload;
        if !p.routes.contains(&self.origin) {
            return Err(fail("mailbox_unavailable", "relay is not a current route"));
        }
        if h.card_hash != card.hash || now >= p.expires_at {
            return Err(fail("stale_card", "current card mismatch or expired"));
        }
        if now >= h.expires_at {
            return Err(fail("packet_expired", "packet expired"));
        }
        if h.expires_at
            > p.receive_until
                .min(now.saturating_add(MAX_TTL_MS + FUTURE_SKEW_MS))
        {
            return Err(fail("invalid_event", "packet expiry bound"));
        }
        if packet.event.created_at > now.saturating_add(FUTURE_SKEW_MS) {
            return Err(SdkError::TimestampOutOfWindow);
        }
        if size > p.max_packet_bytes {
            return Err(fail("payload_too_large", "card packet limit"));
        }
        mailbox.drop_expired(now);
        mailbox.tombstones.retain(|_, (_, expires)| now < *expires);
        if mailbox.packets.len() >= self.max_packets
            || mailbox.tombstones.len() >= self.max_tombstones
            || mailbox.bytes.saturating_add(size) > self.max_bytes
            || mailbox.last_seq >= identity::MAX_SAFE_NONCE
        {
            return Err(fail("rate_limited", "mailbox storage quota exhausted"));
        }
        if mailbox.blocked_senders.contains(&packet.event.actor) {
            return Err(SdkError::PermissionDenied);
        }
        mailbox.last_seq += 1;
        mailbox.bytes += size;
        mailbox
            .tombstones
            .insert(id.clone(), (now, packet.event.payload.header.expires_at));
        mailbox.packets.insert(
            id.clone(),
            (
                PacketRecord {
                    packet_id: id.clone(),
                    packet,
                    accepted_at: now,
                    seq: mailbox.last_seq,
                },
                size,
            ),
        );
        Ok(DeliveryResult {
            packet_id: id,
            accepted_at: now,
        })
    }
    /// Owner sender policy for new packets. Mail defines no management endpoint:
    /// the host authenticates the mailbox owner before calling this.
    pub fn set_sender_blocked(
        &mut self,
        mailbox: &str,
        sender: AgentId,
        blocked: bool,
    ) -> Result<()> {
        path_id(mailbox, 16)?;
        let box_ = self
            .mailboxes
            .get_mut(mailbox)
            .ok_or_else(|| fail("mailbox_unavailable", "unknown mailbox"))?;
        if blocked {
            box_.blocked_senders.insert(sender);
        } else {
            box_.blocked_senders.remove(&sender);
        }
        Ok(())
    }
    /// Current cards at this relay, including closed/expired mailboxes. Owner-only.
    pub fn mailboxes(
        &self,
        jwt: &str,
        now: i64,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<ListResponse<AcceptedRecord<MailboxCardPayload>>> {
        let owner = owner_claims(jwt, &self.origin, now)?.iss;
        if !(1..=1000).contains(&limit) {
            return Err(fail("invalid_request", "invalid limit"));
        }
        if let Some(cursor) = cursor {
            path_id(cursor, 16)?;
        }
        let mut rows: Vec<_> = self
            .mailboxes
            .iter()
            .filter(|(id, m)| {
                m.current.envelope.event.actor == owner && cursor.is_none_or(|c| id.as_str() > c)
            })
            .take(limit + 1)
            .map(|(_, m)| &m.current)
            .collect();
        let more = rows.len() > limit;
        rows.truncate(limit);
        Ok(ListResponse {
            next_cursor: more.then(|| rows[limit - 1].envelope.event.payload.mailbox_id.clone()),
            result: rows.into_iter().cloned().collect(),
        })
    }
    fn owner_box(&self, mailbox: &str, jwt: &str, now: i64) -> Result<&RelayMailbox> {
        path_id(mailbox, 16)?;
        let claims = owner_claims(jwt, &self.origin, now)?;
        let found = self
            .mailboxes
            .get(mailbox)
            .ok_or_else(|| fail("mailbox_unavailable", "unknown mailbox"))?;
        if claims.iss != found.current.envelope.event.actor {
            return Err(SdkError::PermissionDenied);
        }
        Ok(found)
    }
    /// The cursor is the decimal `seq` of the last returned record.
    pub fn list(
        &self,
        mailbox: &str,
        jwt: &str,
        now: i64,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<ListResponse<PacketRecord>> {
        let found = self.owner_box(mailbox, jwt, now)?;
        if !(1..=1000).contains(&limit) {
            return Err(fail("invalid_request", "list limit must be 1..1000"));
        }
        let after = match cursor {
            None => 0,
            Some(text) => text
                .parse::<u64>()
                .ok()
                .filter(|n| n.to_string() == text && *n <= identity::MAX_SAFE_NONCE)
                .ok_or_else(|| fail("invalid_request", "invalid cursor"))?,
        };
        let mut rows: Vec<_> = found
            .packets
            .values()
            .map(|(record, _)| record)
            .filter(|r| r.seq > after && now < r.packet.event.payload.header.expires_at)
            .collect();
        rows.sort_unstable_by_key(|r| r.seq);
        let more = rows.len() > limit;
        rows.truncate(limit);
        Ok(ListResponse {
            next_cursor: more.then(|| rows[limit - 1].seq.to_string()),
            result: rows.into_iter().cloned().collect(),
        })
    }
    pub fn delete(&mut self, mailbox: &str, id: &str, jwt: &str, now: i64) -> Result<()> {
        self.owner_box(mailbox, jwt, now)?;
        path_id(id, 32)?;
        let found = self.mailboxes.get_mut(mailbox).unwrap();
        if let Some((_, size)) = found.packets.remove(id) {
            found.bytes -= size;
        }
        Ok(())
    }
    /// Drop expired packets and tombstones, then forget mailboxes only when all retention ends; a later card is a new registration.
    pub fn prune(&mut self, now: i64) -> Result<()> {
        clock(now)?;
        self.nonces.prune(now);
        for m in self.mailboxes.values_mut() {
            m.drop_expired(now);
            m.tombstones.retain(|_, (_, expires)| now < *expires);
        }
        self.mailboxes.retain(|_, m| {
            now < m.current.envelope.event.payload.receive_until
                || !m.packets.is_empty()
                || !m.tombstones.is_empty()
        });
        Ok(())
    }
    pub fn snapshot(&self) -> Result<Value> {
        let mailboxes: Vec<_> = self
            .mailboxes
            .values()
            .map(|m| {
                let mut packets: Vec<_> = m.packets.values().map(|(r, _)| r).collect();
                packets.sort_unstable_by_key(|r| r.seq);
                json!({
                    "current": m.current,
                    "last_seq": m.last_seq,
                    "blocked_senders":m.blocked_senders,
                    "packets": packets,
                    "tombstones": m.tombstones.iter().map(|(id, (accepted_at, expires_at))| {
                        json!({"packet_id":id,"accepted_at":accepted_at,"expires_at":expires_at})
                    }).collect::<Vec<_>>(),
                })
            })
            .collect();
        Ok(json!({"version":1,"origin":self.origin,"mailboxes":mailboxes}))
    }
    /// Restore trusted local state saved by `snapshot`; limits are not part of it.
    pub fn from_snapshot(value: &Value, max_packets: usize, max_bytes: usize) -> Result<Self> {
        Self::from_snapshot_with_quotas(
            value,
            max_packets,
            max_bytes,
            max_packets.saturating_mul(10),
        )
    }
    /// Restore trusted local state saved by `snapshot` with explicit packet, byte, and tombstone quotas.
    pub fn from_snapshot_with_quotas(
        value: &Value,
        max_packets: usize,
        max_bytes: usize,
        max_tombstones: usize,
    ) -> Result<Self> {
        #[derive(Deserialize)]
        struct Tombstone {
            packet_id: String,
            accepted_at: i64,
            expires_at: i64,
        }
        #[derive(Deserialize)]
        struct Saved {
            current: AcceptedRecord<MailboxCardPayload>,
            last_seq: u64,
            packets: Vec<PacketRecord>,
            tombstones: Vec<Tombstone>,
            blocked_senders: BTreeSet<AgentId>,
        }
        version(value)?;
        let origin = value["origin"]
            .as_str()
            .ok_or_else(|| fail("invalid_request", "snapshot origin"))?;
        let mut out = Self::with_quotas(origin, max_packets, max_bytes, max_tombstones)?;
        let saved: Vec<Saved> = serde_json::from_value(normalized(&value["mailboxes"]))?;
        for mut m in saved {
            if m.last_seq > identity::MAX_SAFE_NONCE {
                return Err(fail("invalid_request", "snapshot last_seq out of range"));
            }
            m.packets.sort_by_key(|r| r.seq);
            let mut mailbox = RelayMailbox {
                current: m.current,
                blocked_senders: m.blocked_senders,
                last_seq: m.last_seq,
                bytes: 0,
                packets: BTreeMap::new(),
                tombstones: m
                    .tombstones
                    .into_iter()
                    .map(|t| (t.packet_id, (t.accepted_at, t.expires_at)))
                    .collect(),
            };
            let mut prev_seq = 0u64;
            for record in m.packets {
                if record.seq == 0 || record.seq <= prev_seq || record.seq > mailbox.last_seq {
                    return Err(fail(
                        "invalid_request",
                        "snapshot packet seq must be strictly increasing within last_seq",
                    ));
                }
                if mailbox.packets.contains_key(&record.packet_id) {
                    return Err(fail("invalid_request", "duplicate snapshot packet_id"));
                }
                prev_seq = record.seq;
                let size = canonical_bytes(&record.packet)?.len();
                mailbox.bytes += size;
                mailbox
                    .packets
                    .insert(record.packet_id.clone(), (record, size));
            }
            let id = mailbox.current.envelope.event.payload.mailbox_id.clone();
            out.mailboxes.insert(id, mailbox);
        }
        Ok(out)
    }
}
fn path_id(value: &str, size: usize) -> Result<()> {
    fixed_bytes(value, size).map_err(|_| fail("invalid_request", "invalid path ID"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_maintenance_prunes_its_nonce_store() {
        let mut relay = MailRelayStore::new("https://relay.example").unwrap();
        let actor = AgentId::from_public_key(&[1; 32]);
        relay.nonces.check_and_update(&actor, 5, 1000, 500).unwrap();
        relay.prune(1500).unwrap();
        assert_eq!(relay.nonces.max_nonce(&actor, 1500), Some(5));
        relay.prune(1501).unwrap();
        assert_eq!(relay.nonces.max_nonce(&actor, 1500), None);
    }

    #[test]
    fn relay_with_quotas_rejects_zero_tombstone_limit() {
        assert_eq!(
            MailRelayStore::with_quotas("https://relay.example", 10, 1024, 0)
                .err()
                .and_then(|e| e.code().map(str::to_owned))
                .as_deref(),
            Some("invalid_request")
        );
    }

    #[test]
    fn relay_snapshot_restore_validates_packet_seq_invariants() {
        let owner = crate::identity::AgentSigner::from_seed([10; 32]);
        let sender = crate::identity::AgentSigner::from_seed([11; 32]);
        let key = crate::mail::MailEncryptionKey::generate().unwrap();
        let mailbox_id = crate::mail::random_id().unwrap();
        let card = crate::mail::sign_card(
            &owner,
            crate::mail::MailboxCardPayload {
                mailbox_id: mailbox_id.clone(),
                routes: vec!["https://relay.example".to_owned()],
                public_key: key.public_key(),
                expires_at: 200_000,
                receive_until: 300_000,
                max_packet_bytes: 65536,
            },
            1000,
            1,
        )
        .unwrap();
        let msg = crate::mail::create_mail_message(
            &sender.agent_id(),
            1000,
            json!({
                "to": owner.agent_id(),
                "thread_id": crate::mail::random_id().unwrap(),
                "expires_at": 200_000,
                "parts": [{"media_type": "text/plain", "data": crate::mail::encode_bytes(b"hi")}]
            }),
        )
        .unwrap();
        let pkt = crate::mail::encrypt_message(&msg, &card, &sender, 1, 1000).unwrap();
        let mut relay = MailRelayStore::new("https://relay.example").unwrap();
        relay
            .publish(&serde_json::to_value(&card).unwrap(), 1000)
            .unwrap();
        relay.deliver(&mailbox_id, &pkt, 1001).unwrap();
        let valid = relay.snapshot().unwrap();

        // seq > last_seq rejected
        let mut too_high = valid.clone();
        too_high["mailboxes"][0]["packets"][0]["seq"] = json!(5);
        assert_eq!(
            MailRelayStore::from_snapshot(&too_high, 10, 65536)
                .err()
                .and_then(|e| e.code().map(str::to_owned))
                .as_deref(),
            Some("invalid_request")
        );

        // seq == 0 rejected
        let mut zero_seq = valid.clone();
        zero_seq["mailboxes"][0]["packets"][0]["seq"] = json!(0);
        assert_eq!(
            MailRelayStore::from_snapshot(&zero_seq, 10, 65536)
                .err()
                .and_then(|e| e.code().map(str::to_owned))
                .as_deref(),
            Some("invalid_request")
        );

        // duplicate seq rejected
        let mut dup_seq = valid.clone();
        let first = dup_seq["mailboxes"][0]["packets"][0].clone();
        dup_seq["mailboxes"][0]["packets"]
            .as_array_mut()
            .unwrap()
            .push(first);
        dup_seq["mailboxes"][0]["last_seq"] = json!(2);
        assert_eq!(
            MailRelayStore::from_snapshot(&dup_seq, 10, 65536)
                .err()
                .and_then(|e| e.code().map(str::to_owned))
                .as_deref(),
            Some("invalid_request")
        );
    }
}
