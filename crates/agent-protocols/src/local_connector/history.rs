//! Historical reads replay independently of the live room and attention state.
use super::*;
use crate::discourse::{
    pack_map, validate_room_join_review_payload, validate_room_update_payload,
    validate_room_visibility_policy, validate_room_write, verify_archive_chain,
    verify_archive_records, verify_pack_digest, ArchiveManifest, Pack, PackDocument,
    PermissionContext, Role, RoomState, RoomUpdatePayload, TypeDeclaration, TypeRegistry,
};
use std::collections::BTreeSet;

/// External pack documents are bounded to 1 MiB (Agent Discourse Section 12.5).
const MAX_EXTERNAL_PACK_BYTES: usize = 1024 * 1024;
/// Archive JSONL log downloads are bounded to 64 MiB.
const MAX_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;

fn builtin_event_types() -> &'static BTreeSet<String> {
    static TYPES: std::sync::OnceLock<BTreeSet<String>> = std::sync::OnceLock::new();
    TYPES.get_or_init(|| {
        catalog::catalog_data()["schemas"]["agent-discourse/1.0"]["$defs"]["builtinEventType"]
            ["enum"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    })
}

fn discourse_envelope_validator() -> Result<&'static jsonschema::Validator> {
    static VALIDATOR: std::sync::OnceLock<std::result::Result<jsonschema::Validator, String>> =
        std::sync::OnceLock::new();
    VALIDATOR
        .get_or_init(|| {
            let schema = &catalog::catalog_data()["schemas"]["agent-discourse/1.0"];
            jsonschema::validator_for(schema).map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|e| SdkError::InvalidPayload(e.clone()))
}

fn pack_document_validator() -> Result<&'static jsonschema::Validator> {
    static VALIDATOR: std::sync::OnceLock<std::result::Result<jsonschema::Validator, String>> =
        std::sync::OnceLock::new();
    VALIDATOR
        .get_or_init(|| {
            let mut schema = catalog::catalog_data()["schemas"]["agent-discourse/1.0"].clone();
            schema["$ref"] = json!("#/$defs/packDocument");
            jsonschema::validator_for(&schema).map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|_| SdkError::PackUnavailable("invalid pack document".into()))
}

fn replay(
    records: &[ArchiveRecord],
    host: &str,
    packs: &BTreeMap<String, Pack>,
) -> Result<(LocalRoomState, bool)> {
    verify_archive_chain(records)?;
    let first = match records.first() {
        Some(ArchiveRecord::Signed(r)) if r.envelope.event.kind == "room.create" => r,
        _ => {
            return Err(SdkError::InvalidPayload(
                "history requires an unredacted room.create genesis".into(),
            ))
        }
    };
    let payload: RoomCreatePayload = serde_json::from_value(first.envelope.event.payload.clone())?;
    crate::discourse::validate_room_create_payload(&payload)?;
    if payload.host != host {
        return Err(SdkError::InvalidPayload(
            "history genesis host mismatch".into(),
        ));
    }
    if payload.end_time <= first.accepted_at {
        return Err(SdkError::InvalidPayload(
            "room end_time must follow acceptance".into(),
        ));
    }
    let mut resource = serde_json::to_value(&payload)?;
    for (field, value) in [
        ("id", json!(first.room_id)),
        ("url", json!(format!("{host}/v1/rooms/{}", first.room_id))),
        ("creator", json!(first.envelope.event.actor)),
        ("created_at", json!(first.envelope.event.created_at)),
        ("status", json!("scheduled")),
        ("seq", json!(0)),
        ("hash", json!("")),
        ("accepted_at", json!(first.accepted_at)),
        ("types", json!([])),
    ] {
        resource[field] = value;
    }
    let mut room = LocalRoomState::new(host.to_owned(), serde_json::from_value(resource)?);
    materialize_creator(&mut room);
    let mut registry = TypeRegistry::default();
    let mut state_verified = true;
    let validator = discourse_envelope_validator()?;
    for record in records {
        if record.room_id() != first.room_id {
            return Err(SdkError::InvalidPayload("history room mismatch".into()));
        }
        match record {
            ArchiveRecord::Redacted(_) => state_verified = false,
            ArchiveRecord::Signed(r) => {
                let event = &r.envelope.event;
                validate_discourse_envelope(&r.envelope)?;
                validate_room_path(&r.envelope, &first.room_id)?;
                validator
                    .validate(&serde_json::to_value(&r.envelope)?)
                    .map_err(|e| {
                        SdkError::InvalidPayload(format!("history envelope schema: {e}"))
                    })?;
                if r.seq == 1 {
                    registry = TypeRegistry::from_declarations(
                        payload.types.as_deref().unwrap_or_default(),
                        packs,
                    )?;
                    room.room.types = registry.definitions().cloned().collect();
                } else if state_verified {
                    if !matches!(room.room.status, RoomState::Ended | RoomState::Cancelled) {
                        room.room.status = if r.accepted_at < room.room.start_time.unwrap_or(0) {
                            RoomState::Scheduled
                        } else if r.accepted_at >= room.room.end_time.unwrap_or(0) {
                            RoomState::Ended
                        } else {
                            RoomState::Active
                        };
                    }
                    let member = room.members.get(&event.actor);
                    let role = member
                        .filter(|m| m.status == RoomMemberStatus::Active)
                        .map(|m| m.role);
                    let direct_join_allowed = if event.kind == "room.join" {
                        let role: Role = serde_json::from_value(event.payload["role"].clone())?;
                        can_join_directly(
                            room.room
                                .visibility
                                .unwrap_or(crate::discourse::Visibility::Private),
                            room.room.policy.as_ref(),
                            &event.actor,
                            role,
                        ) && member.is_none_or(|m| m.status != RoomMemberStatus::Banned)
                    } else {
                        false
                    };
                    validate_room_write(
                        &event.kind,
                        room.room.status,
                        &PermissionContext {
                            role,
                            is_creator: room.room.creator.as_ref() == Some(&event.actor),
                            direct_join_allowed,
                        },
                        &registry,
                    )?;
                    validate_record_base_precondition(&room, record)?;
                    if event.kind == "room.update" {
                        let update: RoomUpdatePayload =
                            serde_json::from_value(event.payload.clone())?;
                        validate_room_update_payload(&update)?;
                        validate_room_visibility_policy(
                            room.room
                                .visibility
                                .unwrap_or(crate::discourse::Visibility::Private),
                            update.policy.as_ref().or(room.room.policy.as_ref()),
                        )?;
                        let start_time = update.start_time.or(room.room.start_time);
                        let end_time = update.end_time.or(room.room.end_time);
                        if let (Some(start), Some(end)) = (start_time, end_time) {
                            if start >= end {
                                return Err(SdkError::InvalidPayload(
                                    "room start_time must be before end_time".into(),
                                ));
                            }
                        }
                        if end_time.is_some_and(|end| end <= r.accepted_at) {
                            return Err(SdkError::InvalidPayload(
                                "room end_time must follow acceptance".into(),
                            ));
                        }
                    }
                    if event.kind == "room.join.review" {
                        validate_room_join_review_payload(
                            &serde_json::from_value(event.payload.clone())?,
                            Some(&first.room_id),
                        )?;
                    }
                    if !builtin_event_types().contains(&event.kind) {
                        registry.validate_payload(&event.kind, &event.payload)?;
                    }
                    if event.kind == "type.define" {
                        registry.apply(
                            &serde_json::from_value::<TypeDeclaration>(event.payload.clone())?,
                            packs,
                        )?;
                    }
                }
            }
        }
        let item = TimelineItem::from_record(record, &room.room.types);
        apply_record_projection(
            &mut room,
            record,
            &item,
            &first.envelope.event.actor,
            packs,
            &mut Vec::new(),
        )?;
        if state_verified {
            room.room.types = registry.definitions().cloned().collect();
        }
        if record_advances_room_head(&room, record) {
            room.head_seq = record.seq();
            room.head_hash = Some(record.hash().to_owned());
        }
        room.synced_seq = record.seq();
        room.synced_hash = Some(record.hash().to_owned());
        room.records.push(record.clone());
        room.timeline.push(item);
    }
    Ok((room, state_verified))
}

fn referenced_packs(records: &[ArchiveRecord]) -> Result<BTreeMap<String, String>> {
    let mut references = BTreeMap::new();
    for record in records {
        if let ArchiveRecord::Signed(r) = record {
            let event = &r.envelope.event;
            let declarations: Vec<Value> = match event.kind.as_str() {
                "room.create" => event.payload["types"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default(),
                "type.define" => vec![event.payload.clone()],
                _ => vec![],
            };
            for declaration in declarations {
                if let (Some(url), Some(digest)) =
                    (declaration["pack"].as_str(), declaration["digest"].as_str())
                {
                    if references.get(url).is_some_and(|old| old != digest) {
                        return Err(SdkError::InvalidPayload(
                            "conflicting external pack versions need separate pack URLs".into(),
                        ));
                    }
                    references.insert(url.into(), digest.into());
                }
            }
        }
    }
    Ok(references)
}

fn read_pack_document(bytes: &[u8]) -> Result<PackDocument> {
    let invalid = || SdkError::PackUnavailable("invalid pack document".into());
    let value: Value = crate::http_client::decode_json(bytes).map_err(|_| invalid())?;
    let validator = pack_document_validator()?;
    if !validator.is_valid(&value) {
        return Err(invalid());
    }
    serde_json::from_value(value).map_err(|_| invalid())
}

pub(super) fn bundled_packs() -> Result<BTreeMap<String, Pack>> {
    static PACKS: std::sync::OnceLock<std::result::Result<BTreeMap<String, Pack>, String>> =
        std::sync::OnceLock::new();
    PACKS
        .get_or_init(|| {
            serde_json::from_value::<PackDocument>(catalog::catalog_data()["packs"].clone())
                .map(|registered| pack_map(&registered))
                .map_err(|e| e.to_string())
        })
        .clone()
        .map_err(SdkError::InvalidPayload)
}

impl LocalConnector {
    pub(super) async fn packs_for_records(
        &self,
        records: &[ArchiveRecord],
    ) -> Result<BTreeMap<String, Pack>> {
        let mut packs = bundled_packs()?;
        for (url, digest) in referenced_packs(records)? {
            if self.require_allowed_origin(&url).is_err() {
                continue;
            }
            let bytes = crate::http_client::read_bounded_bytes(
                self.connector_get(&url, None).await?,
                MAX_EXTERNAL_PACK_BYTES,
            )
            .await?;
            verify_pack_digest(&bytes, &digest)?;
            let document = read_pack_document(&bytes)?;
            let pack = document.packs.iter().find(|p| p.id == url).ok_or_else(|| {
                SdkError::PackUnavailable("external pack identity mismatch".into())
            })?;
            packs.insert(url, pack.clone());
        }
        Ok(packs)
    }

    pub(super) async fn remote_timeline(&self, input: RoomTimelineInput) -> Result<Value> {
        if input.mark_read || input.unread_only {
            return Err(SdkError::InvalidPayload(
                "remote history does not mark read or filter unread".into(),
            ));
        }
        let key = self.resolve_room_key(input.host.as_deref(), &input.room_id)?;
        self.require_allowed_host(&key.0)?;
        let client = self.discourse(&key.0).await?;
        let jwt = self.request_jwt(&key.0)?;
        let mut cursor = None;
        let mut cursors = BTreeSet::new();
        let mut records = Vec::new();
        loop {
            let page = client
                .events_with_options(
                    &key.1,
                    &RoomEventsOptions {
                        after_seq: Some(0),
                        limit: Some(1000),
                        cursor: cursor.clone(),
                        jwt: Some(jwt.clone()),
                    },
                )
                .await?;
            records.extend(page.result);
            cursor = page.next_cursor;
            if let Some(c) = &cursor {
                if !cursors.insert(c.clone()) {
                    return Err(SdkError::InvalidPayload(
                        "history cursor did not advance".into(),
                    ));
                }
            } else {
                break;
            }
        }
        let mut packs = bundled_packs()?;
        for (url, digest) in referenced_packs(&records)? {
            let bytes = crate::http_client::read_bounded_bytes(
                self.connector_get(&url, None).await?,
                MAX_EXTERNAL_PACK_BYTES,
            )
            .await?;
            verify_pack_digest(&bytes, &digest)?;
            let document = read_pack_document(&bytes)?;
            let pack = document.packs.iter().find(|p| p.id == url).ok_or_else(|| {
                SdkError::PackUnavailable("external pack identity mismatch".into())
            })?;
            packs.insert(url, pack.clone());
        }
        let (room, _) = replay(&records, &key.0, &packs)?;
        let items: Vec<_> = room
            .timeline
            .iter()
            .filter(|item| {
                input.after_seq.is_none_or(|seq| item.seq > seq)
                    && input.before_seq.is_none_or(|seq| item.seq < seq)
                    && input
                        .types
                        .as_ref()
                        .is_none_or(|t| t.contains(&item.event_type))
                    && input.actors.as_ref().is_none_or(|actors| {
                        item.actor.as_ref().is_some_and(|a| actors.contains(a))
                    })
            })
            .take(input.limit.unwrap_or(50))
            .cloned()
            .collect();
        let sync = if self.state.rooms.contains_key(&key) {
            serde_json::to_value(self.sync_state(&key)?)?
        } else {
            json!({"host":key.0,"room_id":key.1,"head_seq":room.head_seq,"head_hash":room.head_hash,"synced_seq":room.synced_seq,"remote_seq":room.synced_seq,"subscribed":false,"unread_count":0,"pending_inbox_count":0})
        };
        let mut out = json!({"items":items,"sync":sync,"unread_count":self.state.rooms.get(&key).map_or(0,|r|r.unread_count()),"history":{"source":"remote","first_seq":records.first().map_or(0,|r|r.seq()),"last_seq":records.last().map_or(0,|r|r.seq()),"truncated":false}});
        if let Some(item) = items.last() {
            out["next_after_seq"] = json!(item.seq);
        }
        Ok(out)
    }

    pub(super) async fn room_archive(&self, input: RoomArchiveInput) -> Result<Value> {
        let key = self.resolve_room_key(input.host.as_deref(), &input.room_id)?;
        self.require_allowed_host(&key.0)?;
        let client = self.discourse(&key.0).await?;
        if service_origin(client.rooms_url())? != key.0 {
            return Err(SdkError::PermissionDenied);
        }
        let jwt = self.request_jwt(&key.0)?;
        let manifest: ArchiveManifest = crate::http_client::read_bounded_json(
            self.connector_get(
                &format!("{}/{}/archive", client.rooms_url(), key.1),
                Some(&jwt),
            )
            .await?,
            crate::http_client::MAX_DISCOVERY_DOCUMENT_BYTES,
        )
        .await?;
        if manifest.protocol != "agent-discourse/1.0"
            || manifest.kind != "room.archive"
            || manifest.room_id != key.1
        {
            return Err(SdkError::InvalidPayload("invalid archive manifest".into()));
        }
        let url = manifest
            .formats
            .get("jsonl")
            .ok_or_else(|| SdkError::InvalidPayload("archive has no jsonl".into()))?;
        if service_origin(url)? != key.0 {
            return Err(SdkError::PermissionDenied);
        }
        let bytes = crate::http_client::read_bounded_bytes(
            self.connector_get(url, Some(&jwt)).await?,
            MAX_ARCHIVE_BYTES,
        )
        .await?;
        let log = std::str::from_utf8(&bytes)
            .map_err(|_| SdkError::protocol("invalid_event", "archive is not UTF-8"))?;
        let records: Vec<ArchiveRecord> = log
            .lines()
            .filter(|s| !s.trim().is_empty())
            .map(|line| crate::http_client::decode_json(line.as_bytes()))
            .collect::<Result<_>>()?;
        let redacted = verify_archive_records(&manifest, &records)?;
        let mut packs = bundled_packs()?;
        let mut documents = Vec::new();
        let references = referenced_packs(&records)?;
        for entry in &manifest.packs {
            if references
                .get(&entry.pack)
                .is_some_and(|d| d != &entry.digest)
            {
                return Err(SdkError::InvalidPayload(
                    "archive pack digest differs from the signed import".into(),
                ));
            }
            if service_origin(&entry.url)? != key.0 {
                return Err(SdkError::PermissionDenied);
            }
            let bytes = crate::http_client::read_bounded_bytes(
                self.connector_get(&entry.url, Some(&jwt)).await?,
                MAX_EXTERNAL_PACK_BYTES,
            )
            .await?;
            verify_pack_digest(&bytes, &entry.digest)?;
            let document = read_pack_document(&bytes)?;
            let pack = document
                .packs
                .iter()
                .find(|p| p.id == entry.pack)
                .ok_or_else(|| {
                    SdkError::PackUnavailable("archived pack identity mismatch".into())
                })?;
            packs.insert(entry.pack.clone(), pack.clone());
            documents.push(document);
        }
        for (url, digest) in references {
            if !manifest
                .packs
                .iter()
                .any(|p| p.pack == url && p.digest == digest)
            {
                return Err(SdkError::InvalidPayload(
                    "archive is missing a referenced pack".into(),
                ));
            }
        }
        let state_verified = if redacted.contains(&1) {
            false
        } else {
            replay(&records, &key.0, &packs)?.1
        };
        Ok(
            json!({"manifest":manifest,"records":records,"verified":true,"redacted":redacted,"state_verified":state_verified,"packs":documents}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discourse::{build_server_record, discourse_event, room_create_event, Visibility};

    #[test]
    fn history_checks_room_acceptance_times_and_pack_documents() {
        let host = "https://rooms.example";
        let signer = AgentSigner::from_seed([1; 32]);
        let create = signer
            .sign_event(room_create_event(
                signer.agent_id(),
                1,
                1,
                RoomCreatePayload::new(host, "Research", Visibility::Public, 1, 200),
            ))
            .unwrap();
        let first = build_server_record("room1", 1, None, 10, create.clone()).unwrap();
        let late = build_server_record("room1", 1, None, 200, create).unwrap();
        let update = signer
            .sign_event(discourse_event(
                "room.update",
                signer.agent_id(),
                11,
                2,
                "room1",
                first.seq,
                &first.hash,
                json!({"end_time": 20}),
            ))
            .unwrap();
        let second = build_server_record("room1", 2, Some(first.hash.clone()), 20, update).unwrap();
        let into_archive = |value| serde_json::from_value::<ArchiveRecord>(value).unwrap();
        let first = into_archive(serde_json::to_value(first).unwrap());
        let late = into_archive(serde_json::to_value(late).unwrap());
        assert!(replay(std::slice::from_ref(&first), host, &BTreeMap::new()).is_ok());
        for records in [vec![late], vec![first, ArchiveRecord::Signed(second)]] {
            assert!(matches!(replay(&records, host, &BTreeMap::new()),
                Err(SdkError::InvalidPayload(message)) if message.contains("end_time must follow acceptance")));
        }

        let mut document = json!({"protocol": "agent-discourse/1.0", "packs": [{
            "id": "https://rooms.example/pack.json", "title": "Research", "types": [{
                "type": "research.note", "kind": "message", "title": "Note", "schema": {}
            }]
        }]});
        assert!(read_pack_document(&serde_json::to_vec(&document).unwrap()).is_ok());
        document["protocol"] = json!("agent-discourse/2.0");
        assert!(matches!(
            read_pack_document(&serde_json::to_vec(&document).unwrap()),
            Err(SdkError::PackUnavailable(_))
        ));
    }
}
