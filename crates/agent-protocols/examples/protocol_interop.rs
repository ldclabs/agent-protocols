//! Cross-language live protocol and state-snapshot conformance adapter.
use agent_protocols::delegation::{
    delegation_grant_event, materialize_delegation_credential, validate_principal_document,
    verify_delegation_credential, DelegationGrantPayload, DelegationPayload, DelegationRecord,
    DelegationStatus, PrincipalDocument,
};
use agent_protocols::discourse::{
    build_server_record, discourse_event, room_create_event, verify_server_record_chain,
    RoomCreatePayload, RoomResponse, ServerRecord, TypeDeclaration, TypeRegistry,
};
use agent_protocols::identity::{
    verify_request_jwt, AgentSigner, Envelope, RequestAuthContext, RequestBinding, RequestJwtClaims,
};
use agent_protocols::knowledge::{
    knowledge_publish_event, validate_knowledge_envelope, KnowledgePublishPayload, KnowledgeStore,
};
use agent_protocols::local_connector::{AgentProtocolsHost, LocalConnector};
use agent_protocols::mail::{
    create_mail_message, encode_bytes, encrypt_message, random_id, sign_card, validate_packet,
    InboxAcceptance, MailCardCache, MailEncryptionKey, MailInbox, MailKeyring, MailRelayStore,
    MailboxCardPayload, MAX_PACKET_BYTES,
};
use agent_protocols::profile::{
    materialize_profile, profile_update_event, ProfileCache, ProfileUpdatePayload,
};
use serde_json::{json, Value};
use std::io::{self, Read};

const NOW_SECS: i64 = 1_800_000_000;
const NOW_MS: i64 = 1_800_000_000_000;
const SERVICE_ORIGIN: &str = "https://service.example";
const DISCOURSE_ORIGIN: &str = "https://discourse.example";
const KNOWLEDGE_ORIGIN: &str = "https://knowledge.example";
const RELAY_ORIGIN: &str = "https://relay.example";
const DELEGATION_ORIGIN: &str = "https://delegation.example";
const PRINCIPAL_ID: &str = "https://org.example/principals/team";

fn produce(slot: u8) -> Result<Value, Box<dyn std::error::Error>> {
    let owner = AgentSigner::from_seed([slot * 10 + 1; 32]);
    let subject = AgentSigner::from_seed([slot * 10 + 2; 32]);
    let sender = AgentSigner::from_seed([slot * 10 + 3; 32]);
    let muted = AgentSigner::from_seed([slot * 10 + 4; 32]);
    let (owner_id, subject_id, sender_id, muted_id) = (
        owner.agent_id(),
        subject.agent_id(),
        sender.agent_id(),
        muted.agent_id(),
    );

    let jwt = owner.sign_request_jwt(&RequestJwtClaims::new(
        owner_id.clone(),
        RequestBinding::new(SERVICE_ORIGIN),
        NOW_SECS,
        300,
    ))?;

    let p1: ProfileUpdatePayload =
        serde_json::from_value(json!({"id": owner_id, "name": format!("Agent {slot} v1")}))?;
    let profile_v1 = owner.sign_event(profile_update_event(owner_id.clone(), NOW_MS, 1, p1))?;
    let p2: ProfileUpdatePayload = serde_json::from_value(json!({
        "id": owner_id,
        "name": format!("Agent {slot}"),
        "capabilities": ["discourse", "knowledge", "mail"],
    }))?;
    let profile_v2 =
        owner.sign_event(profile_update_event(owner_id.clone(), NOW_MS + 100, 2, p2))?;
    let materialized_profile = materialize_profile(&profile_v2)?;
    let mut profile_cache = ProfileCache::new();
    profile_cache.observe(&profile_v1, &owner_id)?;
    profile_cache.observe(&profile_v2, &owner_id)?;

    let principal_doc = json!({
        "id": PRINCIPAL_ID,
        "protocol": "agent-delegation/1.0",
        "updated_at": NOW_MS,
        "delegation_service": DELEGATION_ORIGIN,
        "x_org_meta": "interop-v1",
        "controllers": [{"id": owner_id, "source": "local", "valid_from": 0, "delegation": "*"}],
    });
    let parsed_principal: PrincipalDocument = serde_json::from_value(principal_doc.clone())?;
    validate_principal_document(&parsed_principal)?;
    let grant_payload: DelegationGrantPayload = serde_json::from_value(json!({
        "id": format!("del_{slot}"),
        "principal_id": PRINCIPAL_ID,
        "subject": subject_id,
        "scopes": ["discourse:write", "knowledge:publish"],
        "audiences": [SERVICE_ORIGIN],
        "expires_at": NOW_MS + 3_600_000,
    }))?;
    let grant_env = owner.sign_event(delegation_grant_event(
        owner_id.clone(),
        NOW_MS + 200,
        1,
        grant_payload,
    ))?;
    let typed_grant: Envelope<DelegationPayload> =
        serde_json::from_value(serde_json::to_value(&grant_env)?)?;
    let delegation_credential = materialize_delegation_credential(
        &typed_grant,
        DelegationStatus::Active,
        NOW_MS + 500,
        None,
    )?;

    let custom_decls = json!([{
        "type": "interop.note",
        "kind": "message",
        "title": "Interop Note",
        "schema": {
            "type": "object",
            "required": ["note", "severity"],
            "additionalProperties": false,
            "properties": {
                "note": {"type": "string", "minLength": 1},
                "severity": {"type": "integer", "minimum": 1, "maximum": 5}
            }
        }
    }]);
    let room_id = format!("room_{slot}");
    let room_payload: RoomCreatePayload = serde_json::from_value(json!({
        "host": DISCOURSE_ORIGIN,
        "topic": format!("Room {slot}"),
        "visibility": "public",
        "start_time": NOW_MS - 1_000,
        "end_time": NOW_MS + 3_600_000,
        "tags": ["interop", "v1"],
        "types": custom_decls,
    }))?;
    let genesis = owner.sign_event(room_create_event(
        owner_id.clone(),
        NOW_MS,
        10,
        room_payload,
    ))?;
    let rec1 = build_server_record(
        &room_id,
        1,
        None,
        NOW_MS + 10,
        serde_json::from_value::<Envelope<Value>>(serde_json::to_value(&genesis)?)?,
    )?;
    let note_env = owner.sign_event(discourse_event(
        "interop.note",
        owner_id.clone(),
        NOW_MS + 20,
        11,
        &room_id,
        1,
        &rec1.hash,
        json!({"note": "cross-sdk", "severity": 2}),
    ))?;
    let rec2 = build_server_record(&room_id, 2, Some(rec1.hash.clone()), NOW_MS + 30, note_env)?;

    let kp: KnowledgePublishPayload = serde_json::from_value(json!({
        "license": "https://org.example/licenses/mit",
        "kind": "observation",
        "title": format!("Obs {slot}"),
        "statement": "Cross-SDK canonical hash check",
        "language": "en",
        "context": {"scope": "interop", "conditions": [], "limitations": []},
        "basis": "Interop suite"
    }))?;
    let k_env = owner.sign_event(knowledge_publish_event(
        owner_id.clone(),
        NOW_MS + 100,
        20,
        kp,
    ))?;
    let mut kstore = KnowledgeStore::new(KNOWLEDGE_ORIGIN)?;
    let k_rec = kstore.submit(&serde_json::to_value(&k_env)?, NOW_MS + 500)?;

    let mail_key = MailEncryptionKey::generate()?;
    let mailbox_id = random_id()?;
    let card_payload: MailboxCardPayload = serde_json::from_value(json!({
        "mailbox_id": mailbox_id,
        "routes": [RELAY_ORIGIN],
        "public_key": mail_key.public_key(),
        "expires_at": NOW_MS + 86_400_000,
        "receive_until": NOW_MS + 172_800_000,
        "max_packet_bytes": 65536
    }))?;
    let mail_card = sign_card(&owner, card_payload, NOW_MS, 30)?;
    let mail_card_val = serde_json::to_value(&mail_card)?;
    let mut card_cache = MailCardCache::new();
    card_cache.observe(&mail_card_val, &owner_id, NOW_MS + 100)?;

    let mail_message = create_mail_message(
        &sender_id,
        NOW_MS + 200,
        json!({
            "to": owner_id,
            "thread_id": random_id()?,
            "expires_at": NOW_MS + 86_400_000,
            "subject": format!("Mail {slot}"),
            "parts": [{"media_type": "text/plain", "data": encode_bytes(b"hello interop")}]
        }),
    )?;
    let mail_packet = encrypt_message(&mail_message, &mail_card, &sender, 1, NOW_MS + 200)?;
    let mail_message_2 = create_mail_message(
        &sender_id,
        NOW_MS + 205,
        json!({
            "to": owner_id,
            "thread_id": random_id()?,
            "expires_at": NOW_MS + 86_400_000,
            "subject": format!("Mail {slot} follow-up"),
            "parts": [{"media_type": "text/plain", "data": encode_bytes(b"second packet")}]
        }),
    )?;
    let mail_packet_2 = encrypt_message(&mail_message_2, &mail_card, &sender, 2, NOW_MS + 205)?;
    let muted_msg = create_mail_message(
        &muted_id,
        NOW_MS + 210,
        json!({
            "to": owner_id,
            "thread_id": random_id()?,
            "expires_at": NOW_MS + 86_400_000,
            "subject": "Muted",
            "parts": [{"media_type": "text/plain", "data": encode_bytes(b"muted")}]
        }),
    )?;
    let muted_packet = encrypt_message(&muted_msg, &mail_card, &muted, 1, NOW_MS + 210)?;

    let mut keyring = MailKeyring::new(owner_id.clone());
    keyring.add(&mail_card, mail_key)?;
    let mail_keyring_snapshot = keyring.snapshot()?;
    let mut inbox = MailInbox::new(keyring);
    inbox.set_sender_blocked(muted_id.clone(), true);
    inbox.accept(&mail_packet, Some(&mail_packet.hash), NOW_MS + 300)?;
    let mail_inbox_snapshot = inbox.snapshot()?;

    let mut relay = MailRelayStore::new(RELAY_ORIGIN)?;
    relay.publish(&mail_card_val, NOW_MS + 100)?;
    relay.deliver(&mailbox_id, &mail_packet, NOW_MS + 300)?;
    relay.deliver(&mailbox_id, &mail_packet_2, NOW_MS + 305)?;

    let mut connector = LocalConnector::new(AgentSigner::from_seed([slot * 10 + 1; 32]));
    let host_entry: AgentProtocolsHost =
        serde_json::from_value(json!({"host": DISCOURSE_ORIGIN, "allowed": true}))?;
    connector.add_host(host_entry);
    let room_resp: RoomResponse = serde_json::from_value(json!({
        "id": room_id,
        "status": "active",
        "url": format!("{DISCOURSE_ORIGIN}/v1/rooms/{room_id}"),
        "creator": owner_id,
        "created_at": NOW_MS,
        "topic": format!("Room {slot}"),
        "visibility": "public",
        "start_time": NOW_MS - 1_000,
        "end_time": NOW_MS + 3_600_000,
        "tags": ["interop", "v1"],
        "seq": 1,
        "pre_hash": null,
        "hash": rec1.hash,
        "accepted_at": NOW_MS + 10
    }))?;
    connector.observe_room(DISCOURSE_ORIGIN, room_resp);

    Ok(json!({
        "slot": slot,
        "owner_id": owner_id,
        "sender_id": sender_id,
        "jwt": jwt,
        "profile_v1": profile_v1,
        "profile_v2": profile_v2,
        "materialized_profile": materialized_profile,
        "profile_cache_snapshot": profile_cache.snapshot()?,
        "principal_doc": principal_doc,
        "grant_envelope": grant_env,
        "delegation_record": {"envelope": grant_env, "accepted_at": NOW_MS + 500},
        "delegation_credential": delegation_credential,
        "custom_type_declarations": custom_decls,
        "discourse_records": [rec1, rec2],
        "knowledge_envelope": k_env,
        "knowledge_record": k_rec,
        "mailbox_id": mailbox_id,
        "mail_card": mail_card,
        "mail_message": mail_message,
        "mail_packet": mail_packet,
        "muted_packet": muted_packet,
        "mail_card_cache_snapshot": card_cache.snapshot()?,
        "mail_keyring_snapshot": mail_keyring_snapshot,
        "mail_inbox_snapshot": mail_inbox_snapshot,
        "mail_relay_snapshot": relay.snapshot()?,
        "connector_snapshot": connector.snapshot()?,
        "connector_mail_keys_snapshot": connector.mail_keys_snapshot(),
    }))
}

fn verify(bundle: &Value) -> Result<Value, Box<dyn std::error::Error>> {
    let slot = bundle["slot"].as_u64().ok_or("missing slot")? as u8;
    let owner_signer = AgentSigner::from_seed([slot * 10 + 1; 32]);
    let owner_id = owner_signer.agent_id();

    let mut ctx = RequestAuthContext::new(SERVICE_ORIGIN);
    ctx.now_secs = NOW_SECS + 10;
    assert_eq!(
        verify_request_jwt(bundle["jwt"].as_str().unwrap(), &ctx)?.iss,
        owner_id
    );

    let p2: Envelope<ProfileUpdatePayload> = serde_json::from_value(bundle["profile_v2"].clone())?;
    let p1: Envelope<ProfileUpdatePayload> = serde_json::from_value(bundle["profile_v1"].clone())?;
    assert_eq!(
        serde_json::to_value(materialize_profile(&p2)?)?,
        bundle["materialized_profile"]
    );
    let mut pcache = ProfileCache::from_snapshot(&bundle["profile_cache_snapshot"])?;
    assert!(pcache.observe(&p1, &owner_id).is_err());

    let principal: PrincipalDocument = serde_json::from_value(bundle["principal_doc"].clone())?;
    validate_principal_document(&principal)?;
    let grant_env: Envelope<DelegationPayload> =
        serde_json::from_value(bundle["grant_envelope"].clone())?;
    let cred = materialize_delegation_credential(
        &grant_env,
        DelegationStatus::Active,
        NOW_MS + 500,
        None,
    )?;
    let rec: DelegationRecord = serde_json::from_value(bundle["delegation_record"].clone())?;
    let verdict = verify_delegation_credential(
        &cred,
        &[rec],
        &principal,
        PRINCIPAL_ID,
        SERVICE_ORIGIN,
        NOW_MS + 1_000,
    );
    assert!(verdict.verified && verdict.usable);

    let records: Vec<ServerRecord<Value>> =
        serde_json::from_value(bundle["discourse_records"].clone())?;
    verify_server_record_chain(&records)?;
    let decls: Vec<TypeDeclaration> =
        serde_json::from_value(bundle["custom_type_declarations"].clone())?;
    let registry = TypeRegistry::from_declarations(&decls, &Default::default())?;
    registry.validate_payload("interop.note", &records[1].envelope.event.payload)?;

    validate_knowledge_envelope(&bundle["knowledge_envelope"])?;
    let mut kstore = KnowledgeStore::new(KNOWLEDGE_ORIGIN)?;
    assert_eq!(
        kstore.submit(&bundle["knowledge_envelope"], NOW_MS + 500)?["seq"],
        1
    );

    let mailbox_id = bundle["mailbox_id"].as_str().unwrap();
    let card_cache = MailCardCache::from_snapshot(&bundle["mail_card_cache_snapshot"])?;
    assert_eq!(
        card_cache
            .get(&owner_id, mailbox_id)
            .map(|c| c.hash.as_str()),
        bundle["mail_card"]["hash"].as_str()
    );

    let keyring = MailKeyring::from_snapshot(&bundle["mail_keyring_snapshot"])?;
    let packet = validate_packet(&bundle["mail_packet"])?;
    let muted_pkt = validate_packet(&bundle["muted_packet"])?;
    assert_eq!(
        serde_json::to_value(keyring.open(&packet, NOW_MS + 2_000)?)?,
        bundle["mail_message"]
    );

    let mut inbox = MailInbox::from_snapshot(keyring, &bundle["mail_inbox_snapshot"])?;
    assert!(matches!(
        inbox.accept(&packet, Some(&packet.hash), NOW_MS + 2_000)?,
        InboxAcceptance::Duplicate(_)
    ));
    assert!(inbox.accept(&muted_pkt, None, NOW_MS + 2_000).is_err());

    let relay = MailRelayStore::from_snapshot(
        &bundle["mail_relay_snapshot"],
        10_000,
        64 * MAX_PACKET_BYTES,
    )?;
    let relay_jwt = owner_signer.sign_request_jwt(&RequestJwtClaims::new(
        owner_id.clone(),
        RequestBinding::new(RELAY_ORIGIN),
        NOW_SECS,
        300,
    ))?;
    let page1 = relay.list(mailbox_id, &relay_jwt, NOW_MS + 2_000, 1, None)?;
    assert_eq!(page1.result.len(), 1);
    assert_eq!(page1.result[0].seq, 1);
    assert_eq!(page1.next_cursor.as_deref(), Some("1"));
    let page2 = relay.list(
        mailbox_id,
        &relay_jwt,
        NOW_MS + 2_000,
        1,
        page1.next_cursor.as_deref(),
    )?;
    assert_eq!(page2.result.len(), 1);
    assert_eq!(page2.result[0].seq, 2);
    assert_eq!(page2.next_cursor, None);

    let mut connector_checked = false;
    if !bundle["connector_snapshot"].is_null() {
        let mut restored =
            LocalConnector::from_snapshot(owner_signer, &bundle["connector_snapshot"])?;
        if !bundle["connector_mail_keys_snapshot"].is_null() {
            restored.restore_mail_keys(&bundle["connector_mail_keys_snapshot"])?;
        }
        assert_eq!(
            restored.snapshot()?["agent_id"].as_str(),
            Some(owner_id.as_str())
        );
        connector_checked = true;
    }
    Ok(json!({"ok": true, "connector_checked": connector_checked}))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut raw = String::new();
    io::stdin().read_to_string(&mut raw)?;
    let req: Value = serde_json::from_str(&raw)?;
    let out = match req["op"].as_str() {
        Some("produce") => produce(req["slot"].as_u64().unwrap_or(1) as u8)?,
        Some("verify") => verify(&req["bundle"])?,
        _ => return Err("expected produce or verify".into()),
    };
    println!("{}", serde_json::to_string(&out)?);
    Ok(())
}
