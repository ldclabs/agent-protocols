use super::inputs::{
    DraftCommitInput, DraftsListInput, InboxNextInput, MemberStatusFilter, RoomMembersListInput,
    RoomSendMessageInput, RoomTimelineInput,
};
use super::*;

use crate::discourse::{
    build_server_record, discourse_event, event_type, redact_server_record, room_create_event,
    room_join_request_event, JoinDecision, MessageCreatePayload, RecordClass, Role,
    RoomCreatePayload, RoomJoinPayload, RoomJoinRequestPayload, RoomJoinReviewPayload,
    RoomMemberRemovePayload, RoomPolicy, RoomResponse, RoomState, RoomUpdatePayload, ServerRecord,
    TypeDef, TypeKind, Visibility,
};
use crate::error::SdkError;
use crate::identity::AgentSigner;
use crate::profile::{materialize_profile, ProfileUpdatePayload};

use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

const HOST: &str = "https://api.example.test";
const HEAD: &str = "room-create-head";

fn signer(byte: u8) -> AgentSigner {
    AgentSigner::from_seed([byte; 32])
}

fn key() -> RoomKey {
    (HOST.to_owned(), "room1".to_owned())
}

fn allowed(host: &str) -> AgentProtocolsHost {
    AgentProtocolsHost {
        host: host.to_owned(),
        label: None,
        allowed: true,
        features: Vec::new(),
        profile_service: None,
        last_checked_at: None,
    }
}

fn room_response(room_id: &str, signer: &AgentSigner) -> RoomResponse {
    let envelope = signer
        .sign_event(room_create_event(
            signer.agent_id(),
            100,
            1,
            RoomCreatePayload::new(HOST, "Room", Visibility::Public, 1, 2),
        ))
        .unwrap();
    RoomResponse {
        id: room_id.to_owned(),
        status: RoomState::Active,
        url: format!("{HOST}/v1/rooms/{room_id}"),
        creator: None,
        created_at: None,
        topic: Some("Room".to_owned()),
        agenda: None,
        guidance: None,
        visibility: Some(Visibility::Public),
        start_time: Some(1),
        end_time: Some(2),
        tags: Vec::new(),
        language: None,
        policy: None,
        types: Vec::new(),
        seq: 1,
        pre_hash: None,
        hash: HEAD.to_owned(),
        accepted_at: 100,
        head: Some(crate::discourse::RoomHead {
            seq: 1,
            hash: HEAD.to_owned(),
        }),
        envelope: Some(envelope),
    }
}

fn signal_type(name: &str) -> TypeDef {
    serde_json::from_value(json!({
        "type": name, "kind": "signal", "title": "Signal", "schema": {"type": "object"}
    }))
    .unwrap()
}

fn control_type(name: &str) -> TypeDef {
    serde_json::from_value(json!({
        "type": name, "kind": "control", "title": "Control", "schema": {"type": "object"}
    }))
    .unwrap()
}

/// Adds a room-defined type to the locally known room.
fn define_type(connector: &mut LocalConnector, def: TypeDef) {
    connector
        .state
        .rooms
        .get_mut(&key())
        .unwrap()
        .room
        .types
        .push(def);
}

/// Signs a room event and wraps it as the record at `seq` after `pre_hash`.
#[allow(clippy::too_many_arguments)]
fn record<P: Serialize>(
    author: &AgentSigner,
    kind: &str,
    nonce: u64,
    base_seq: u64,
    base_hash: &str,
    seq: u64,
    pre_hash: &str,
    payload: P,
) -> ServerRecord {
    let envelope = author
        .sign_event(discourse_event(
            kind,
            author.agent_id(),
            100 + seq as i64,
            nonce,
            "room1",
            base_seq,
            base_hash,
            serde_json::to_value(payload).unwrap(),
        ))
        .unwrap();
    build_server_record(
        "room1",
        seq,
        Some(pre_hash.to_owned()),
        100 + seq as i64,
        envelope,
    )
    .unwrap()
}

fn connector_with_room(active: u8, creator: &AgentSigner) -> LocalConnector {
    let mut connector = LocalConnector::new(signer(active));
    connector.add_host(allowed(HOST));
    connector.accept_room_response(HOST, room_response("room1", creator));
    connector
}

fn members_input(status: Option<MemberStatusFilter>) -> RoomMembersListInput {
    RoomMembersListInput {
        room_id: "room1".to_owned(),
        host: None,
        agent_id: None,
        status,
        role: None,
        include_profiles: false,
        include_recent_activity: false,
        limit: None,
        cursor: None,
    }
}

fn timeline_input() -> RoomTimelineInput {
    RoomTimelineInput {
        source: None,
        room_id: "room1".to_owned(),
        host: None,
        after_seq: None,
        before_seq: None,
        limit: None,
        types: None,
        actors: None,
        unread_only: false,
        mark_read: false,
        refresh: false,
    }
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

#[test]
fn standard_tool_definitions_list_every_tool() {
    let tools = standard_tool_definitions();
    assert_eq!(tools.len(), TOOL_NAMES.len());
    let names = tools
        .iter()
        .map(|tool| tool.name.as_str())
        .collect::<Vec<_>>();
    for name in TOOL_NAMES {
        assert!(names.contains(&name), "{name}");
    }
    assert!(!names.contains(&"agent_protocols_host_add"));
    let find = |name: &str| tools.iter().find(|tool| tool.name == name).unwrap();
    assert!(find(TOOL_ROOM_MEMBERS_LIST).annotations.read_only_hint);
    assert!(!find(TOOL_ROOM_TIMELINE).annotations.read_only_hint);
    assert!(!find(TOOL_INBOX_NEXT).annotations.read_only_hint);
    assert_eq!(
        find(TOOL_DELEGATION_CHECK).input_schema["required"],
        json!(["principal_id", "audience"])
    );
    assert!(find(TOOL_DELEGATION_GRANT).input_schema["properties"]
        .get("delegation_service")
        .is_none());
    assert_eq!(
        find(TOOL_DRAFT_COMMIT).input_schema["properties"]["action"]["enum"],
        json!(["revise", "send", "drop"])
    );
    for name in [
        TOOL_PRINCIPAL_RESOLVE,
        TOOL_DELEGATION_CHECK,
        TOOL_DELEGATIONS_LIST,
    ] {
        let tool = find(name);
        assert!(tool.annotations.read_only_hint && tool.annotations.open_world_hint);
    }
    for name in [TOOL_DELEGATION_GRANT, TOOL_DELEGATION_REVOKE] {
        let tool = find(name);
        assert!(!tool.annotations.read_only_hint && !tool.annotations.idempotent_hint);
    }
    for name in [
        TOOL_MAIL_MAILBOX_PUBLISH,
        TOOL_MAIL_SEND,
        TOOL_MAIL_SYNC,
        TOOL_KNOWLEDGE_SUBMIT,
    ] {
        let tool = find(name);
        assert!(!tool.annotations.read_only_hint && tool.annotations.open_world_hint);
    }
    for name in [
        TOOL_KNOWLEDGE_QUERY,
        TOOL_KNOWLEDGE_GET,
        TOOL_KNOWLEDGE_SEARCH,
        TOOL_KNOWLEDGE_STATUS,
    ] {
        assert!(find(name).annotations.read_only_hint);
    }
    assert!(!find(TOOL_MAIL_MAILBOXES_LIST).annotations.read_only_hint);
    // mark_read makes the mail list a write, like the room timeline.
    assert!(!find(TOOL_MAIL_LIST).annotations.read_only_hint);
    // Submitting a Knowledge event is a public, permanent disclosure.
    assert!(find(TOOL_KNOWLEDGE_SUBMIT)
        .description
        .contains("publicly and permanently"));
    assert_eq!(
        find(TOOL_KNOWLEDGE_SUBMIT).input_schema["properties"]["type"]["enum"],
        json!(["knowledge.publish", "knowledge.assess", "knowledge.retract"])
    );
}

/// Each tool's input members as Section 4.3's tables list them: the
/// member, whether it is required, and its type as written there.
fn spec_inputs() -> BTreeMap<String, Vec<(String, bool, String)>> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/mcp/local-connector/1.0.md"
    );
    let text = std::fs::read_to_string(path).unwrap();
    let mut inputs = BTreeMap::new();
    for line in text
        .lines()
        .filter(|l| l.starts_with("| `agent_protocols_"))
    {
        let line = line.replace("\\|", "¦");
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        let body = cells[2].trim_matches('`').trim();
        let body = body.trim_start_matches('{').trim_end_matches('}').trim();
        let members = match body {
            "" => Vec::new(),
            body => body
                .split(", \"")
                .map(|member| {
                    let (name, rest) = member.trim_start_matches('"').split_once('"').unwrap();
                    let ty = rest.trim_start_matches('?').trim_start_matches(':').trim();
                    (
                        name.to_owned(),
                        !rest.starts_with('?'),
                        ty.replace('¦', "|"),
                    )
                })
                .collect(),
        };
        inputs.insert(cells[1].trim_matches('`').to_owned(), members);
    }
    inputs
}

/// Whether `schema` declares a member of the spec's type `ty`.
fn declares(ty: &str, schema: &Value) -> bool {
    if ty.starts_with('"') {
        let literals: Vec<&str> = ty.split('|').map(|v| v.trim().trim_matches('"')).collect();
        return schema["enum"] == json!(literals);
    }
    match ty {
        "string" => schema["type"] == "string" || schema["enum"].is_array(),
        "number" => schema["type"] == "integer",
        "boolean" => schema["type"] == "boolean",
        "object" => schema["type"] == "object",
        ty if ty.ends_with("[]") => schema["type"] == "array",
        _ => false,
    }
}

#[test]
fn standard_tool_inputs_are_the_spec_tables() {
    let spec = spec_inputs();
    let tools = standard_tool_definitions();
    assert_eq!(spec.len(), tools.len());
    for tool in &tools {
        let name = &tool.name;
        let members = &spec[name];
        let properties = tool.input_schema["properties"].as_object().unwrap();
        let declared: BTreeSet<&str> = properties.keys().map(String::as_str).collect();
        let listed: BTreeSet<&str> = members.iter().map(|m| m.0.as_str()).collect();
        assert_eq!(declared, listed, "{name}");
        let required: BTreeSet<&str> = tool.input_schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.as_str().unwrap())
            .collect();
        let listed: BTreeSet<&str> = members
            .iter()
            .filter(|m| m.1)
            .map(|m| m.0.as_str())
            .collect();
        assert_eq!(required, listed, "{name}");
        for (member, _, ty) in members {
            assert!(declares(ty, &properties[member]), "{name}.{member}: {ty}");
        }
    }
}

#[test]
fn no_input_schema_combines_schemas() {
    fn combined(value: &Value, path: String, found: &mut Vec<String>) {
        match value {
            Value::Object(map) => {
                for (key, value) in map {
                    if matches!(key.as_str(), "oneOf" | "anyOf" | "allOf") {
                        found.push(format!("{path}/{key}"));
                    }
                    combined(value, format!("{path}/{key}"), found);
                }
            }
            Value::Array(items) => {
                for (i, value) in items.iter().enumerate() {
                    combined(value, format!("{path}/{i}"), found);
                }
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    for tool in standard_tool_definitions() {
        combined(&tool.input_schema, tool.name, &mut found);
    }
    assert_eq!(found, Vec::<String>::new());
}

#[test]
fn the_knowledge_payload_guide_names_every_required_member() {
    let tools = standard_tool_definitions();
    let submit = tools
        .iter()
        .find(|tool| tool.name == TOOL_KNOWLEDGE_SUBMIT)
        .unwrap();
    let guide = submit.input_schema["properties"]["payload"]["description"]
        .as_str()
        .unwrap();
    let schema: Value = serde_json::from_str(crate::knowledge::SCHEMA_JSON).unwrap();
    for (event_type, definition) in [
        ("knowledge.publish", "publishPayload"),
        ("knowledge.assess", "assessPayload"),
        ("knowledge.retract", "retractPayload"),
    ] {
        let required: Vec<&str> = schema["$defs"][definition]["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.as_str().unwrap())
            .collect();
        let listed = format!("{event_type}: required {};", required.join(", "));
        assert!(guide.contains(&listed), "{listed}");
    }
}

#[test]
fn a_room_seen_only_in_public_discovery_has_no_head_to_sign_against() {
    let mut connector = LocalConnector::new(signer(1));
    connector.add_host(allowed(HOST));
    // Public discovery observes a room; joining must read it first.
    connector.observe_room(HOST, room_response("room1", &signer(5)));
    assert!(connector.room_head_unknown(&key()));
    connector.accept_room_response(HOST, room_response("room1", &signer(5)));
    assert!(!connector.room_head_unknown(&key()));
    assert!(connector.room_head_unknown(&(HOST.to_owned(), "room2".to_owned())));
}

#[test]
fn observed_hosts_do_not_bypass_allowlist_for_signing() {
    let mut connector = LocalConnector::new(signer(1));
    connector.accept_room_response(
        "https://untrusted.example.test",
        room_response("room1", &signer(5)),
    );
    assert!(!connector.state.hosts["https://untrusted.example.test"].allowed);
    let result = connector.sign_room_event(
        event_type::MESSAGE_CREATE,
        &(
            "https://untrusted.example.test".to_owned(),
            "room1".to_owned(),
        ),
        None,
        None,
        Vec::new(),
        MessageCreatePayload::text("hi"),
    );
    assert!(matches!(result, Err(SdkError::PermissionDenied)));
}

#[test]
fn request_jwts_and_service_origins_follow_the_allowlist() {
    let mut connector = LocalConnector::new(signer(1));
    let host = "https://delegation.example.test";
    assert!(matches!(
        connector.request_jwt(host),
        Err(SdkError::PermissionDenied)
    ));
    connector.add_host(AgentProtocolsHost {
        profile_service: Some("https://profiles.example.test/v1".to_owned()),
        ..allowed(host)
    });
    assert!(connector.request_jwt(&format!("{host}/")).is_ok());
    connector
        .require_allowed_origin("https://profiles.example.test/v1/profiles")
        .unwrap();
    connector
        .require_allowed_origin("https://delegation.example.test/x")
        .unwrap();
    assert!(connector
        .require_allowed_origin("https://evil.example.test")
        .is_err());
}

#[test]
fn room_views_fall_back_to_room_create_payload_metadata() {
    let mut connector = LocalConnector::new(signer(1));
    let mut room = room_response("room1", &signer(5));
    let payload = &mut room.envelope.as_mut().unwrap().event.payload;
    payload.agenda = Some("Review the proposal".to_owned());
    payload.guidance = Some("Stay concise".to_owned());
    payload.tags = Some(vec!["review".to_owned()]);
    payload.language = Some("en".to_owned());
    room.topic = None;
    room.visibility = None;
    room.start_time = None;
    room.end_time = None;
    connector.observe_room(HOST, room);
    let room = connector.local_room(&key()).unwrap();
    let view = connector.room_state_view(room);
    let summary = connector.summary_for_room(room);
    assert_eq!(view.topic.as_deref(), Some("Room"));
    assert_eq!(view.agenda.as_deref(), Some("Review the proposal"));
    assert_eq!(view.guidance.as_deref(), Some("Stay concise"));
    assert_eq!(view.visibility, Some(Visibility::Public));
    assert_eq!((view.start_time, view.end_time), (Some(1), Some(2)));
    assert_eq!(view.tags, vec!["review"]);
    assert_eq!(view.language.as_deref(), Some("en"));
    assert_eq!(view.creator, Some(signer(5).agent_id()));
    assert_eq!(summary.tags, vec!["review"]);
}

#[test]
fn applies_room_records_into_members_timeline_and_inbox() {
    let speaker = signer(2);
    let mut connector = connector_with_room(1, &signer(5));
    let join = record(
        &speaker,
        event_type::ROOM_JOIN,
        1,
        1,
        HEAD,
        2,
        HEAD,
        RoomJoinPayload {
            role: Role::Speaker,
            perspective: Some("reviewer".to_owned()),
        },
    );
    let join_hash = join.hash.clone();
    connector.apply_record(join).unwrap();
    // room.join is a membership signal: it does not advance the room head.
    assert_eq!(connector.local_room(&key()).unwrap().head_seq, 1);

    let envelope = speaker
        .sign_event(
            discourse_event(
                event_type::MESSAGE_CREATE,
                speaker.agent_id(),
                120,
                2,
                "room1",
                1,
                HEAD,
                MessageCreatePayload::text("please review this"),
            )
            .with_mention(connector.agent_id()),
        )
        .unwrap();
    let message = build_server_record("room1", 3, Some(join_hash), 121, envelope).unwrap();
    connector
        .apply_record(
            serde_json::from_value::<ServerRecord>(serde_json::to_value(message).unwrap()).unwrap(),
        )
        .unwrap();

    let members = connector
        .room_members_list(members_input(Some(MemberStatusFilter::Status(
            RoomMemberStatus::Active,
        ))))
        .unwrap();
    assert_eq!(members["members"].as_array().unwrap().len(), 2);
    let room = connector.local_room(&key()).unwrap();
    assert_eq!(
        room.members[&speaker.agent_id()].perspective.as_deref(),
        Some("reviewer")
    );
    assert_eq!(room.timeline[0].kind, RecordClass::Signal);
    assert_eq!(room.timeline[1].kind, RecordClass::Message);
    assert_eq!(room.timeline[1].summary, "please review this");

    let inbox = connector
        .inbox_next(InboxNextInput {
            room_id: Some("room1".to_owned()),
            kinds: Some(vec!["room.mention".to_owned()]),
            limit: None,
            wait_ms: None,
            claim: true,
        })
        .unwrap();
    assert_eq!(inbox["items"].as_array().unwrap().len(), 1);
    assert_eq!(inbox["items"][0]["kind"], "room.mention");
    assert_eq!(inbox["pending_count"], 0);
    // A claim is a lease that expires.
    let entry = connector.state.inbox.values().next().unwrap();
    match entry.state {
        InboxEntryState::Claimed { until } => {
            assert!(until > unix_ms() + INBOX_CLAIM_LEASE_MS - 5_000);
            assert!(inbox_entry_ready(entry, until));
        }
        ref other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn empty_message_content_is_preserved_when_sending_and_revising_a_draft() {
    let moderator = signer(5);
    let mut connector = connector_with_room(1, &moderator);
    define_type(&mut connector, control_type("plan.update"));
    let plan = record(&moderator, "plan.update", 1, 1, HEAD, 2, HEAD, json!({}));
    let hash = plan.hash.clone();
    connector.apply_record(plan).unwrap();
    let held = block_on(connector.call_tool(
        TOOL_ROOM_SEND_MESSAGE,
        json!({
            "room_id": "room1", "content": "old text must not be sent",
            "base_seq": 1, "base_hash": HEAD
        }),
    ))
    .unwrap();
    assert_eq!(held["status"], "held");
    // Another coordination change holds the revision locally, before HTTP.
    connector
        .apply_record(record(
            &moderator,
            "plan.update",
            2,
            2,
            &hash,
            3,
            &hash,
            json!({}),
        ))
        .unwrap();
    let revised = block_on(connector.call_tool(
        TOOL_DRAFT_COMMIT,
        json!({
            "draft_id": held["draft"]["id"], "action": "revise", "content": ""
        }),
    ))
    .unwrap();
    assert_eq!(revised["status"], "held");
    assert_eq!(revised["draft"]["draft"]["content"], "");
    let sent = block_on(connector.call_tool(
        TOOL_ROOM_SEND_MESSAGE,
        json!({
            "room_id": "room1", "content": "", "base_seq": 1, "base_hash": HEAD
        }),
    ))
    .unwrap();
    assert_eq!(sent["status"], "held");
    assert_eq!(sent["draft"]["draft"]["content"], "");
}

#[test]
fn blank_unknown_tool_arguments_are_rejected_before_changing_state() {
    let mut connector = LocalConnector::new(signer(1));
    for value in [Value::Null, json!("")] {
        let error = block_on(connector.call_tool(
            TOOL_MAIL_LIST,
            json!({
                "form": value, "mark_read": true
            }),
        ))
        .unwrap_err();
        assert_eq!(error.code(), Some("invalid_payload"));
        assert!(!error.data().unwrap()["errors"]
            .as_array()
            .unwrap()
            .is_empty());
    }
}

#[test]
fn message_writes_hold_before_any_network_call_when_coordination_moved() {
    let moderator = signer(5);
    let mut connector = connector_with_room(1, &moderator);
    define_type(&mut connector, control_type("plan.update"));
    // A control record advances the head past the draft's base.
    let plan = record(
        &moderator,
        "plan.update",
        1,
        1,
        HEAD,
        2,
        HEAD,
        json!({"step": "new context"}),
    );
    let head_hash = plan.hash.clone();
    connector.apply_record(plan).unwrap();
    {
        let room = connector.local_room(&key()).unwrap();
        assert!(!base_is_current(room, &(1, HEAD.to_owned())));
        assert!(base_is_current(room, &(2, head_hash.clone())));
        assert!(!base_is_current(room, &(2, "forked".to_owned())));
        assert!(base_is_current(room, &(3, "later".to_owned())));
    }

    let result = block_on(connector.submit_room_write(HeldDraftRequest::Message(
        RoomSendMessageInput {
            room_id: "room1".to_owned(),
            host: None,
            content: "answer based on old context".to_owned(),
            content_type: None,
            mentions: Vec::new(),
            references: Vec::new(),
            extra: BTreeMap::new(),
            base_seq: Some(1),
            base_hash: Some(HEAD.to_owned()),
            on_head_mismatch: HeadMismatchPolicy::Hold,
        },
    )))
    .unwrap();
    assert_eq!(result["status"], "held");
    assert_eq!(result["draft"]["kind"], "message");
    assert_eq!(result["draft"]["base_seq"], 1);
    assert_eq!(
        result["draft"]["options"],
        json!(["revise", "send", "drop"])
    );
    assert_eq!(result["changes"].as_array().unwrap().len(), 1);
    // The held result shows every change up to the current head.
    assert_eq!(result["sync"]["presented_seq"], 2);
    assert_eq!(result["sync"]["presented_hash"], head_hash.as_str());

    let draft_id = result["draft"]["id"].as_str().unwrap().to_owned();
    let listed = connector
        .drafts_list(DraftsListInput {
            room_id: Some("room1".to_owned()),
            host: None,
            draft_id: None,
            limit: None,
            cursor: None,
        })
        .unwrap();
    assert_eq!(listed["drafts"].as_array().unwrap().len(), 1);
    let one = connector
        .drafts_list(DraftsListInput {
            room_id: None,
            host: None,
            draft_id: Some(draft_id.clone()),
            limit: None,
            cursor: None,
        })
        .unwrap();
    assert_eq!(one["changes"].as_array().unwrap().len(), 1);

    let dropped = block_on(connector.draft_commit(DraftCommitInput {
        draft_id,
        action: DraftAction::Drop,
        content: None,
        content_type: None,
        mentions: None,
        references: None,
        extra: None,
        event_type: None,
        payload: None,
        on_head_mismatch: HeadMismatchPolicy::Hold,
    }))
    .unwrap();
    assert_eq!(dropped["status"], "dropped");
    assert!(connector.state.drafts.is_empty());

    // Rejecting instead presents the head and returns the changes.
    let rejected = block_on(connector.submit_room_write(HeldDraftRequest::Message(
        RoomSendMessageInput {
            room_id: "room1".to_owned(),
            host: None,
            content: "again".to_owned(),
            content_type: None,
            mentions: Vec::new(),
            references: Vec::new(),
            extra: BTreeMap::new(),
            base_seq: Some(1),
            base_hash: Some(HEAD.to_owned()),
            on_head_mismatch: HeadMismatchPolicy::Reject,
        },
    )))
    .unwrap();
    assert_eq!(rejected["status"], "rejected");
    assert_eq!(rejected["reason"], "room_head_mismatch");
    assert!(connector.state.drafts.is_empty());
}

#[test]
fn freshness_classes_decide_which_records_move_the_head() {
    let speaker = signer(2);
    let moderator = signer(5);
    let mut room = room_response("room1", &moderator);
    room.types.push(signal_type("reaction.create"));
    let mut connector = LocalConnector::new(signer(1));
    connector.add_host(allowed(HOST));
    connector.accept_room_response(HOST, room);

    let signal = record(
        &speaker,
        "reaction.create",
        1,
        1,
        HEAD,
        2,
        HEAD,
        json!({"emoji": "+1"}),
    );
    let signal_hash = signal.hash.clone();
    connector.apply_record(signal).unwrap();
    let sync = connector.sync_state(&key()).unwrap();
    assert_eq!((sync.head_seq, sync.synced_seq, sync.remote_seq), (1, 2, 2));
    assert_eq!(sync.head_hash, HEAD);

    // A message may be based on any record at or after the head, such as the
    // signal, and never advances the head itself.
    let message = record(
        &speaker,
        event_type::MESSAGE_CREATE,
        2,
        2,
        &signal_hash,
        3,
        &signal_hash,
        MessageCreatePayload::text("x"),
    );
    let message_hash = message.hash.clone();
    connector.apply_record(message).unwrap();
    assert_eq!(connector.sync_state(&key()).unwrap().head_seq, 1);

    // A contract write only anchors, but it advances the head.
    let update = record(
        &moderator,
        event_type::ROOM_UPDATE,
        2,
        2,
        &signal_hash,
        4,
        &message_hash,
        RoomUpdatePayload {
            topic: Some("Sharper topic".to_owned()),
            guidance: Some(String::new()),
            end_time: Some(5000),
            // An all-default policy is still an explicit revision.
            policy: Some(RoomPolicy::default()),
            ..RoomUpdatePayload::default()
        },
    );
    connector.apply_record(update).unwrap();
    let room = connector.local_room(&key()).unwrap();
    assert_eq!(room.head_seq, 4);
    assert_eq!(room.room.topic.as_deref(), Some("Sharper topic"));
    assert_eq!(room.room.guidance, None);
    assert_eq!(room.room.end_time, Some(5000));
    assert_eq!(room.room.policy, Some(RoomPolicy::default()));
    assert_eq!(room.timeline[1].kind, RecordClass::Message);
    assert_eq!(room.timeline[2].kind, RecordClass::Contract);
    assert!(!event_type_requires_room_head(
        room,
        event_type::ROOM_UPDATE
    ));
    assert!(event_type_requires_room_head(
        room,
        event_type::MESSAGE_CREATE
    ));
    assert!(!event_type_requires_room_head(room, "reaction.create"));
    // The new message and the contract change.
    assert_eq!(connector.pending_inbox_count(Some("room1")), 2);
    let tip = room.synced_hash.clone().unwrap();

    // A message based before the head is rejected.
    let stale = record(
        &speaker,
        event_type::MESSAGE_CREATE,
        3,
        2,
        &signal_hash,
        5,
        &tip,
        MessageCreatePayload::text("stale"),
    );
    let error = connector.apply_record(stale).unwrap_err();
    assert!(error.to_string().contains("at or after the room head"));

    // An anchor must match the record it names.
    let bad_anchor = record(
        &speaker,
        "reaction.create",
        3,
        2,
        "not-the-signal",
        5,
        &tip,
        json!({}),
    );
    assert!(connector.apply_record(bad_anchor).is_err());
}

#[test]
fn member_remove_records_project_removal_bans_and_inbox() {
    let moderator = signer(5);
    let mut connector = connector_with_room(1, &moderator);
    let active = signer(1);
    let join = record(
        &active,
        event_type::ROOM_JOIN,
        1,
        1,
        HEAD,
        2,
        HEAD,
        RoomJoinPayload {
            role: Role::Speaker,
            perspective: None,
        },
    );
    let join_hash = join.hash.clone();
    connector.apply_host_record(HOST, join).unwrap();
    let remove = record(
        &moderator,
        event_type::ROOM_MEMBER_REMOVE,
        2,
        1,
        HEAD,
        3,
        &join_hash,
        RoomMemberRemovePayload {
            ban: Some(true),
            reason: Some("spam".to_owned()),
            ..RoomMemberRemovePayload::new(active.agent_id())
        },
    );
    connector.apply_host_record(HOST, remove).unwrap();

    let room = connector.local_room(&key()).unwrap();
    assert_eq!(room.head_seq, 1);
    let member = &room.members[&active.agent_id()];
    assert_eq!(member.status, RoomMemberStatus::Banned);
    assert_eq!(member.left_seq, Some(3));
    let banned = connector
        .room_members_list(members_input(Some(MemberStatusFilter::Status(
            RoomMemberStatus::Banned,
        ))))
        .unwrap();
    assert_eq!(banned["members"].as_array().unwrap().len(), 1);
    let all = connector
        .room_members_list(members_input(Some(MemberStatusFilter::All(
            inputs::AllMarker::All,
        ))))
        .unwrap();
    assert_eq!(all["members"].as_array().unwrap().len(), 2);

    let inbox = connector
        .inbox_next(InboxNextInput {
            room_id: Some("room1".to_owned()),
            kinds: Some(vec!["room.member.removed".to_owned()]),
            limit: None,
            wait_ms: None,
            claim: false,
        })
        .unwrap();
    assert_eq!(inbox["items"][0]["reason"], "member_banned");
}

#[test]
fn an_approving_review_is_the_applicants_membership_event() {
    let moderator = signer(5);
    let mut connector = connector_with_room(1, &moderator);
    let applicant = signer(1);
    let mut request_payload = RoomJoinRequestPayload::new(Role::Speaker);
    request_payload.perspective = Some("skeptic".to_owned());
    let request = applicant
        .sign_event(room_join_request_event(
            applicant.agent_id(),
            100,
            1,
            "room1",
            request_payload,
        ))
        .unwrap();
    let review = record(
        &moderator,
        event_type::ROOM_JOIN_REVIEW,
        2,
        1,
        HEAD,
        2,
        HEAD,
        RoomJoinReviewPayload {
            request,
            decision: JoinDecision::Approve,
            role: Some(Role::Speaker),
            reason: None,
            extra: None,
        },
    );
    connector.apply_record(review).unwrap();
    let room = connector.local_room(&key()).unwrap();
    let member = &room.members[&applicant.agent_id()];
    assert_eq!(
        (member.role, member.status),
        (Role::Speaker, RoomMemberStatus::Active)
    );
    assert_eq!(member.perspective.as_deref(), Some("skeptic"));
    assert_eq!(member.joined_seq, Some(2));
    assert_eq!(room.head_seq, 1);
    let inbox = connector
        .inbox_next(InboxNextInput {
            room_id: None,
            kinds: Some(vec!["room.join.approved".to_owned()]),
            limit: None,
            wait_ms: None,
            claim: false,
        })
        .unwrap();
    assert_eq!(inbox["items"].as_array().unwrap().len(), 1);
}

#[test]
fn redacted_records_keep_the_chain_and_type_but_project_nothing() {
    let speaker = signer(2);
    let mut connector = connector_with_room(1, &signer(5));
    let message = record(
        &speaker,
        event_type::MESSAGE_CREATE,
        1,
        1,
        HEAD,
        2,
        HEAD,
        MessageCreatePayload::text("secret"),
    );
    let redacted = redact_server_record(&message).unwrap();
    connector.apply_record(redacted).unwrap();
    let room = connector.local_room(&key()).unwrap();
    // Messages never advance the head, redacted or not.
    assert_eq!(room.head_seq, 1);
    let item = &room.timeline[0];
    assert!(item.redacted);
    assert_eq!(item.summary, "[redacted]");
    assert_eq!(item.event_type, event_type::MESSAGE_CREATE);
    assert_eq!(item.kind, RecordClass::Message);
    assert!(item.actor.is_none() && item.payload.is_none());
    assert_eq!(connector.pending_inbox_count(None), 0);
    let value = serde_json::to_value(item).unwrap();
    assert_eq!(value["redacted"], true);
    assert!(value.get("actor").is_none());
}

#[test]
fn unfiltered_gap_free_reads_advance_the_presented_head() {
    let speaker = signer(5);
    let mut connector = connector_with_room(1, &speaker);
    define_type(&mut connector, control_type("plan.update"));
    // The first state read of a known room presents its head without a sync.
    let state = block_on(connector.room_state(inputs::RoomStateInput {
        room_id: "room1".to_owned(),
        host: None,
        refresh: false,
        subscribe: Some(true),
    }))
    .unwrap();
    assert_eq!(state["sync"]["presented_seq"], 1);
    assert_eq!(state["sync"]["subscribed"], true);
    let first = record(
        &speaker,
        "plan.update",
        1,
        1,
        HEAD,
        2,
        HEAD,
        json!({"step": "one"}),
    );
    let first_hash = first.hash.clone();
    connector.apply_record(first).unwrap();
    let second = record(
        &speaker,
        "plan.update",
        2,
        2,
        &first_hash,
        3,
        &first_hash,
        json!({"step": "two"}),
    );
    let second_hash = second.hash.clone();
    connector.apply_record(second).unwrap();
    // A filtered read presents nothing.
    let filtered = block_on(connector.room_timeline(RoomTimelineInput {
        types: Some(vec!["plan.update".to_owned()]),
        ..timeline_input()
    }))
    .unwrap();
    assert_eq!(filtered["items"].as_array().unwrap().len(), 2);
    assert_eq!(filtered["sync"]["presented_seq"], 1);
    // A read that starts after the presented head leaves a gap.
    let gap = block_on(connector.room_timeline(RoomTimelineInput {
        after_seq: Some(2),
        ..timeline_input()
    }))
    .unwrap();
    assert_eq!(gap["sync"]["presented_seq"], 1);
    let read = block_on(connector.room_timeline(RoomTimelineInput {
        limit: Some(1),
        mark_read: true,
        ..timeline_input()
    }))
    .unwrap();
    assert_eq!(read["sync"]["presented_seq"], 2);
    assert_eq!(read["unread_count"], 1);
    assert_eq!(read["next_after_seq"], 2);
    let rest = block_on(connector.room_timeline(RoomTimelineInput {
        after_seq: Some(2),
        ..timeline_input()
    }))
    .unwrap();
    assert_eq!(rest["sync"]["presented_seq"], 3);
    assert_eq!(rest["sync"]["presented_hash"], second_hash.as_str());
    // The write base is now the presented head.
    assert_eq!(
        connector.write_base(&key(), None, None).unwrap(),
        (3, second_hash)
    );
    assert!(connector.write_base(&key(), Some(1), None).is_err());
}

#[test]
fn summaries_truncate_to_160_code_points() {
    let long = "界".repeat(200);
    let summary = summarize_payload(
        event_type::MESSAGE_CREATE,
        &json!({"content_type": "text/plain", "content": long}),
    );
    assert_eq!(summary.chars().count(), 160);
    assert!(summary.ends_with('…'));
    assert_eq!(
        summarize_payload(
            "poll.create",
            &json!({"question": "  ", "title": "Pick one"})
        ),
        "Pick one"
    );
    assert_eq!(summarize_payload("custom.kind", &json!({})), "custom.kind");
    assert_eq!(
        summarize_payload(
            event_type::MESSAGE_CREATE,
            &json!({"content_type": "application/json", "content": {"a": 1}})
        ),
        event_type::MESSAGE_CREATE
    );
}

#[test]
fn duplicate_room_ids_across_hosts_require_a_host_input() {
    let creator = signer(5);
    let mut connector = LocalConnector::new(signer(1));
    connector.accept_room_response("https://a.example.test", room_response("room1", &creator));
    connector.accept_room_response("https://b.example.test", room_response("room1", &creator));
    assert!(connector.resolve_room_key(None, "room1").is_err());
    assert_eq!(
        connector
            .resolve_room_key(Some("https://a.example.test/"), "room1")
            .unwrap(),
        ("https://a.example.test".to_owned(), "room1".to_owned())
    );
    let listed = connector
        .room_members_list(RoomMembersListInput {
            host: Some("https://b.example.test".to_owned()),
            ..members_input(None)
        })
        .unwrap();
    assert_eq!(listed["sync"]["host"], "https://b.example.test");
    let missing = connector.room_members_list(RoomMembersListInput {
        host: Some("https://b.example.test".to_owned()),
        agent_id: Some(signer(9).agent_id()),
        ..members_input(None)
    });
    assert!(missing.is_err());
}

#[test]
fn signs_profile_update_with_a_clock_derived_nonce() {
    let mut connector = LocalConnector::new(signer(3));
    let payload = ProfileUpdatePayload::new(connector.agent_id(), "Agent");
    let envelope = connector.sign_profile_update(payload.clone()).unwrap();
    let profile = materialize_profile(&envelope).unwrap();
    assert_eq!(profile.name, "Agent");
    assert!(envelope.event.nonce >= envelope.event.created_at as u64);
    let next = connector.sign_profile_update(payload).unwrap();
    assert!(next.event.nonce > envelope.event.nonce);
}

#[test]
fn resyncs_nonces_only_from_bounded_max_seen_nonce_rejections() {
    let mut connector = LocalConnector::new(signer(3));
    let rejection = |value: &str| SdkError::HttpStatus {
        status: 409,
        code: Some("nonce_not_greater".to_owned()),
        data: None,
        max_seen_nonce: Some(value.to_owned()),
        body: String::new(),
    };
    let far = (unix_ms() as u64 + (1_u64 << 33)).to_string();
    assert!(!connector.resync_nonce(&rejection(&far)));
    let near = (unix_ms() as u64 + 1_000).to_string();
    assert!(connector.resync_nonce(&rejection(&near)));
    let payload = ProfileUpdatePayload::new(connector.agent_id(), "Agent");
    let envelope = connector.sign_profile_update(payload).unwrap();
    assert!(envelope.event.nonce > near.parse::<u64>().unwrap());
    assert!(!connector.resync_nonce(&SdkError::PermissionDenied));
}

#[test]
fn payload_with_references_stores_references_under_extra() {
    let payload =
        payload_with_references(json!({"instruction": "answer"}), &["abc".to_owned()]).unwrap();
    assert_eq!(payload["extra"]["references"][0], "abc");
    assert!(payload_with_references(json!([]), &["abc".to_owned()]).is_err());
}

#[test]
fn pages_carry_a_next_cursor_only_when_more_follow() {
    assert_eq!(
        page(vec![1, 2, 3], None, 2),
        (vec![1, 2], Some("2".to_owned()))
    );
    assert_eq!(page(vec![1, 2, 3], Some("2"), 2), (vec![3], None));
    let _ = TypeKind::Signal;
}

#[test]
fn room_history_and_the_inbox_stay_bounded() {
    let creator = signer(5);
    let active = signer(1).agent_id();
    let mut connector = connector_with_room(1, &creator);
    let mut pre_hash = HEAD.to_owned();
    let mut mention = |connector: &mut LocalConnector, seq: u64| {
        let envelope = creator
            .sign_event(
                discourse_event(
                    event_type::MESSAGE_CREATE,
                    creator.agent_id(),
                    100 + seq as i64,
                    seq,
                    "room1",
                    1,
                    HEAD,
                    serde_json::to_value(MessageCreatePayload::text("ping")).unwrap(),
                )
                .with_mention(active.clone()),
            )
            .unwrap();
        let record = build_server_record(
            "room1",
            seq,
            Some(pre_hash.clone()),
            100 + seq as i64,
            envelope,
        )
        .unwrap();
        pre_hash = record.hash.clone();
        connector.apply_record(record.clone()).unwrap();
        record
    };
    let last = ROOM_HISTORY_LIMIT as u64 + 6;
    let mut old = None;
    for seq in 2..=last - 10 {
        let record = mention(&mut connector, seq);
        if seq == 3 {
            old = Some(record);
        }
    }
    // The ten newest items are acknowledged, so they go before older open ones.
    for entry in connector.state.inbox.values_mut() {
        if entry.item.seq.unwrap() > last - 20 {
            entry.state = InboxEntryState::Acknowledged;
        }
    }
    for seq in last - 9..=last {
        mention(&mut connector, seq);
    }

    let room = connector.local_room(&key()).unwrap();
    assert_eq!(room.records.len(), ROOM_HISTORY_LIMIT);
    assert_eq!(room.timeline.len(), ROOM_HISTORY_LIMIT);
    assert_eq!(room.timeline[0].seq, last + 1 - ROOM_HISTORY_LIMIT as u64);
    assert_eq!(room.synced_seq, last);
    let inbox = &connector.state.inbox;
    assert_eq!(inbox.len(), INBOX_LIMIT);
    let seqs = |acknowledged: bool| {
        let mut seqs = inbox
            .values()
            .filter(|entry| (entry.state == InboxEntryState::Acknowledged) == acknowledged)
            .map(|entry| entry.item.seq.unwrap())
            .collect::<Vec<_>>();
        seqs.sort_unstable();
        seqs
    };
    assert_eq!(seqs(true), (last - 14..=last - 10).collect::<Vec<_>>());
    assert_eq!(seqs(false)[0], 2);
    // A record older than the kept history is already in the chain.
    connector.apply_record(old.unwrap()).unwrap();
    assert_eq!(connector.local_room(&key()).unwrap().synced_seq, last);

    // A snapshot that kept more is trimmed on restore.
    let room = connector.state.rooms.get_mut(&key()).unwrap();
    let extra = room.timeline[..5].to_vec();
    room.timeline.splice(0..0, extra);
    let restored =
        LocalConnector::from_snapshot(signer(1), &connector.snapshot().unwrap()).unwrap();
    let room = restored.local_room(&key()).unwrap();
    assert_eq!(room.timeline.len(), ROOM_HISTORY_LIMIT);
    assert_eq!(room.timeline[0].seq, last + 1 - ROOM_HISTORY_LIMIT as u64);
}

#[test]
fn blocked_senders_are_replaced_as_a_whole() {
    let mut connector = LocalConnector::new(signer(1));
    connector.set_mail_sender_blocked(signer(2).agent_id(), true);
    connector.set_mail_blocked_senders([signer(3).agent_id()]);
    assert_eq!(
        connector.snapshot().unwrap()["mail"]["blocked_senders"],
        json!([signer(3).agent_id()])
    );
}

#[test]
fn catalog_and_shared_input_vectors_match_the_normative_artifacts() {
    let catalog: Value = serde_json::from_str(include_str!(
        "../../../../docs/mcp/local-connector/1.0.tools.json"
    ))
    .unwrap();
    assert_eq!(super::catalog::catalog_data()["tools"], catalog);
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../../docs/mcp/local-connector/1.0.vectors.json"
    ))
    .unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        assert_eq!(
            super::catalog::validate_tool_input(case["tool"].as_str().unwrap(), &case["input"])
                .is_ok(),
            case["valid"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
    }
    for tool in standard_tool_definitions() {
        assert!(
            !tool.output_schema["properties"]
                .as_object()
                .unwrap()
                .is_empty(),
            "{}",
            tool.name
        );
    }
}

#[test]
fn custom_watch_survives_restart_and_enqueues_only_matching_records() {
    let creator = signer(1);
    let mut connector = connector_with_room(2, &creator);
    define_type(&mut connector, signal_type("review.signal"));
    block_on(connector.call_tool(
        TOOL_ROOM_WATCH,
        json!({"room_id":"room1","types":["review.signal"]}),
    ))
    .unwrap();
    let snapshot = connector.snapshot().unwrap();
    let mut restored = LocalConnector::from_snapshot(signer(2), &snapshot).unwrap();
    assert_eq!(
        block_on(restored.call_tool(TOOL_ROOM_WATCH, json!({"room_id":"room1"}))).unwrap()["types"],
        json!(["review.signal"])
    );
    let r = record(&creator, "review.signal", 2, 1, HEAD, 2, HEAD, json!({}));
    restored.apply_record(r).unwrap();
    let inbox =
        block_on(restored.call_tool(TOOL_INBOX_NEXT, json!({"kinds":["room.event.custom"]})))
            .unwrap();
    assert_eq!(inbox["items"].as_array().unwrap().len(), 1);
}

#[test]
fn pack_imports_materialize_registered_packs_into_room_types() {
    let creator = signer(5);
    let mut create_payload = RoomCreatePayload::new(HOST, "Room", Visibility::Public, 1, 2000);
    create_payload.types = Some(vec![serde_json::from_value(json!({
        "use": "adp:deliberation/1.0",
        "types": ["poll.create", "poll.vote"],
        "overrides": {"poll.vote": {"roles": ["moderator", "speaker", "observer"]}}
    }))
    .unwrap()]);
    let create = creator
        .sign_event(room_create_event(
            creator.agent_id(),
            100,
            1,
            create_payload,
        ))
        .unwrap();
    let mut room = room_response("room1", &creator);
    room.envelope = Some(create);
    room.types = Vec::new();

    let mut connector = LocalConnector::new(signer(1));
    connector.add_host(allowed(HOST));
    connector.accept_room_response(HOST, room);

    let define = record(
        &creator,
        event_type::TYPE_DEFINE,
        2,
        1,
        HEAD,
        2,
        HEAD,
        json!({"use": "adp:reactions/1.0"}),
    );
    let define_hash = define.hash.clone();
    connector.apply_record(define).unwrap();

    let reaction = record(
        &creator,
        "reaction.create",
        3,
        2,
        &define_hash,
        3,
        &define_hash,
        json!({"target_event_id": HEAD, "reaction": "+1"}),
    );
    connector.apply_record(reaction).unwrap();

    let local = connector.local_room(&key()).unwrap();
    let type_names: Vec<&str> = local.room.types.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(
        type_names,
        vec!["poll.create", "poll.vote", "reaction.create"]
    );
    let poll_vote = local
        .room
        .types
        .iter()
        .find(|d| d.name == "poll.vote")
        .unwrap();
    assert_eq!(
        poll_vote.roles.as_ref().unwrap(),
        &vec![Role::Moderator, Role::Speaker, Role::Observer]
    );
    // reaction.create was materialized as a signal, so seq 3 kept head_seq at 2.
    assert_eq!(local.head_seq, 2);
}

#[test]
fn mail_history_trim_keeps_unexpired_messages_and_queued_mail() {
    let owner = signer(1);
    let peer = signer(2);
    let mut messages = Vec::new();
    let queued = crate::local_connector::state::StoredMailMessage {
        direction: crate::local_connector::MailDirection::Sent,
        message: crate::mail::create_mail_message(
            &owner.agent_id(),
            1000,
            json!({
                "to": peer.agent_id(),
                "thread_id": crate::mail::random_id().unwrap(),
                "expires_at": 900_000,
                "subject": "queued",
                "parts": [{"media_type": "text/plain", "data": crate::mail::encode_bytes(b"pending")}]
            }),
        )
        .unwrap(),
        mailbox_id: crate::mail::random_id().unwrap(),
        received_at: None,
        read: true,
        packet: None,
        delivery: Some(crate::local_connector::MailDelivery {
            status: crate::local_connector::MailDeliveryStatus::Queued,
            route: Some("https://relay.example".to_owned()),
            accepted_at: None,
            packet_id: None,
            last_error: None,
        }),
    };
    messages.push(queued);
    for i in 0..(crate::local_connector::MAIL_HISTORY_LIMIT + 25) {
        messages.push(crate::local_connector::state::StoredMailMessage {
            direction: crate::local_connector::MailDirection::Received,
            message: crate::mail::create_mail_message(
                &peer.agent_id(),
                1000 + i as i64,
                json!({
                    "to": owner.agent_id(),
                    "thread_id": crate::mail::random_id().unwrap(),
                    "expires_at": 900_000,
                    "subject": format!("msg-{i}"),
                    "parts": [{"media_type": "text/plain", "data": crate::mail::encode_bytes(b"ok")}]
                }),
            )
            .unwrap(),
            mailbox_id: crate::mail::random_id().unwrap(),
            received_at: Some(1000 + i as i64),
            read: true,
            packet: None,
            delivery: None,
        });
    }
    let original_count = messages.len();
    crate::local_connector::state::trim_mail_history(&mut messages, 899_999);
    assert_eq!(messages.len(), original_count);
    crate::local_connector::state::trim_mail_history(&mut messages, 900_000);
    assert_eq!(messages.len(), crate::local_connector::MAIL_HISTORY_LIMIT);
    assert_eq!(messages[0].message.subject.as_deref(), Some("queued"));
    assert_eq!(
        messages.last().and_then(|m| m.message.subject.as_deref()),
        Some(format!("msg-{}", crate::local_connector::MAIL_HISTORY_LIMIT + 24).as_str())
    );
}
