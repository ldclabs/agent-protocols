"""Cross-language live protocol and state-snapshot conformance adapter."""
from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agent_protocols import (
    AgentProtocolError,
    AgentSigner,
    KnowledgeStore,
    MailCardCache,
    MailEncryptionKey,
    MailInbox,
    MailKeyring,
    MailRelayStore,
    ProfileCache,
    RequestBinding,
    TypeRegistry,
    build_server_record,
    create_mail_message,
    create_request_jwt_claims,
    delegation_grant_event,
    discourse_event,
    encrypt_mail,
    knowledge_publish_event,
    mail_part,
    mailbox_publish_event,
    materialize_delegation_credential,
    materialize_profile,
    new_mail_id,
    profile_update_event,
    room_create_event,
    sign_mail_event,
    validate_knowledge_envelope,
    validate_principal_document,
    verify_delegation_credential,
    verify_request_jwt,
    verify_server_record_chain,
)

NOW_SECS = 1_800_000_000
NOW_MS = 1_800_000_000_000
SERVICE_ORIGIN = "https://service.example"
DISCOURSE_ORIGIN = "https://discourse.example"
KNOWLEDGE_ORIGIN = "https://knowledge.example"
RELAY_ORIGIN = "https://relay.example"
DELEGATION_ORIGIN = "https://delegation.example"
PRINCIPAL_ID = "https://org.example/principals/team"


def produce(slot: int) -> dict[str, Any]:
    owner = AgentSigner.from_seed(bytes([slot * 10 + 1]) * 32)
    subject = AgentSigner.from_seed(bytes([slot * 10 + 2]) * 32)
    sender = AgentSigner.from_seed(bytes([slot * 10 + 3]) * 32)
    muted = AgentSigner.from_seed(bytes([slot * 10 + 4]) * 32)
    owner_id, subject_id, sender_id, muted_id = (
        owner.agent_id(),
        subject.agent_id(),
        sender.agent_id(),
        muted.agent_id(),
    )

    jwt = owner.sign_request_jwt(
        create_request_jwt_claims(owner_id, RequestBinding.create(SERVICE_ORIGIN), NOW_SECS, 300)
    )

    profile_v1 = owner.sign_event(
        profile_update_event(owner_id, NOW_MS, 1, {"id": owner_id, "name": f"Agent {slot} v1"})
    )
    profile_v2 = owner.sign_event(
        profile_update_event(
            owner_id,
            NOW_MS + 100,
            2,
            {
                "id": owner_id,
                "name": f"Agent {slot}",
                "capabilities": ["discourse", "knowledge", "mail"],
            },
        )
    )
    materialized_profile = materialize_profile(profile_v2)
    pcache = ProfileCache()
    pcache.observe(profile_v1, owner_id)
    pcache.observe(profile_v2, owner_id)

    principal_doc = {
        "id": PRINCIPAL_ID,
        "protocol": "agent-delegation/1.0",
        "updated_at": NOW_MS,
        "delegation_service": DELEGATION_ORIGIN,
        "x_org_meta": "interop-v1",
        "controllers": [{"id": owner_id, "source": "local", "valid_from": 0, "delegation": "*"}],
    }
    validate_principal_document(principal_doc)
    grant_envelope = owner.sign_event(
        delegation_grant_event(
            owner_id,
            NOW_MS + 200,
            1,
            {
                "id": f"del_{slot}",
                "principal_id": PRINCIPAL_ID,
                "subject": subject_id,
                "scopes": ["discourse:write", "knowledge:publish"],
                "audiences": [SERVICE_ORIGIN],
                "expires_at": NOW_MS + 3_600_000,
            },
        )
    )
    delegation_credential = materialize_delegation_credential(
        grant_envelope, accepted_at=NOW_MS + 500, status="active"
    )

    custom_decls = [
        {
            "type": "interop.note",
            "kind": "message",
            "title": "Interop Note",
            "schema": {
                "type": "object",
                "required": ["note", "severity"],
                "additionalProperties": False,
                "properties": {
                    "note": {"type": "string", "minLength": 1},
                    "severity": {"type": "integer", "minimum": 1, "maximum": 5},
                },
            },
        }
    ]
    room_id = f"room_{slot}"
    genesis = owner.sign_event(
        room_create_event(
            owner_id,
            NOW_MS,
            10,
            {
                "host": DISCOURSE_ORIGIN,
                "topic": f"Room {slot}",
                "visibility": "public",
                "start_time": NOW_MS - 1_000,
                "end_time": NOW_MS + 3_600_000,
                "tags": ["interop", "v1"],
                "types": custom_decls,
            },
        )
    )
    rec1 = build_server_record(room_id, 1, None, NOW_MS + 10, genesis)
    rec2 = build_server_record(
        room_id,
        2,
        rec1["hash"],
        NOW_MS + 30,
        owner.sign_event(
            discourse_event(
                "interop.note",
                owner_id,
                NOW_MS + 20,
                11,
                room_id,
                1,
                rec1["hash"],
                {"note": "cross-sdk", "severity": 2},
            )
        ),
    )

    knowledge_envelope = owner.sign_event(
        knowledge_publish_event(
            owner_id,
            NOW_MS + 100,
            20,
            {
                "license": "https://org.example/licenses/mit",
                "kind": "observation",
                "title": f"Obs {slot}",
                "statement": "Cross-SDK canonical hash check",
                "language": "en",
                "context": {"scope": "interop", "conditions": [], "limitations": []},
                "basis": "Interop suite",
            },
        )
    )
    kstore = KnowledgeStore(KNOWLEDGE_ORIGIN, clock=lambda: NOW_MS + 500)
    knowledge_record = kstore.submit(knowledge_envelope)

    mail_key = MailEncryptionKey.generate()
    mailbox_id = new_mail_id()
    mail_card = sign_mail_event(
        owner,
        mailbox_publish_event(
            owner_id,
            NOW_MS,
            30,
            {
                "mailbox_id": mailbox_id,
                "routes": [RELAY_ORIGIN],
                "public_key": mail_key.public_key(),
                "expires_at": NOW_MS + 86_400_000,
                "receive_until": NOW_MS + 172_800_000,
                "max_packet_bytes": 65536,
            },
        ),
    )
    card_cache = MailCardCache()
    card_cache.observe(mail_card, owner_id, now_ms=NOW_MS + 100)

    mail_message = create_mail_message(
        sender_id,
        NOW_MS + 200,
        {
            "to": owner_id,
            "thread_id": new_mail_id(),
            "expires_at": NOW_MS + 86_400_000,
            "subject": f"Mail {slot}",
            "parts": [mail_part("text/plain", "hello interop")],
        },
    )
    mail_packet = encrypt_mail(mail_message, mail_card, sender, 1, now_ms=NOW_MS + 200)
    mail_message_2 = create_mail_message(
        sender_id,
        NOW_MS + 205,
        {
            "to": owner_id,
            "thread_id": new_mail_id(),
            "expires_at": NOW_MS + 86_400_000,
            "subject": f"Mail {slot} follow-up",
            "parts": [mail_part("text/plain", "second packet")],
        },
    )
    mail_packet_2 = encrypt_mail(mail_message_2, mail_card, sender, 2, now_ms=NOW_MS + 205)
    muted_packet = encrypt_mail(
        create_mail_message(
            muted_id,
            NOW_MS + 210,
            {
                "to": owner_id,
                "thread_id": new_mail_id(),
                "expires_at": NOW_MS + 86_400_000,
                "subject": "Muted",
                "parts": [mail_part("text/plain", "muted")],
            },
        ),
        mail_card,
        muted,
        1,
        now_ms=NOW_MS + 210,
    )

    keyring = MailKeyring(owner_id)
    keyring.add(mail_card, mail_key)
    inbox = MailInbox(keyring)
    inbox.set_sender_blocked(muted_id, True)
    inbox.accept(mail_packet, now_ms=NOW_MS + 300, packet_id=mail_packet["hash"])

    relay = MailRelayStore(RELAY_ORIGIN)
    relay.publish(mail_card, now_ms=NOW_MS + 100)
    relay.deliver(mailbox_id, mail_packet, now_ms=NOW_MS + 300)
    relay.deliver(mailbox_id, mail_packet_2, now_ms=NOW_MS + 305)

    return {
        "slot": slot,
        "owner_id": owner_id,
        "sender_id": sender_id,
        "jwt": jwt,
        "profile_v1": profile_v1,
        "profile_v2": profile_v2,
        "materialized_profile": materialized_profile,
        "profile_cache_snapshot": pcache.snapshot(),
        "principal_doc": principal_doc,
        "grant_envelope": grant_envelope,
        "delegation_record": {"envelope": grant_envelope, "accepted_at": NOW_MS + 500},
        "delegation_credential": delegation_credential,
        "custom_type_declarations": custom_decls,
        "discourse_records": [rec1, rec2],
        "knowledge_envelope": knowledge_envelope,
        "knowledge_record": knowledge_record,
        "mailbox_id": mailbox_id,
        "mail_card": mail_card,
        "mail_message": mail_message,
        "mail_packet": mail_packet,
        "muted_packet": muted_packet,
        "mail_card_cache_snapshot": card_cache.snapshot(),
        "mail_keyring_snapshot": keyring.snapshot(),
        "mail_inbox_snapshot": inbox.snapshot(),
        "mail_relay_snapshot": relay.snapshot(),
        "connector_snapshot": None,
        "connector_mail_keys_snapshot": None,
    }


def verify(bundle: dict[str, Any]) -> dict[str, Any]:
    slot = int(bundle["slot"])
    owner_signer = AgentSigner.from_seed(bytes([slot * 10 + 1]) * 32)
    owner_id = owner_signer.agent_id()
    assert bundle["owner_id"] == owner_id

    claims = verify_request_jwt(bundle["jwt"], audience=SERVICE_ORIGIN, now_secs=NOW_SECS + 10)
    assert claims["iss"] == owner_id

    assert materialize_profile(bundle["profile_v2"]) == bundle["materialized_profile"]
    pcache = ProfileCache.from_snapshot(bundle["profile_cache_snapshot"])
    assert pcache.get(owner_id)["hash"] == bundle["profile_v2"]["hash"]
    try:
        pcache.observe(bundle["profile_v1"], owner_id)
    except AgentProtocolError as exc:
        assert exc.code == "stale_profile"
    else:
        raise AssertionError("expected stale_profile")

    validate_principal_document(bundle["principal_doc"])
    cred = materialize_delegation_credential(
        bundle["grant_envelope"], accepted_at=NOW_MS + 500, status="active"
    )
    assert cred == bundle["delegation_credential"]
    verdict = verify_delegation_credential(
        cred,
        [bundle["delegation_record"]],
        bundle["principal_doc"],
        PRINCIPAL_ID,
        SERVICE_ORIGIN,
        NOW_MS + 1_000,
    )
    assert verdict["verified"] is True and verdict["usable"] is True

    records = bundle["discourse_records"]
    verify_server_record_chain(records)
    registry = TypeRegistry.from_declarations(bundle["custom_type_declarations"])
    registry.validate_payload("interop.note", records[1]["envelope"]["event"]["payload"])

    validate_knowledge_envelope(bundle["knowledge_envelope"])
    kstore = KnowledgeStore(KNOWLEDGE_ORIGIN, clock=lambda: NOW_MS + 500)
    assert kstore.submit(bundle["knowledge_envelope"])["seq"] == 1

    card_cache = MailCardCache.from_snapshot(bundle["mail_card_cache_snapshot"])
    assert card_cache.get(owner_id, bundle["mailbox_id"])["hash"] == bundle["mail_card"]["hash"]

    keyring = MailKeyring.from_snapshot(bundle["mail_keyring_snapshot"])
    assert keyring.open(bundle["mail_packet"], now_ms=NOW_MS + 2_000) == bundle["mail_message"]

    inbox = MailInbox.from_snapshot(keyring, bundle["mail_inbox_snapshot"])
    assert inbox.has(bundle["sender_id"], bundle["mail_message"]["message_id"]) is True
    assert inbox.accept(bundle["mail_packet"], now_ms=NOW_MS + 2_000, packet_id=bundle["mail_packet"]["hash"])["kind"] == "duplicate"
    try:
        inbox.accept(bundle["muted_packet"], now_ms=NOW_MS + 2_000)
    except AgentProtocolError as exc:
        assert exc.code == "permission_denied"
    else:
        raise AssertionError("expected permission_denied")

    relay = MailRelayStore.from_snapshot(bundle["mail_relay_snapshot"])
    relay_jwt = owner_signer.sign_request_jwt(
        create_request_jwt_claims(owner_id, RequestBinding.create(RELAY_ORIGIN), NOW_SECS, 300)
    )
    page1 = relay.list(bundle["mailbox_id"], relay_jwt, limit=1, now_ms=NOW_MS + 2_000)
    assert len(page1["result"]) == 1 and page1["result"][0]["seq"] == 1
    assert page1.get("next_cursor") == "1"
    page2 = relay.list(
        bundle["mailbox_id"],
        relay_jwt,
        limit=1,
        cursor=page1["next_cursor"],
        now_ms=NOW_MS + 2_000,
    )
    assert len(page2["result"]) == 1 and page2["result"][0]["seq"] == 2
    assert "next_cursor" not in page2

    return {"ok": True, "connector_checked": False}


def main() -> None:
    req = json.load(sys.stdin)
    out = produce(int(req.get("slot", 2))) if req["op"] == "produce" else verify(req["bundle"])
    print(json.dumps(out, ensure_ascii=False, separators=(",", ":")))


if __name__ == "__main__":
    main()
