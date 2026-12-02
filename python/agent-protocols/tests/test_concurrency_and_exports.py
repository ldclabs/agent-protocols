from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import threading

import agent_protocols
from agent_protocols import (
    AgentSigner,
    ClientNonceManager,
    KnowledgeStore,
    MailCardCache,
    MailEncryptionKey,
    MailInbox,
    MailKeyring,
    MailRelayStore,
    MemoryNonceStore,
    ProfileCache,
    TypeRegistry,
    create_mail_message,
    encrypt_mail,
    knowledge_publish_event,
    mail_part,
    mailbox_publish_event,
    new_mail_id,
    profile_update_event,
    sign_mail_event,
)
from agent_protocols.discourse import _compile_schema


def test_pep561_py_typed_marker_and_top_level_exports():
    pkg_dir = Path(agent_protocols.__file__).resolve().parent
    assert (pkg_dir / "py.typed").is_file()
    manifest = Path(__file__).resolve().parents[1] / "pyproject.toml"
    assert f'version = "{agent_protocols.__version__}"' in manifest.read_text().splitlines()
    for symbol in agent_protocols.__all__:
        assert hasattr(agent_protocols, symbol), f"missing exported symbol: {symbol}"
    for required in (
        "TypeRegistry",
        "ProfileClient",
        "DiscourseClient",
        "DelegationClient",
        "KnowledgeClient",
        "MailClient",
        "validate_list_response",
        "is_public_ip_address",
        "validate_public_https_url",
        "public_network_policy",
    ):
        assert required in agent_protocols.__all__


def test_schema_validator_cache_reuses_compiled_instance():
    schema_a = {
        "type": "object",
        "required": ["summary"],
        "additionalProperties": False,
        "properties": {"summary": {"type": "string", "minLength": 1}},
    }
    schema_b = {
        "properties": {"summary": {"minLength": 1, "type": "string"}},
        "additionalProperties": False,
        "required": ["summary"],
        "type": "object",
    }
    assert _compile_schema(schema_a) is _compile_schema(schema_b)

    definition = {"type": "report.note", "kind": "message", "title": "Report", "schema": schema_a}
    registry = TypeRegistry.from_declarations([definition])
    schema_a["required"].clear()
    registry.get("report.note")["schema"]["required"].clear()
    registry.definitions()[0]["schema"]["required"].clear()
    assert registry.get("report.note")["schema"]["required"] == ["summary"]


def test_multithreaded_nonce_profile_registry_knowledge_and_mail_safety():
    signer = AgentSigner.from_seed(bytes([21]) * 32)
    actor = signer.agent_id()
    nonce_mgr = ClientNonceManager(1)
    nonce_store = MemoryNonceStore()
    profile_cache = ProfileCache()
    registry = TypeRegistry()
    registry.define(
        {
            "type": "bench.item",
            "kind": "message",
            "title": "Bench Item",
            "schema": {
                "type": "object",
                "required": ["n"],
                "additionalProperties": False,
                "properties": {"n": {"type": "integer", "minimum": 0}},
            },
        }
    )
    knowledge = KnowledgeStore("https://knowledge.example.com", clock=lambda: 1_800_000_000_000)

    barrier = threading.Barrier(8)

    def worker(tid: int) -> list[int]:
        barrier.wait()
        allocated: list[int] = []
        for step in range(25):
            n = nonce_mgr.next_nonce()
            allocated.append(n)
            registry.validate_payload("bench.item", {"n": tid * 100 + step})
            ev = knowledge_publish_event(
                actor,
                1_800_000_000_000,
                10_000 + tid * 100 + step,
                {
                    "license": "https://example.com/license",
                    "kind": "observation",
                    "title": f"Item {tid}-{step}",
                    "statement": f"Thread {tid} step {step}",
                    "language": "en",
                    "context": {"scope": "concurrency", "conditions": [], "limitations": []},
                    "basis": "parallel stress test",
                },
            )
            knowledge.submit(signer.sign_event(ev))
        return allocated

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(worker, range(8)))

    flat = [n for sub in results for n in sub]
    assert len(flat) == 200
    assert sorted(flat) == list(range(1, 201))
    assert nonce_mgr.peek() == 201
    assert len(knowledge.query({"limit": 500})["result"]) == 200

    for n in sorted(flat):
        nonce_store.check_and_update(actor, n, 1_000, 60_000)
    assert nonce_store.max_nonce(actor, 1_000) == 200

    envelopes = [
        signer.sign_event(profile_update_event(actor, 1_000 + idx, idx, {"id": actor, "name": f"Agent {idx}"}))
        for idx in range(1, 17)
    ]
    for env in envelopes:
        profile_cache.observe(env, actor)
    restored = ProfileCache.from_snapshot(profile_cache.snapshot())
    assert restored.get(actor)["event"]["nonce"] == 16

    enc_key = MailEncryptionKey.generate()
    mailbox_id = new_mail_id()
    card = sign_mail_event(
        signer,
        mailbox_publish_event(
            actor,
            1_800_000_000_000,
            1,
            {
                "mailbox_id": mailbox_id,
                "routes": ["https://relay.example"],
                "public_key": enc_key.public_key(),
                "expires_at": 1_800_086_400_000,
                "receive_until": 1_800_172_800_000,
                "max_packet_bytes": 65536,
            },
        ),
    )
    keyring = MailKeyring(actor)
    keyring.add(card, enc_key)
    relay = MailRelayStore("https://relay.example")
    relay.publish(card, now_ms=1_800_000_000_000)
    card_cache = MailCardCache()
    card_cache.observe(card, actor, now_ms=1_800_000_000_000)
    inbox = MailInbox(keyring)

    senders = [AgentSigner.from_seed(bytes([30 + i]) * 32) for i in range(8)]

    def mail_worker(i: int) -> str:
        s = senders[i]
        msg = create_mail_message(
            s.agent_id(),
            1_800_000_001_000 + i,
            {
                "to": actor,
                "thread_id": new_mail_id(),
                "expires_at": 1_800_086_400_000,
                "subject": f"msg-{i}",
                "parts": [mail_part("text/plain", f"hello-{i}")],
            },
        )
        pkt = encrypt_mail(msg, card, s, 1, now_ms=1_800_000_001_000 + i)
        res = relay.deliver(mailbox_id, pkt, now_ms=1_800_000_001_000 + i)
        inbox.accept(pkt, now_ms=1_800_000_001_000 + i, packet_id=res["packet_id"])
        return res["packet_id"]

    with ThreadPoolExecutor(max_workers=8) as pool:
        packet_ids = list(pool.map(mail_worker, range(8)))
    assert len(set(packet_ids)) == 8
    assert len(inbox.snapshot()["accepted"]) == 8
