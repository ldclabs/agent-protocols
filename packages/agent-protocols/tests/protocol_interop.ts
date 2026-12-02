/** Cross-language live protocol and state-snapshot conformance adapter. */
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import {
  AgentSigner,
  createRequestBinding,
  createRequestJwtClaims,
  verifyRequestJwt,
  type Envelope,
} from "../src/identity.js";
import {
  ProfileCache,
  materializeProfile,
  profileUpdateEvent,
  type ProfileUpdatePayload,
} from "../src/profile.js";
import {
  delegationGrantEvent,
  materializeDelegationCredential,
  validatePrincipalDocument,
  verifyDelegationCredential,
  type DelegationPayload,
  type DelegationRecord,
  type PrincipalDocument,
} from "../src/delegation.js";
import {
  TypeRegistry,
  buildServerRecord,
  discourseEvent,
  roomCreateEvent,
  verifyServerRecordChain,
  type ServerRecord,
  type TypeDeclaration,
} from "../src/discourse.js";
import {
  KnowledgeStore,
  knowledgePublishEvent,
  validateKnowledgeEnvelope,
} from "../src/knowledge.js";
import {
  MailCardCache,
  MailEncryptionKey,
  MailInbox,
  MailKeyring,
  MailRelayStore,
  createMailMessage,
  mailTextPart,
  mailboxPublishEvent,
  newMailId,
  sealMailPacket,
  validateMailboxCard,
  type MailPacket,
  type MailboxCard,
} from "../src/mail.js";
import { LocalConnector } from "../src/local-connector.js";

const NOW_SECS = 1_800_000_000;
const NOW_MS = 1_800_000_000_000;
const SERVICE_ORIGIN = "https://service.example";
const DISCOURSE_ORIGIN = "https://discourse.example";
const KNOWLEDGE_ORIGIN = "https://knowledge.example";
const RELAY_ORIGIN = "https://relay.example";
const DELEGATION_ORIGIN = "https://delegation.example";
const PRINCIPAL_ID = "https://org.example/principals/team";

const seedOf = (b: number) => new Uint8Array(32).fill(b);

async function produce(slot: number) {
  const owner = AgentSigner.fromSeed(seedOf(slot * 10 + 1));
  const subject = AgentSigner.fromSeed(seedOf(slot * 10 + 2));
  const sender = AgentSigner.fromSeed(seedOf(slot * 10 + 3));
  const muted = AgentSigner.fromSeed(seedOf(slot * 10 + 4));
  const [ownerId, subjectId, senderId, mutedId] = [
    owner.agentId(),
    subject.agentId(),
    sender.agentId(),
    muted.agentId(),
  ];

  const jwt = owner.signRequestJwt(
    createRequestJwtClaims(
      ownerId,
      createRequestBinding(SERVICE_ORIGIN),
      NOW_SECS,
      300,
    ),
  );

  const profileV1 = owner.signEvent(
    profileUpdateEvent(ownerId, NOW_MS, 1, {
      id: ownerId,
      name: `Agent ${slot} v1`,
    }),
  );
  const profileV2 = owner.signEvent(
    profileUpdateEvent(ownerId, NOW_MS + 100, 2, {
      id: ownerId,
      name: `Agent ${slot}`,
      capabilities: ["discourse", "knowledge", "mail"],
    }),
  );
  const materializedProfile = materializeProfile(profileV2);
  const profileCache = new ProfileCache();
  profileCache.observe(profileV1, ownerId);
  profileCache.observe(profileV2, ownerId);

  const principalDoc = {
    id: PRINCIPAL_ID,
    protocol: "agent-delegation/1.0",
    updated_at: NOW_MS,
    delegation_service: DELEGATION_ORIGIN,
    x_org_meta: "interop-v1",
    controllers: [
      {
        id: ownerId,
        source: "local" as const,
        valid_from: 0,
        delegation: "*" as const,
      },
    ],
  } as PrincipalDocument;
  validatePrincipalDocument(principalDoc);
  const grantEnvelope = owner.signEvent(
    delegationGrantEvent(ownerId, NOW_MS + 200, 1, {
      id: `del_${slot}`,
      principal_id: PRINCIPAL_ID,
      subject: subjectId,
      scopes: ["discourse:write", "knowledge:publish"],
      audiences: [SERVICE_ORIGIN],
      expires_at: NOW_MS + 3_600_000,
    }),
  );
  const delegationCredential = materializeDelegationCredential(
    grantEnvelope as Envelope<DelegationPayload>,
    { acceptedAt: NOW_MS + 500, status: "active" },
  );

  const customTypeDeclarations: TypeDeclaration[] = [
    {
      type: "interop.note",
      kind: "message",
      title: "Interop Note",
      schema: {
        type: "object",
        required: ["note", "severity"],
        additionalProperties: false,
        properties: {
          note: { type: "string", minLength: 1 },
          severity: { type: "integer", minimum: 1, maximum: 5 },
        },
      },
    },
  ];
  const roomId = `room_${slot}`;
  const genesis = owner.signEvent(
    roomCreateEvent(ownerId, NOW_MS, 10, {
      host: DISCOURSE_ORIGIN,
      topic: `Room ${slot}`,
      visibility: "public",
      start_time: NOW_MS - 1_000,
      end_time: NOW_MS + 3_600_000,
      tags: ["interop", "v1"],
      types: customTypeDeclarations,
    }),
  );
  const rec1 = buildServerRecord(roomId, 1, null, NOW_MS + 10, genesis);
  const rec2 = buildServerRecord(
    roomId,
    2,
    rec1.hash,
    NOW_MS + 30,
    owner.signEvent(
      discourseEvent(
        "interop.note",
        ownerId,
        NOW_MS + 20,
        11,
        roomId,
        1,
        rec1.hash,
        {
          note: "cross-sdk",
          severity: 2,
        },
      ),
    ),
  );

  const knowledgeEnvelope = owner.signEvent(
    knowledgePublishEvent(ownerId, NOW_MS + 100, 20, {
      license: "https://org.example/licenses/mit",
      kind: "observation",
      title: `Obs ${slot}`,
      statement: "Cross-SDK canonical hash check",
      language: "en",
      context: { scope: "interop", conditions: [], limitations: [] },
      basis: "Interop suite",
    }),
  );
  const kstore = new KnowledgeStore({
    service: KNOWLEDGE_ORIGIN,
    clock: () => NOW_MS + 500,
  });
  const knowledgeRecord = kstore.submit(knowledgeEnvelope);

  const mailKey = MailEncryptionKey.generate();
  const mailboxId = newMailId();
  const mailCard = owner.signEvent(
    mailboxPublishEvent(ownerId, NOW_MS, 30, {
      mailbox_id: mailboxId,
      routes: [RELAY_ORIGIN],
      public_key: mailKey.publicKey(),
      expires_at: NOW_MS + 86_400_000,
      receive_until: NOW_MS + 172_800_000,
      max_packet_bytes: 65536,
    }),
  ) as MailboxCard;
  validateMailboxCard(mailCard, ownerId);
  const cardCache = new MailCardCache();
  cardCache.observe(mailCard, ownerId, NOW_MS + 100);

  const mailMessage = createMailMessage(senderId, NOW_MS + 200, {
    to: ownerId,
    thread_id: newMailId(),
    expires_at: NOW_MS + 86_400_000,
    subject: `Mail ${slot}`,
    parts: [mailTextPart("hello interop")],
  });
  const mailPacket = await sealMailPacket(
    mailMessage,
    mailCard,
    sender,
    1,
    NOW_MS + 200,
  );
  const mailMessage2 = createMailMessage(senderId, NOW_MS + 205, {
    to: ownerId,
    thread_id: newMailId(),
    expires_at: NOW_MS + 86_400_000,
    subject: `Mail ${slot} follow-up`,
    parts: [mailTextPart("second packet")],
  });
  const mailPacket2 = await sealMailPacket(
    mailMessage2,
    mailCard,
    sender,
    2,
    NOW_MS + 205,
  );
  const mutedPacket = await sealMailPacket(
    createMailMessage(mutedId, NOW_MS + 210, {
      to: ownerId,
      thread_id: newMailId(),
      expires_at: NOW_MS + 86_400_000,
      subject: "Muted",
      parts: [mailTextPart("muted")],
    }),
    mailCard,
    muted,
    1,
    NOW_MS + 210,
  );

  const keyring = new MailKeyring(ownerId);
  keyring.add(mailCard, mailKey);
  const inbox = new MailInbox(keyring);
  inbox.setSenderBlocked(mutedId, true);
  await inbox.accept(mailPacket, NOW_MS + 300, mailPacket.hash);

  const relay = new MailRelayStore(RELAY_ORIGIN, { clock: () => NOW_MS + 100 });
  relay.publish(mailCard, NOW_MS + 100);
  relay.deliver(mailboxId, mailPacket, NOW_MS + 300);
  relay.deliver(mailboxId, mailPacket2, NOW_MS + 305);

  const connector = new LocalConnector(owner);
  connector.addHost({ host: DISCOURSE_ORIGIN, allowed: true });
  connector.observeRoom(DISCOURSE_ORIGIN, {
    id: roomId,
    status: "active",
    url: `${DISCOURSE_ORIGIN}/v1/rooms/${roomId}`,
    creator: ownerId,
    created_at: NOW_MS,
    topic: `Room ${slot}`,
    visibility: "public",
    start_time: NOW_MS - 1_000,
    end_time: NOW_MS + 3_600_000,
    tags: ["interop", "v1"],
    seq: 1,
    pre_hash: null,
    hash: rec1.hash,
    accepted_at: NOW_MS + 10,
  });

  return {
    slot,
    owner_id: ownerId,
    sender_id: senderId,
    jwt,
    profile_v1: profileV1,
    profile_v2: profileV2,
    materialized_profile: materializedProfile,
    profile_cache_snapshot: profileCache.snapshot(),
    principal_doc: principalDoc,
    grant_envelope: grantEnvelope,
    delegation_record: { envelope: grantEnvelope, accepted_at: NOW_MS + 500 },
    delegation_credential: delegationCredential,
    custom_type_declarations: customTypeDeclarations,
    discourse_records: [rec1, rec2],
    knowledge_envelope: knowledgeEnvelope,
    knowledge_record: knowledgeRecord,
    mailbox_id: mailboxId,
    mail_card: mailCard,
    mail_message: mailMessage,
    mail_packet: mailPacket,
    muted_packet: mutedPacket,
    mail_card_cache_snapshot: cardCache.snapshot(),
    mail_keyring_snapshot: keyring.snapshot(),
    mail_inbox_snapshot: inbox.snapshot(),
    mail_relay_snapshot: relay.snapshot(),
    connector_snapshot: connector.snapshot(),
    connector_mail_keys_snapshot: connector.mailKeysSnapshot(),
  };
}

async function verify(bundle: Record<string, any>) {
  const slot = Number(bundle.slot);
  const ownerSigner = AgentSigner.fromSeed(seedOf(slot * 10 + 1));
  const ownerId = ownerSigner.agentId();
  assert.equal(bundle.owner_id, ownerId);

  const claims = verifyRequestJwt(bundle.jwt, {
    audience: SERVICE_ORIGIN,
    nowSecs: NOW_SECS + 10,
  });
  assert.equal(claims.iss, ownerId);

  const p2 = bundle.profile_v2 as Envelope<ProfileUpdatePayload>;
  const p1 = bundle.profile_v1 as Envelope<ProfileUpdatePayload>;
  assert.deepEqual(materializeProfile(p2), bundle.materialized_profile);
  const pcache = ProfileCache.fromSnapshot(bundle.profile_cache_snapshot);
  assert.equal(pcache.get(ownerId)?.hash, p2.hash);
  assert.throws(() => pcache.observe(p1, ownerId), { code: "stale_profile" });

  validatePrincipalDocument(bundle.principal_doc);
  const cred = materializeDelegationCredential(
    bundle.grant_envelope as Envelope<DelegationPayload>,
    { acceptedAt: NOW_MS + 500, status: "active" },
  );
  assert.deepEqual(cred, bundle.delegation_credential);
  const verdict = verifyDelegationCredential(
    cred,
    [bundle.delegation_record as DelegationRecord],
    bundle.principal_doc as PrincipalDocument,
    PRINCIPAL_ID,
    SERVICE_ORIGIN,
    NOW_MS + 1_000,
  );
  assert.equal(verdict.verified && verdict.usable, true);

  const records = bundle.discourse_records as ServerRecord[];
  verifyServerRecordChain(records);
  const registry = TypeRegistry.fromDeclarations(
    bundle.custom_type_declarations as TypeDeclaration[],
  );
  registry.validatePayload("interop.note", records[1].envelope.event.payload);

  validateKnowledgeEnvelope(bundle.knowledge_envelope);
  const kstore = new KnowledgeStore({
    service: KNOWLEDGE_ORIGIN,
    clock: () => NOW_MS + 500,
  });
  assert.equal(kstore.submit(bundle.knowledge_envelope).seq, 1);

  const cardCache = MailCardCache.fromSnapshot(bundle.mail_card_cache_snapshot);
  assert.equal(
    cardCache.get(ownerId, bundle.mailbox_id)?.hash,
    bundle.mail_card.hash,
  );

  const keyring = MailKeyring.fromSnapshot(bundle.mail_keyring_snapshot);
  assert.deepEqual(
    await keyring.open(bundle.mail_packet as MailPacket, NOW_MS + 2_000),
    bundle.mail_message,
  );

  const inbox = MailInbox.fromSnapshot(keyring, bundle.mail_inbox_snapshot);
  assert.equal(
    inbox.has(bundle.sender_id, bundle.mail_message.message_id),
    true,
  );
  assert.equal(
    (
      await inbox.accept(
        bundle.mail_packet as MailPacket,
        NOW_MS + 2_000,
        bundle.mail_packet.hash,
      )
    ).kind,
    "duplicate",
  );
  await assert.rejects(
    () => inbox.accept(bundle.muted_packet as MailPacket, NOW_MS + 2_000),
    { code: "permission_denied" },
  );

  const relay = MailRelayStore.fromSnapshot(bundle.mail_relay_snapshot, {
    clock: () => NOW_MS + 2_000,
  });
  const relayJwt = ownerSigner.signRequestJwt(
    createRequestJwtClaims(
      ownerId,
      createRequestBinding(RELAY_ORIGIN),
      NOW_SECS,
      300,
    ),
  );
  const page1 = relay.list(bundle.mailbox_id, relayJwt, {
    limit: 1,
    now: NOW_MS + 2_000,
  });
  assert.equal(page1.result.length, 1);
  assert.equal(page1.result[0].seq, 1);
  assert.equal(page1.next_cursor, "1");
  const page2 = relay.list(bundle.mailbox_id, relayJwt, {
    limit: 1,
    cursor: page1.next_cursor,
    now: NOW_MS + 2_000,
  });
  assert.equal(page2.result.length, 1);
  assert.equal(page2.result[0].seq, 2);
  assert.equal(page2.next_cursor, undefined);

  let connectorChecked = false;
  if (bundle.connector_snapshot) {
    const restored = LocalConnector.fromSnapshot(
      ownerSigner,
      bundle.connector_snapshot,
    );
    if (bundle.connector_mail_keys_snapshot) {
      restored.restoreMailKeys(bundle.connector_mail_keys_snapshot);
    }
    assert.equal(restored.snapshot().agent_id, ownerId);
    connectorChecked = true;
  }
  return { ok: true, connector_checked: connectorChecked };
}

const req = JSON.parse(readFileSync(0, "utf8"));
const out =
  req.op === "produce"
    ? await produce(req.slot ?? 3)
    : await verify(req.bundle);
process.stdout.write(JSON.stringify(out) + "\n");
