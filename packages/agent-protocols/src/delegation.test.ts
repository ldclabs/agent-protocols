import assert from "node:assert/strict";
import test from "node:test";

import { AgentSigner, createEvent } from "./identity.js";
import {
  DELEGATION_GRANT,
  DELEGATION_PROTOCOL,
  DELEGATION_REVOKE,
  DelegationGrantPayload,
  delegationGrantEvent,
  delegationRevokeEvent,
  isPrincipalAlias,
  materializeDelegationCredential,
  validateDelegationEnvelope,
  validateDelegationGrantPayload,
  validateDelegationQueryRequest,
  validatePrincipalDocument,
  validatePrincipalResolution,
} from "./delegation.js";

test("validates and materializes delegation grant events", () => {
  const controller = AgentSigner.fromSeed(new Uint8Array(32).fill(31));
  const subject = AgentSigner.fromSeed(new Uint8Array(32).fill(32));
  const payload: DelegationGrantPayload = {
    id: "del_01J8ZM7A3G2T9B4Q6X8R0N1P2Q",
    principal_id: "https://api.al.ink/d9c6a99cne5g00a6scn0",
    subject: subject.agentId(),
    relationship: "primary_delegate",
    scopes: ["inbox.screen", "meeting.propose"],
    audiences: ["https://dmsg.net"],
    constraints: { requires_human_approval: ["meeting.accept"] },
    not_before: 1_779_753_600_000,
    expires_at: 1_790_000_000_000,
  };
  const envelope = controller.signEvent(
    delegationGrantEvent(controller.agentId(), 1_779_753_600_000, 1, payload),
  );

  assert.doesNotThrow(() => validateDelegationEnvelope(envelope));
  const credential = materializeDelegationCredential(envelope, { acceptedAt: 1_779_753_600_000 });

  assert.equal(credential.protocol, DELEGATION_PROTOCOL);
  assert.equal(credential.principal_id, payload.principal_id);
  assert.equal(credential.controller, controller.agentId());
  assert.equal(credential.subject, subject.agentId());
  assert.equal(credential.status, "active");
  assert.equal(credential.event_id, envelope.hash);
});

test("validates revocation events and rejects invalid payloads", () => {
  const controller = AgentSigner.fromSeed(new Uint8Array(32).fill(33));
  const envelope = controller.signEvent(
    delegationRevokeEvent(controller.agentId(), 1_779_753_700_000, 2, {
      id: "del_01J8ZM7A3G2T9B4Q6X8R0N1P2Q",
      principal_id: "https://api.al.ink/d9c6a99cne5g00a6scn0",
      reason: "rotated_primary_agent",
    }),
  );

  assert.equal(envelope.event.type, DELEGATION_REVOKE);
  assert.doesNotThrow(() => validateDelegationEnvelope(envelope));
  assert.throws(
    () =>
      validateDelegationGrantPayload({
        id: "del",
        principal_id: "http://example.com",
        subject: controller.agentId(),
        scopes: [],
        audiences: ["https://dmsg.net"],
      }),
    /HTTPS|scopes/,
  );
});

test("validates principal documents and event protocol", () => {
  const controller = AgentSigner.fromSeed(new Uint8Array(32).fill(34));
  assert.doesNotThrow(() =>
    validatePrincipalDocument({
      id: "https://profiles.example.com/org/acme",
      protocol: DELEGATION_PROTOCOL, updated_at: 1000,
      controllers: [{ id: controller.agentId(), source: "local", valid_from: 0 }],
      aliases: ["https://profiles.example.com/acme"],
      delegation_service: "https://profiles.example.com",
    }),
  );
  assert.throws(() =>
    validatePrincipalDocument({
      id: "https://profiles.example.com/org/acme",
      controllers: [],
    }),
  );
  // A controller with delegation authority needs an authoritative query endpoint.
  assert.throws(
    () =>
      validatePrincipalDocument({
        id: "https://profiles.example.com/org/acme",
        protocol: DELEGATION_PROTOCOL, updated_at: 1000,
        controllers: [{ id: controller.agentId(), source: "local", valid_from: 0, delegation: "*" }],
      }),
    /delegation_service/,
  );

  const wrong = controller.signEvent(
    createEvent(DELEGATION_PROTOCOL, "delegation.unknown", controller.agentId(), 1, 1, {
      id: "del",
    }),
  );
  assert.throws(() => validateDelegationEnvelope(wrong as never), /delegation\.grant/);

  const valid = controller.signEvent(
    delegationGrantEvent(controller.agentId(), 1, 1, {
      id: "del",
      principal_id: "https://example.com/p",
      subject: controller.agentId(),
      scopes: ["scope"],
      audiences: ["https://dmsg.net"],
    }),
  );
  assert.equal(valid.event.type, DELEGATION_GRANT);
});

test("rejects malformed HTTPS-like principal URLs", () => {
  const signer = AgentSigner.fromSeed(new Uint8Array(32).fill(35));
  for (const principalId of ["https://", "https://[::1", "http://example.com"]) {
    assert.throws(() =>
      validateDelegationGrantPayload({
        id: "del",
        principal_id: principalId,
        subject: signer.agentId(),
        scopes: ["scope"],
        audiences: ["https://dmsg.net"],
      }),
    );
  }
});

test("grant expiry is checked against not_before and created_at separately", () => {
  const controller = AgentSigner.fromSeed(new Uint8Array(32).fill(45));
  const subject = AgentSigner.fromSeed(new Uint8Array(32).fill(46));
  const base: DelegationGrantPayload = {
    id: "del_1",
    principal_id: "https://api.al.ink/d9c6a99cne5g00a6scn0",
    subject: subject.agentId(),
    scopes: ["inbox.screen"],
    audiences: ["https://dmsg.net"],
  };

  // expires_at must be greater than not_before when both are present.
  assert.throws(
    () =>
      validateDelegationGrantPayload(
        { ...base, not_before: 2000, expires_at: 2000 },
        1000,
      ),
    /greater than not_before/,
  );
  // expires_at must be greater than created_at even when not_before is absent.
  assert.throws(
    () => validateDelegationGrantPayload({ ...base, expires_at: 1000 }, 1000),
    /greater than created_at/,
  );
  // And also when not_before is present and already satisfied.
  assert.throws(
    () =>
      validateDelegationGrantPayload(
        { ...base, not_before: 500, expires_at: 800 },
        1000,
      ),
    /greater than created_at/,
  );
  validateDelegationGrantPayload(
    { ...base, not_before: 500, expires_at: 1500 },
    1000,
  );
  assert.equal(controller.agentId().startsWith("did:agent:"), true);
});

test("public delegation queries are existence checks over both subject and principal_id", () => {
  const subject = AgentSigner.fromSeed(new Uint8Array(32).fill(47)).agentId();
  const principal_id = "https://api.al.ink/d9c6a99cne5g00a6scn0";
  validateDelegationQueryRequest({ subject, principal_id, limit: 20 });

  // Enumerating one side is not a public query.
  for (const request of [{ subject }, { principal_id }]) {
    assert.throws(
      () => validateDelegationQueryRequest(request),
      /must include both subject and principal_id/,
    );
    validateDelegationQueryRequest(request, { allowEnumeration: true });
  }
  assert.throws(
    () => validateDelegationQueryRequest({ status: "active" }, { allowEnumeration: true }),
    /at least one of subject or principal_id/,
  );
  assert.throws(
    () => validateDelegationQueryRequest({ subject, principal_id, limit: 0 }),
    /positive integer/,
  );
  assert.throws(
    () => validateDelegationQueryRequest({ subject, principal_id: "http://al.ink/yan" }),
    /HTTPS/,
  );
});

test("principal documents bind controllers only when read at their own id", () => {
  const controller = AgentSigner.fromSeed(new Uint8Array(32).fill(48));
  const document: import("./delegation.js").PrincipalDocument = {
    id: "https://api.al.ink/d9c6a99cne5g00a6scn0",
    protocol: DELEGATION_PROTOCOL, updated_at: 1000,
      controllers: [{ id: controller.agentId(), source: "local", valid_from: 0 }],
    aliases: ["https://al.ink/yan"],
  };

  validatePrincipalResolution(document, "https://api.al.ink/d9c6a99cne5g00a6scn0");
  // A copy served away from its identifier carries no authority.
  assert.throws(
    () => validatePrincipalResolution(document, "https://impostor.example.com/yan"),
    /was served at/,
  );

  assert.equal(isPrincipalAlias(document, "https://al.ink/yan"), true);
  assert.equal(isPrincipalAlias(document, "https://impostor.example.com/yan"), false);
  assert.equal(isPrincipalAlias({ id: "https://x.example.com", protocol: DELEGATION_PROTOCOL, updated_at: 0, controllers: [] }, "https://x.example.com"), false);
});

test("enforces closed delegation shapes and PrincipalDocument.links while keeping PrincipalDocument open", async () => {
  const {
    validateDelegationRevokePayload,
    validateDelegationUse,
    validateHistoricalDelegation,
  } = await import("./delegation.js");
  const controller = AgentSigner.fromSeed(new Uint8Array(32).fill(49));
  const subject = AgentSigner.fromSeed(new Uint8Array(32).fill(50)).agentId();
  const baseDoc = {
    id: "https://api.al.ink/d9c6a99cne5g00a6scn0",
    protocol: DELEGATION_PROTOCOL,
    updated_at: 1000,
    controllers: [{ id: controller.agentId(), source: "local", valid_from: 0 }],
    links: [{ name: "Site", url: "https://al.ink", rel: "me" }],
    custom_extension: { ok: true },
  };
  validatePrincipalDocument(baseDoc as never);
  assert.throws(
    () =>
      validatePrincipalDocument({
        ...baseDoc,
        links: [{ name: "Site", url: "https://al.ink", rel: "me", extra: 1 }],
      } as never),
    /unknown link field/,
  );
  assert.throws(
    () =>
      validatePrincipalDocument({
        ...baseDoc,
        links: [{ name: "Site", url: "javascript:alert(1)", rel: "me" }],
      }),
    /HTTP\(S\) URL/,
  );
  assert.throws(
    () =>
      validatePrincipalDocument({
        ...baseDoc,
        controllers: [{ id: controller.agentId(), source: "local", valid_from: 0, extra: 1 } as never],
      }),
    /unknown controller field/,
  );
  assert.throws(
    () =>
      validateDelegationGrantPayload({
        id: "del_1",
        principal_id: baseDoc.id,
        subject,
        scopes: ["s"],
        audiences: ["https://dmsg.net"],
        extra: 1,
      } as never),
    /unknown delegation\.grant payload field/,
  );
  assert.throws(
    () =>
      validateDelegationRevokePayload({
        id: "del_1",
        principal_id: baseDoc.id,
        extra: 1,
      } as never),
    /unknown delegation\.revoke payload field/,
  );
  assert.throws(
    () =>
      validatePrincipalDocument({
        ...baseDoc,
        extra: "not-an-object" as never,
      }),
    /extra must be an object/,
  );
  assert.throws(
    () =>
      validateDelegationQueryRequest({
        subject,
        principal_id: baseDoc.id,
        extra: 1,
      } as never),
    { code: "invalid_request" },
  );
  assert.throws(
    () =>
      validateDelegationQueryRequest({
        subject,
        principal_id: baseDoc.id,
        cursor: "",
      }),
    { code: "invalid_request" },
  );
  const grant = controller.signEvent(
    delegationGrantEvent(controller.agentId(), 100, 1, {
      id: "del_1",
      principal_id: baseDoc.id,
      subject,
      scopes: ["s"],
      audiences: ["https://dmsg.net"],
    }),
  );
  const credential = materializeDelegationCredential(grant, { acceptedAt: 100 });
  validateDelegationUse(credential, "https://dmsg.net", 200);
  assert.throws(
    () => validateDelegationUse({ ...credential, extra: 1 } as never, "https://dmsg.net", 200),
    /unknown credential field/,
  );
  assert.throws(
    () =>
      validateHistoricalDelegation(
        { envelope: grant, accepted_at: 100, extra: 1 } as never,
        baseDoc,
        baseDoc.id,
      ),
    /unknown accepted record field/,
  );
});

