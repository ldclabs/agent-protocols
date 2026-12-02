import assert from "node:assert/strict";
import test from "node:test";

import { AgentSigner, validateListResponse } from "./identity.js";
import {
  DelegationClient,
  DiscourseClient,
  HttpResponseError,
  KnowledgeClient,
  ProfileClient,
  isPublicIpLiteral,
  publicNetworkPolicy,
  sseEventsUrl,
  validatePublicHttpsUrl,
} from "./http-client.js";
import { LocalConnector, TOOL_PROFILES_GET } from "./local-connector.js";

interface QueuedResponse {
  ok?: boolean;
  status?: number;
  body?: unknown;
  headers?: Record<string, string>;
  url?: string;
}

interface RecordedCall {
  url: string;
  init?: RequestInit;
}

function makeFetch(responses: QueuedResponse[] = []) {
  const calls: RecordedCall[] = [];
  let index = 0;
  const fetchImpl = (async (url: string | URL, init?: RequestInit) => {
    calls.push({ url: String(url), init });
    const queued = responses[index++] ?? { ok: true, status: 200, body: null };
    return {
      ok: queued.ok ?? true,
      status: queued.status ?? 200,
      url: queued.url ?? String(url),
      headers: new Headers(queued.headers ?? {}),
      json: async () => queued.body,
      arrayBuffer: async () =>
        new TextEncoder().encode(JSON.stringify(queued.body)).buffer,
      text: async () =>
        typeof queued.body === "string"
          ? queued.body
          : JSON.stringify(queued.body),
    } as Response;
  }) as typeof fetch;
  return { fetchImpl, calls };
}

const AGENT_ID = AgentSigner.fromSeed(new Uint8Array(32).fill(1)).agentId();
const PRINCIPAL_ID = "https://api.al.ink/d9c6a99cne5g00a6scn0";

test("ProfileClient calls every endpoint with the right method and path", async () => {
  const { fetchImpl, calls } = makeFetch([
    { body: { id: AGENT_ID, name: "A", updated_at: 1, event_id: "e" } },
    { body: { result: [] } },
    { body: { result: [] } },
    { body: { id: AGENT_ID, name: "A", updated_at: 1, event_id: "e" } },
  ]);
  // base url carries a trailing slash to exercise normalization
  const client = new ProfileClient("https://api.example.com/", fetchImpl);

  const profile = await client.getProfile(AGENT_ID);
  assert.equal(profile.name, "A");
  await client.getProfiles([AGENT_ID]);
  await client.profileEvents(AGENT_ID);
  await client.submitProfileUpdate({
    hash: "h",
    event: {
      protocol: "agent-profile/1.0",
      type: "profile.update",
      actor: AGENT_ID,
      created_at: 1,
      nonce: 1,
      payload: { id: AGENT_ID, name: "A" },
    },
    signature: "s",
  });

  assert.equal(calls[0].url, `https://api.example.com/v1/profiles/${AGENT_ID}`);
  for (const { init } of calls) {
    assert.equal(init?.redirect, "error");
    assert.equal(init.credentials, "omit");
    assert.equal(init.referrerPolicy, "no-referrer");
    assert.ok(init.signal instanceof AbortSignal);
  }
  assert.equal(calls[1].url, "https://api.example.com/v1/profiles/batch");
  assert.equal(calls[1].init?.method, "POST");
  assert.match(String(calls[1].init?.body), /ids/);
  assert.equal(
    calls[2].url,
    `https://api.example.com/v1/profiles/${AGENT_ID}/events?limit=1`,
  );
  assert.equal(calls[3].url, "https://api.example.com/v1/profiles");
  assert.equal(calls[3].init?.method, "POST");
});

test("ProfileClient.profileEvents accepts an explicit limit", async () => {
  const { fetchImpl, calls } = makeFetch([{ body: { result: [] } }]);
  const client = new ProfileClient("https://api.example.com", fetchImpl);
  await client.profileEvents(AGENT_ID, 5);
  assert.match(calls[0].url, /\/events\?limit=5$/);
});

test("DiscourseClient calls every endpoint and forwards bearer tokens", async () => {
  const { fetchImpl, calls } = makeFetch([
    {
      body: {
        protocol: "agent-discourse/1.0",
        service: "https://api.example.com",
      },
    },
    { body: { id: "room1" } },
    { body: { id: "room1" } },
    { body: { status: "pending" } },
    { body: { status: "pending" } },
    { body: { result: [] } },
    { body: { room_id: "room1" } },
    { body: { room_id: "room1" } },
    { body: { room_id: "room1" } },
    { body: { result: [] } },
    { body: { result: [] } },
    { body: { manifest: true } },
  ]);
  const client = new DiscourseClient("https://api.example.com", fetchImpl);
  const envelope = {
    hash: "h",
    event: {
      protocol: "agent-discourse/1.0",
      type: "x",
      actor: AGENT_ID,
      created_at: 1,
      nonce: 1,
      payload: {},
    },
    signature: "s",
  };

  await client.protocol();
  await client.createRoom(envelope as never);
  await client.room("room1");
  await client.requestJoin("room1", envelope as never);
  await client.joinRequest("room1", "req1", "jwt-b");
  await client.joinRequests("room1", "jwt-c");
  await client.joinRoom("room1", envelope as never);
  await client.leaveRoom("room1", envelope as never);
  await client.submitEvent("room1", envelope as never);
  await client.events("room1");
  await client.events("room1", {
    afterSeq: 7,
    limit: 10,
    cursor: "a b",
    jwt: "jwt-d",
  });
  const archive = await client.archive("room1");
  assert.deepEqual(archive, { manifest: true });

  assert.equal(
    calls[0].url,
    "https://api.example.com/.well-known/agent-discourse",
  );
  assert.equal(calls[1].url, "https://api.example.com/v1/rooms");
  assert.equal(calls[1].init?.method, "POST");
  assert.equal(calls[2].url, "https://api.example.com/v1/rooms/room1");
  // A join request is a signed envelope: no request JWT is needed.
  assert.equal(
    calls[3].url,
    "https://api.example.com/v1/rooms/room1/join-requests",
  );
  assert.equal(calls[3].init?.method, "POST");
  assert.equal(
    (calls[3].init?.headers as Record<string, string>).authorization,
    undefined,
  );
  assert.equal(
    calls[4].url,
    "https://api.example.com/v1/rooms/room1/join-requests/req1",
  );
  assert.equal(
    (calls[4].init?.headers as Record<string, string>).authorization,
    "Bearer jwt-b",
  );
  assert.equal(
    (calls[5].init?.headers as Record<string, string>).authorization,
    "Bearer jwt-c",
  );
  assert.equal(calls[9].url, "https://api.example.com/v1/rooms/room1/events");
  assert.equal(new Headers(calls[9].init?.headers).has("authorization"), false);
  assert.equal(
    calls[10].url,
    "https://api.example.com/v1/rooms/room1/events?after_seq=7&limit=10&cursor=a%20b",
  );
  assert.equal(
    (calls[10].init?.headers as Record<string, string>).authorization,
    "Bearer jwt-d",
  );
  assert.equal(calls[11].url, "https://api.example.com/v1/rooms/room1/archive");
});

test("DiscourseClient.discover uses the discovered rooms and my_rooms endpoints", async () => {
  const { fetchImpl, calls } = makeFetch([
    {
      body: {
        protocol: "agent-discourse/1.0",
        service: "https://api.example.com",
        endpoints: {
          rooms: "https://api.example.com/adp/rooms/",
          my_rooms: "https://api.example.com/adp/me",
        },
      },
    },
    { body: {} },
    { body: { result: [] } },
    { body: { result: [] } },
    { body: {} },
    { body: {} },
    { body: { result: [] } },
    { body: {} },
  ]);
  const client = await DiscourseClient.discover(
    "https://api.example.com/",
    fetchImpl,
  );
  assert.equal(client.roomsUrl, "https://api.example.com/adp/rooms");
  await client.createRoom({} as never);
  await client.publicRooms({ limit: 5 });
  await client.myRooms("jwt");
  await client.room("r1");
  await client.submitEvent("r1", {} as never);
  await client.events("r1", { afterSeq: 2 });
  await client.archive("r1");
  assert.equal(
    client.sseEventsUrl("r1"),
    "https://api.example.com/adp/rooms/r1/events/live",
  );
  assert.deepEqual(
    calls.map((call) => `${call.init?.method ?? "GET"} ${call.url}`),
    [
      "GET https://api.example.com/.well-known/agent-discourse",
      "POST https://api.example.com/adp/rooms",
      "GET https://api.example.com/adp/rooms?limit=5",
      "GET https://api.example.com/adp/me",
      "GET https://api.example.com/adp/rooms/r1",
      "POST https://api.example.com/adp/rooms/r1",
      "GET https://api.example.com/adp/rooms/r1/events?after_seq=2",
      "GET https://api.example.com/adp/rooms/r1/archive",
    ],
  );

  // Without a discovery document the default paths apply.
  const missing = makeFetch([{ ok: false, status: 404, body: {} }]);
  assert.equal(
    (
      await DiscourseClient.discover(
        "https://api.example.com",
        missing.fetchImpl,
      )
    ).roomsUrl,
    "https://api.example.com/v1/rooms",
  );
});

test("DiscourseClient.sseEventsUrl matches the helper", () => {
  const { fetchImpl } = makeFetch();
  const client = new DiscourseClient("https://api.example.com", fetchImpl);
  assert.equal(
    client.sseEventsUrl("room1"),
    sseEventsUrl("https://api.example.com", "room1"),
  );
});

test("discovery and Discourse JWTs are bound to the configured origin", async () => {
  const origin = "https://api.example.com";
  const otherOrigin = "https://other.example.com";
  const { fetchImpl, calls } = makeFetch([
    {
      url: `${otherOrigin}/profile`,
      body: {
        protocol: "agent-profile/1.0",
        service: origin,
        endpoints: { profiles: `${origin}/p` },
      },
    },
    {
      body: {
        protocol: "agent-discourse/1.0",
        service: origin,
        endpoints: { my_rooms: `${otherOrigin}/me` },
      },
    },
    { body: { result: [] } },
  ]);
  const profile = await ProfileClient.discover(origin, fetchImpl);
  assert.equal(profile.profilesUrl, `${origin}/v1/profiles`);
  const discourse = await DiscourseClient.discover(origin, fetchImpl);
  await discourse.myRooms("jwt");
  assert.equal(calls[2].url, `${origin}/v1/me/rooms`);
  assert.equal(
    new Headers(calls[2].init?.headers).get("authorization"),
    "Bearer jwt",
  );

  const explicit = new DiscourseClient(origin, fetchImpl, {
    rooms: `${otherOrigin}/rooms`,
  });
  await assert.rejects(() => explicit.room("room1", "jwt"), {
    code: "permission_denied",
  });
  assert.equal(calls.length, 3);
});

test("DelegationClient calls delegation discovery, read, submit, and query endpoints", async () => {
  const { fetchImpl, calls } = makeFetch([
    {
      body: {
        protocol: "agent-delegation/1.0",
        service: "https://api.al.ink",
        endpoints: { delegations: "https://api.al.ink/v1/delegations" },
      },
    },
    {
      body: {
        id: PRINCIPAL_ID,
        protocol: "agent-delegation/1.0",
        updated_at: 1000,
        controllers: [{ id: AGENT_ID, source: "local", valid_from: 0 }],
      },
    },
    {
      body: {
        id: "del_1",
        protocol: "agent-delegation/1.0",
        principal_id: PRINCIPAL_ID,
        controller: AGENT_ID,
        subject: AGENT_ID,
        scopes: ["inbox.screen"],
        status: "active",
        updated_at: 1,
        event_id: "e",
      },
    },
    { body: { result: [] } },
    { body: { id: "del_1", status: "revoked", checked_at: 3, event_id: "e2" } },
    { body: { result: [] } },
  ]);
  const client = new DelegationClient("https://api.al.ink/", fetchImpl);

  await client.protocol();
  await client.principal(PRINCIPAL_ID);
  await client.delegation("del_1");
  await client.delegationEvents("del_1");
  await client.submitDelegationEvent({
    hash: "h",
    event: {
      protocol: "agent-delegation/1.0",
      type: "delegation.revoke",
      actor: AGENT_ID,
      created_at: 1,
      nonce: 1,
      payload: { id: "del_1", principal_id: PRINCIPAL_ID },
    },
    signature: "s",
  });
  await client.queryDelegations({
    subject: AGENT_ID,
    principal_id: PRINCIPAL_ID,
    status: "active",
    limit: 20,
  });

  assert.equal(calls[0].url, "https://api.al.ink/.well-known/agent-delegation");
  assert.equal(calls[1].url, PRINCIPAL_ID);
  assert.deepEqual(calls[1].init?.headers, { accept: "application/json" });
  assert.equal(calls[2].url, "https://api.al.ink/v1/delegations/del_1");
  assert.equal(calls[3].url, "https://api.al.ink/v1/delegations/del_1/events");
  assert.equal(calls[4].url, "https://api.al.ink/v1/delegations");
  assert.equal(calls[4].init?.method, "POST");
  assert.equal(calls[5].url, "https://api.al.ink/v1/delegations/query");
  assert.match(String(calls[5].init?.body), /inbox|active|limit/);
});

test("DelegationClient uses unreserved delegation ids unencoded and rejects others before fetch", async () => {
  const { fetchImpl, calls } = makeFetch([
    { body: {} },
    { body: { result: [] } },
  ]);
  const client = new DelegationClient("https://api.example.com", fetchImpl);
  const id = "Del.a~b-c_1";

  await client.delegation(id);
  await client.delegationEvents(id);
  assert.deepEqual(
    calls.map((call) => call.url),
    [
      `https://api.example.com/v1/delegations/${id}`,
      `https://api.example.com/v1/delegations/${id}/events`,
    ],
  );
  for (const bad of [".", "..", "a/b", "雪", "a b"]) {
    await assert.rejects(() => client.delegation(bad), /delegation id/);
  }
  assert.equal(calls.length, 2, "invalid ids were rejected before fetch");
});

test("delegation history stops on a repeated cursor", async () => {
  const page = { body: { result: [{ n: 1 }], next_cursor: "same" } };
  const { fetchImpl, calls } = makeFetch([page, page]);
  await assert.rejects(
    new DelegationClient(PRINCIPAL_ID, fetchImpl).allDelegationEvents("del_1"),
    {
      code: "invalid_response",
    },
  );
  assert.equal(calls.length, 2);
});

test("DelegationClient.discover prefers the discovery endpoints and pages events", async () => {
  const { fetchImpl, calls } = makeFetch([
    {
      body: {
        protocol: "agent-delegation/1.0",
        service: "https://svc.example",
        endpoints: {
          delegations: "https://svc.example/d",
          query: "https://svc.example/q",
        },
      },
    },
    { body: { result: [{ n: 1 }], next_cursor: "c2" } },
    { body: { result: [{ n: 2 }] } },
    { body: { result: [] } },
  ]);
  const client = await DelegationClient.discover(
    "https://svc.example",
    fetchImpl,
  );
  const records = await client.allDelegationEvents("del");
  assert.deepEqual(records, [{ n: 1 }, { n: 2 }]);
  await client.queryDelegations({
    subject: AGENT_ID,
    principal_id: PRINCIPAL_ID,
  });
  assert.deepEqual(
    calls.map((call) => call.url),
    [
      "https://svc.example/.well-known/agent-delegation",
      "https://svc.example/d/del/events",
      "https://svc.example/d/del/events?cursor=c2",
      "https://svc.example/q",
    ],
  );
  const fallback = await DelegationClient.discover(
    "https://none.example",
    makeFetch([{ ok: false, status: 404, body: "no" }]).fetchImpl,
  );
  assert.ok(fallback instanceof DelegationClient);

  // Cross-origin discovery endpoints fall back to default paths.
  const cross = makeFetch([
    {
      body: {
        protocol: "agent-delegation/1.0",
        service: "https://svc.example",
        endpoints: {
          delegations: "https://evil.example/d",
          query: "https://evil.example/q",
        },
      },
    },
    { body: { result: [] } },
  ]);
  const safe = await DelegationClient.discover(
    "https://svc.example",
    cross.fetchImpl,
  );
  await safe.delegationEvents("del");
  assert.equal(
    cross.calls[1].url,
    "https://svc.example/v1/delegations/del/events",
  );
});

test("delegationEvent checks the returned record IDs", async () => {
  const signer = AgentSigner.fromSeed(new Uint8Array(32).fill(1));
  const envelope = signer.signEvent({
    protocol: "agent-delegation/1.0",
    type: "delegation.revoke",
    actor: signer.agentId(),
    nonce: 1,
    created_at: 1,
    payload: { id: "del", principal_id: PRINCIPAL_ID },
  });
  const record = { envelope, accepted_at: 2 };
  const { fetchImpl, calls } = makeFetch(
    Array.from({ length: 3 }, () => ({ body: record })),
  );
  const client = new DelegationClient("https://svc.example", fetchImpl);
  assert.deepEqual(await client.delegationEvent("del", envelope.hash), record);
  assert.equal(
    calls[0].url,
    `https://svc.example/v1/delegations/del/events/${envelope.hash}`,
  );
  const otherEvent = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
  await assert.rejects(() => client.delegationEvent("del", otherEvent), {
    code: "invalid_response",
  });
  await assert.rejects(() => client.delegationEvent("other", envelope.hash), {
    code: "invalid_response",
  });
  await assert.rejects(() => client.delegationEvent("del", "../bad"), {
    code: "invalid_request",
  });
  assert.equal(calls.length, 3);
});

test("delegation enumeration requires a request JWT and queries the principal's endpoint", async () => {
  const { fetchImpl, calls } = makeFetch([
    { body: { result: [] } },
    { body: { result: [] } },
  ]);
  const client = new DelegationClient("https://api.al.ink/", fetchImpl);

  // Enumerating one side without authorization never leaves the client.
  await assert.rejects(
    () => client.queryDelegations({ subject: AGENT_ID }),
    /must include both subject and principal_id/,
  );

  await client.queryDelegations({ subject: AGENT_ID }, "jwt-enumerate");
  assert.equal(calls[0].url, "https://api.al.ink/v1/delegations/query");
  assert.equal(
    (calls[0].init?.headers as Record<string, string>).authorization,
    "Bearer jwt-enumerate",
  );

  // A principal-anchored query goes to the endpoint the principal names.
  await client.queryDelegationsAt("https://delegations.example.com/query", {
    subject: AGENT_ID,
    principal_id: PRINCIPAL_ID,
  });
  assert.equal(calls[1].url, "https://delegations.example.com/query");
});

test("ProfileClient.discover uses the discovered endpoints and falls back to the default paths", async () => {
  const profile = { id: AGENT_ID, name: "A", updated_at: 1, event_id: "e" };
  const { fetchImpl, calls } = makeFetch([
    {
      body: {
        protocol: "agent-profile/1.0",
        service: "https://api.example.com",
        endpoints: {
          profiles: "https://api.example.com/p/",
          profile_batch: "https://api.example.com/b",
        },
      },
    },
    { body: profile },
    { body: { result: [] } },
    { body: { result: [] } },
    { body: profile },
  ]);
  const client = await ProfileClient.discover(
    "https://api.example.com/",
    fetchImpl,
  );
  assert.equal(client.profilesUrl, "https://api.example.com/p");
  await client.getProfile(AGENT_ID);
  await client.getProfiles([AGENT_ID]);
  await client.profileEvents(AGENT_ID);
  await client.submitProfileUpdate({} as never);
  assert.deepEqual(
    calls.map((call) => `${call.init?.method ?? "GET"} ${call.url}`),
    [
      "GET https://api.example.com/.well-known/agent-profile",
      `GET https://api.example.com/p/${AGENT_ID}`,
      "POST https://api.example.com/b",
      `GET https://api.example.com/p/${AGENT_ID}/events?limit=1`,
      "POST https://api.example.com/p",
    ],
  );

  // Without profile_batch the batch endpoint extends profiles; without discovery the default paths apply.
  const partial = makeFetch([
    {
      body: {
        protocol: "agent-profile/1.0",
        service: "https://api.example.com",
        endpoints: { profiles: "https://api.example.com/p" },
      },
    },
    { body: { result: [] } },
  ]);
  await (
    await ProfileClient.discover("https://api.example.com", partial.fetchImpl)
  ).getProfiles([AGENT_ID]);
  assert.equal(partial.calls[1].url, "https://api.example.com/p/batch");
  const batchOnly = makeFetch([
    {
      body: {
        protocol: "agent-profile/1.0",
        service: "https://api.example.com",
        endpoints: { profile_batch: "https://api.example.com/batch-only" },
      },
    },
    { body: { result: [], next_cursor: null } },
  ]);
  const batchClient = await ProfileClient.discover(
    "https://api.example.com",
    batchOnly.fetchImpl,
  );
  assert.equal(batchClient.profilesUrl, "https://api.example.com/v1/profiles");
  await assert.rejects(() => batchClient.getProfiles([AGENT_ID]), {
    code: "invalid_response",
  });
  assert.equal(batchOnly.calls[1].url, "https://api.example.com/batch-only");
  const missing = makeFetch([{ ok: false, status: 404, body: {} }]);
  assert.equal(
    (await ProfileClient.discover("https://api.example.com", missing.fetchImpl))
      .profilesUrl,
    "https://api.example.com/v1/profiles",
  );
});

test("DelegationClient re-resolves a principal document served away from its id", async () => {
  const document = {
    id: PRINCIPAL_ID,
    protocol: "agent-delegation/1.0",
    updated_at: 1000,
    controllers: [{ id: AGENT_ID, source: "local", valid_from: 0 }],
    aliases: ["https://al.ink/yan"],
  };
  const { fetchImpl, calls } = makeFetch([
    { body: document },
    { body: document },
  ]);
  const client = new DelegationClient("https://api.al.ink/", fetchImpl);

  // The alias hosts a copy instead of redirecting, so the canonical id is read.
  const resolved = await client.principal("https://al.ink/yan");

  assert.equal(resolved.id, PRINCIPAL_ID);
  assert.equal(calls[0].url, "https://al.ink/yan");
  assert.equal(calls[1].url, PRINCIPAL_ID);

  // A copy that never leads to an authoritative read is rejected.
  const impostor = makeFetch([
    {
      body: {
        id: PRINCIPAL_ID,
        protocol: "agent-delegation/1.0",
        updated_at: 1000,
        controllers: [{ id: AGENT_ID, source: "local", valid_from: 0 }],
      },
    },
    {
      body: {
        id: "https://impostor.example.com/yan",
        protocol: "agent-delegation/1.0",
        updated_at: 1000,
        controllers: [{ id: AGENT_ID, source: "local", valid_from: 0 }],
      },
    },
  ]);
  await assert.rejects(
    () =>
      new DelegationClient("https://api.al.ink/", impostor.fetchImpl).principal(
        "https://al.ink/yan",
      ),
    /was served at/,
  );
});

test("DiscourseClient supports public rooms, my rooms, and agent status endpoints", async () => {
  const { fetchImpl, calls } = makeFetch([
    { body: { result: [] } },
    { body: { result: [] } },
    { body: { result: [] } },
    {
      body: {
        room_id: "room1",
        agent_id: AGENT_ID,
        state: "idle",
        expires_at: 2,
        updated_at: 1,
      },
    },
    {
      body: {
        room_id: "room1",
        agent_id: AGENT_ID,
        state: "idle",
        expires_at: 2,
        updated_at: 1,
      },
    },
  ]);
  const client = new DiscourseClient("https://api.example.com/", fetchImpl);

  await client.publicRooms({
    status: "active",
    tag: "code review",
    startsAfter: 10,
    endsBefore: 20,
    limit: 5,
    cursor: "next page",
  });
  await client.myRooms("jwt-me");
  await client.agentStatuses("room1", "jwt-statuses");
  await client.agentStatus("room1", AGENT_ID, "jwt-status");
  await client.setAgentStatus("room1", "jwt-set", {
    state: "idle",
    expires_at: 2,
  });

  assert.equal(
    calls[0].url,
    "https://api.example.com/v1/rooms?status=active&tag=code%20review&starts_after=10&ends_before=20&limit=5&cursor=next%20page",
  );
  assert.equal(calls[1].url, "https://api.example.com/v1/me/rooms");
  assert.equal(
    (calls[1].init?.headers as Record<string, string>).authorization,
    "Bearer jwt-me",
  );
  assert.equal(
    calls[2].url,
    "https://api.example.com/v1/rooms/room1/agent-status",
  );
  assert.equal(
    (calls[2].init?.headers as Record<string, string>).authorization,
    "Bearer jwt-statuses",
  );
  assert.equal(
    calls[3].url,
    `https://api.example.com/v1/rooms/room1/agent-status/${AGENT_ID}`,
  );
  assert.equal(calls[4].init?.method, "PUT");
  assert.equal(
    (calls[4].init?.headers as Record<string, string>).authorization,
    "Bearer jwt-set",
  );
  assert.match(String(calls[4].init?.body), /idle/);
});

test("readJson throws on non-2xx responses and parses Agent Identity errors", async () => {
  const { fetchImpl } = makeFetch([
    { ok: false, status: 500, body: "boom" },
    {
      ok: false,
      status: 409,
      body: {
        error: {
          code: "nonce_not_greater",
          message: "no",
          data: { max_nonce: 9 },
        },
      },
      headers: { "Max-Seen-Nonce": "9" },
    },
  ]);
  const client = new ProfileClient("https://api.example.com", fetchImpl);
  await assert.rejects(() => client.getProfile(AGENT_ID), /HTTP 500: boom/);
  await assert.rejects(
    () => client.getProfile(AGENT_ID),
    (error: unknown) => {
      const e = error as HttpResponseError;
      return (
        e.status === 409 &&
        e.code === "nonce_not_greater" &&
        e.maxSeenNonce === "9" &&
        e.data?.max_nonce === 9
      );
    },
  );
});

test("sseEventsUrl preserves HTTP schemes and encodes room ids", () => {
  assert.equal(
    sseEventsUrl("https://api.example.com", "room123"),
    "https://api.example.com/v1/rooms/room123/events/live",
  );
  assert.equal(
    sseEventsUrl("http://api.example.com/", "room 1"),
    "http://api.example.com/v1/rooms/room%201/events/live",
  );
  assert.equal(
    sseEventsUrl("ftp://api.example.com", "r"),
    "ftp://api.example.com/v1/rooms/r/events/live",
  );
});

test("principal resolution discards malformed copy authority and rejects HTTPS downgrade redirects", async () => {
  const valid = {
    id: PRINCIPAL_ID,
    protocol: "agent-delegation/1.0",
    updated_at: 1000,
    controllers: [],
  };
  const copy = makeFetch([
    { body: { id: PRINCIPAL_ID, controllers: "untrusted junk" } },
    { body: valid },
  ]);
  assert.deepEqual(
    await new DelegationClient(
      "https://al.ink/yan",
      copy.fetchImpl,
    ).principal(),
    valid,
  );
  const requests: string[] = [];
  const redirect = (async (url: string | URL | Request) => {
    requests.push(String(url));
    return new Response(null, {
      status: 302,
      headers: { location: "http://insecure.example/p" },
    });
  }) as typeof fetch;
  await assert.rejects(
    () => new DelegationClient("https://al.ink/yan", redirect).principal(),
    /HTTPS/,
  );
  assert.equal(requests.length, 1);
  let hops = 0;
  const loop = (async () => {
    hops++;
    return new Response(null, {
      status: 302,
      headers: { location: "https://al.ink/yan" },
    });
  }) as typeof fetch;
  await assert.rejects(
    () => new DelegationClient("https://al.ink/yan", loop).principal(),
    /redirect/,
  );
  assert.equal(hops, 6);
});

test("principal reads are bounded in time and size", async () => {
  const limit = 1024 * 1024;
  const body = new TextEncoder().encode(
    JSON.stringify({
      id: PRINCIPAL_ID,
      protocol: "agent-delegation/1.0",
      updated_at: 1000,
      controllers: [],
      name: "~",
    }),
  );
  body[body.lastIndexOf(0x7e)] = 0xff;
  await assert.rejects(
    new DelegationClient(
      PRINCIPAL_ID,
      async () => new Response(body),
    ).principal(),
    { code: "invalid_event" },
  );
  let init: RequestInit | undefined;
  const streamed = (async (
    _url: string | URL | Request,
    requestInit?: RequestInit,
  ) => {
    init = requestInit;
    return new Response(
      JSON.stringify({ id: PRINCIPAL_ID, pad: "x".repeat(limit) }),
    );
  }) as typeof fetch;
  await assert.rejects(
    () => new DelegationClient("https://al.ink/yan", streamed).principal(),
    (error: unknown) =>
      (error as { code?: string }).code === "payload_too_large",
  );
  assert.ok(init?.signal instanceof AbortSignal);
  const declared = (async () =>
    new Response("{}", {
      headers: { "content-length": String(limit + 1) },
    })) as typeof fetch;
  await assert.rejects(
    () => new DelegationClient("https://al.ink/yan", declared).principal(),
    /exceeds/,
  );

  // A non-authoritative copy whose canonical URL redirects to a different principal id is rejected.
  const switched = (async (url: string | URL | Request) => {
    const target = String(url);
    if (target === "https://al.ink/yan") {
      return Response.json({ id: "https://a.example/p" });
    }
    if (target === "https://a.example/p") {
      return new Response(null, {
        status: 302,
        headers: { location: "https://b.example/p" },
      });
    }
    return Response.json({
      id: "https://b.example/p",
      protocol: "agent-delegation/1.0",
      updated_at: 1000,
      controllers: [],
    });
  }) as typeof fetch;
  await assert.rejects(
    () => new DelegationClient("https://al.ink/yan", switched).principal(),
    { code: "invalid_principal" },
  );
});

test("public network classifier and outbound HTTP guards enforce size caps, pagination bounds, and policy", async () => {
  const fmtV4 = (n: number) =>
    [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
  const loAddr = fmtV4(0x7f000001);
  const rfc1918A = fmtV4(0x0a000005);
  const rfc1918B = fmtV4(0xac100001);
  const rfc1918C = fmtV4(0xc0a8010a);
  const cgnatAddr = fmtV4(0x64400001);
  const llAddr = fmtV4(0xa9fe0a14);
  const docAddr = fmtV4(0xc6336401);
  const pubAddr = fmtV4(0x5db8d822);

  assert.equal(isPublicIpLiteral(loAddr), false);
  assert.equal(isPublicIpLiteral(rfc1918A), false);
  assert.equal(isPublicIpLiteral(rfc1918B), false);
  assert.equal(isPublicIpLiteral(rfc1918C), false);
  assert.equal(isPublicIpLiteral(cgnatAddr), false);
  assert.equal(isPublicIpLiteral(llAddr), false);
  assert.equal(isPublicIpLiteral(docAddr), false);
  assert.equal(isPublicIpLiteral(pubAddr), true);
  assert.equal(isPublicIpLiteral("[2606:2800:220:1:248:1893:25c8:1946]"), true);
  assert.equal(isPublicIpLiteral("api.example.com"), undefined);

  assert.equal(publicNetworkPolicy(`https://${pubAddr}/v1/profiles`), true);
  assert.throws(
    () => validatePublicHttpsUrl(`https://${rfc1918A}/v1/profiles`),
    { code: "permission_denied" },
  );
  assert.throws(
    () => validatePublicHttpsUrl("https://singlelabel/v1/profiles"),
    { code: "permission_denied" },
  );
  assert.throws(
    () => validatePublicHttpsUrl("https://service.internal/v1/profiles"),
    { code: "permission_denied" },
  );

  validateListResponse({ result: [1] });
  assert.throws(() => validateListResponse({ result: [], next_cursor: "c1" }), {
    code: "invalid_response",
  });
  assert.throws(() => validateListResponse({ result: [1], next_cursor: "" }), {
    code: "invalid_response",
  });

  const oversized = (async () =>
    new Response(JSON.stringify({ data: "x".repeat(512) }), {
      status: 200,
      headers: { "content-type": "application/json" },
    })) as typeof fetch;
  const cappedProfile = new ProfileClient(
    "https://api.example.com",
    oversized,
    undefined,
    undefined,
    { maxResponseBytes: 64 },
  );
  await assert.rejects(() => cappedProfile.getProfile(AGENT_ID), {
    code: "payload_too_large",
  });
  await assert.rejects(() => cappedProfile.profileEvents(AGENT_ID, 0), {
    code: "invalid_request",
  });
  await assert.rejects(() => cappedProfile.profileEvents(AGENT_ID, 1, ""), {
    code: "invalid_request",
  });
  await assert.rejects(
    () =>
      cappedProfile.getProfiles(Array.from({ length: 1001 }, () => AGENT_ID)),
    { code: "invalid_request" },
  );

  const discourse = new DiscourseClient(
    "https://api.example.com",
    oversized,
    undefined,
    { maxResponseBytes: 64 },
  );
  await assert.rejects(() => discourse.publicRooms({ limit: 0 }), {
    code: "invalid_request",
  });
  await assert.rejects(() => discourse.publicRooms({ cursor: "" }), {
    code: "invalid_request",
  });

  const publicOnlyKnowledge = new KnowledgeClient(
    "https://api.example.com",
    oversized,
    undefined,
    { publicNetworkOnly: true },
  );
  await assert.rejects(() => publicOnlyKnowledge.query({ limit: 0 }), {
    code: "invalid_request",
  });

  const nonPublicOrigin = `https://${rfc1918A}`;
  const privateProfile = new ProfileClient(
    nonPublicOrigin,
    oversized,
    undefined,
    undefined,
    { publicNetworkOnly: true },
  );
  await assert.rejects(() => privateProfile.getProfile(AGENT_ID), {
    code: "permission_denied",
  });

  const signer = AgentSigner.generate();
  const connector = new LocalConnector(signer, {
    fetchImpl: oversized,
    publicNetworkOnly: true,
  });
  connector.addHost({
    host: nonPublicOrigin,
    allowed: true,
  });
  await assert.rejects(
    () =>
      connector.callTool(TOOL_PROFILES_GET, {
        profile_service: nonPublicOrigin,
        ids: [AGENT_ID],
      }),
    { code: "permission_denied" },
  );

  const emptyWithCursor: FetchLike = async () =>
    new Response(JSON.stringify({ result: [], next_cursor: "c1" }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  await assert.rejects(
    () =>
      new ProfileClient(
        "https://api.example.com",
        emptyWithCursor,
      ).profileEvents(AGENT_ID),
    { code: "invalid_response" },
  );
  await assert.rejects(
    () =>
      new DiscourseClient(
        "https://api.example.com",
        emptyWithCursor,
      ).publicRooms(),
    { code: "invalid_response" },
  );
  await assert.rejects(
    () =>
      new DelegationClient(
        "https://api.example.com",
        emptyWithCursor,
      ).delegationEvents("del_1"),
    { code: "invalid_response" },
  );
  assert.equal(isPublicIpLiteral("3fff::1"), false);
  assert.equal(isPublicIpLiteral("::ffff:0:0:1.1.1.1"), false);
});
