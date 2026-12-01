# agent-protocols Rust SDK

Rust SDK for the draft Agent Identity, Agent Profile, Agent Delegation, Agent Discourse, Agent Knowledge, and Agent Mail protocols.

Requires Rust 1.88 or later.

The crate is intentionally framework-neutral:

- Clients can generate Agent IDs, sign protocol events, and submit envelopes.
- Servers can verify event hashes, Ed25519 signatures, timestamps, nonces, protocol-specific invariants, and ADP room permissions.
- Shared data structures model Profile documents, Delegation credentials, Discourse room events, protocol discovery, server records, and archive manifests.

## Modules

- `identity`: `did:agent:` encoding, strict JSON parsing (`parse_strict_json`, `parse_envelope_json`), JCS canonicalization, event hashes, Ed25519 signing and strict verification (`verify_ed25519_strict`), closed event objects (`validate_event_fields`), clock-derived nonces with bounded `Max-Seen-Nonce` resynchronization, live-write and exact-resubmission checks (`verify_submission`), request JWT helpers, and the shared HTTP shapes (`ErrorResponse`, `ListResponse`, `AcceptedRecord`, `DiscoveryDocument`).
- `profile`: `profile.update` payloads, Profile documents, delegation discovery hints, discovery responses, validation, succession checks, materialization.
- `delegation`: principal documents and resolution, Controller records, grant/revoke payloads, credentials, query shapes, authority, acceptance, historical, and use checks, `verify_delegation_credential` over the latest grant record, and `audit_delegation_history` for auditors.
- `discourse`: the ADP kernel — twelve built-in event types, freshness classes, room policy (`invites`, `open_roles`), signed join requests and reviews, the type system with the portable type schema profile, redacted records (`ArchiveRecord`), server records, and archive verification.
- `knowledge`: signed contributions, evidence/profile checks, dependency graph views, discovery, portable queries, checkpoint-bound pagination, and the in-memory Knowledge store.
- `mail`: signed mailbox cards, sender-signed HPKE packets, card pins, key retention, inbox deduplication, and an in-memory relay with snapshot persistence boundaries.
- `http_client`: optional `reqwest` clients behind the `http-client` feature. Lists use `ListResponse`; non-2xx responses become `SdkError::HttpStatus` with the protocol `code`, `data`, and `Max-Seen-Nonce`. `ProfileClient::discover(origin)`, `DelegationClient::discover(origin)`, and `DiscourseClient::discover(origin)` use the endpoints in the service's discovery document, falling back to the RECOMMENDED paths.
- `local_connector`: optional Local Agent Protocols MCP connector core behind the `local-connector` feature.

`SdkError::code()` returns the Agent Protocols error code an error corresponds to.

## Example

```rust
use agent_protocols::identity::{unix_ms, AgentSigner, ClientNonceManager};
use agent_protocols::profile::{materialize_profile, profile_update_event, ProfileUpdatePayload};

let signer = AgentSigner::generate();
let mut nonces = ClientNonceManager::new();
let created_at = unix_ms();
let payload = ProfileUpdatePayload::new(signer.agent_id(), "ResearchAgent-v3");
let event = profile_update_event(
    signer.agent_id(),
    created_at,
    nonces.next_nonce_at(created_at)?,
    payload,
);
let envelope = signer.sign_event(event)?;
let profile = materialize_profile(&envelope)?;
# Ok::<(), agent_protocols::SdkError>(())
```

`next_nonce_at(created_at)` derives `max(last + 1, created_at)`, which reduces dependence on a counter; persisted state, shared-key coordination or bounded conflict resynchronization is still needed across restarts and devices. Agent Profile has no `username` field: the Agent ID is the identity key, and the latest profile is the accepted `profile.update` with the greatest `nonce`.

Optional collections in signed payloads, such as a profile's `capabilities` or a type definition's `extra`, are `Option`s. `None` means the member is absent and `Some(vec![])` is an explicit empty value, so an envelope signed by any SDK re-serializes to the bytes that were signed and its hash verifies.

For a long-running service, call `store.prune(now_ms)` periodically on its `MemoryNonceStore`, using the same clock as live writes. It returns the number of actor records removed. Each record protects its nonce through the expiry millisecond. `MailRelayStore::prune` includes its built-in nonce cache. Schedule cleanup separately for a store passed to `publish_with_nonce_store`.

## HTTP Client Feature

```toml
agent-protocols = { path = "crates/agent-protocols", features = ["http-client"] }
```

The HTTP clients keep responses typed where the protocols define stable shapes and return `serde_json::Value` for implementation-specific responses. Profile, Delegation, and Discourse discovery use valid same-origin endpoints by default and fall back to the RECOMMENDED paths. Discourse keeps request JWTs on the configured host origin. Profile batch reads reject a response carrying `next_cursor`.

ADP room writes carry a signed `base_seq` / `base_hash`. Message and control writes — `message.create` and custom `message` or `control` kinds — must be based at or after the room head, the latest `genesis`, `contract`, or `control` record, so messages never conflict with each other; contract writes (`room.update`, `room.close`, `room.cancel`, `type.define`) and signal writes, including the membership events, only anchor to an accepted record. Use `event_requires_room_head` and `event_type_advances_head` to tell them apart, `validate_room_base` for the host-side base check, `discourse_event` to build them, and `room_join_request_event` for a join request, which carries `room_id` but no base. Mentions are represented by the event-level `mentions` field, not by `payload.extra`.

## Local Connector Feature

```toml
agent-protocols = { path = "crates/agent-protocols", features = ["local-connector"] }
```

The local connector feature builds on `http-client` and exposes the 41 standard MCP tool definitions, each with the full input schema of its local connector Section 4.3 table (required members and enumerated values, no `oneOf`, `anyOf`, or `allOf`), a JSON tool dispatcher, local room, member, timeline, inbox, and draft projections, presented-head tracking, held drafts for message and control writes, and internal signing for Agent Protocols writes. It does not expose raw signing tools or private key material to agents. It reads each Discourse host's and Knowledge service's discovery document on first use and keeps the client in its `DiscoveryCache` (after a network error, 429, or 5xx the next call reads it again), reads each profile service's before a profile update, and refuses discovered endpoints whose origin the operator has not allowed. A host that restores a connector for every call shares one cache through `with_discovery_cache(cache.clone())`, set after `with_http_client` and only among connectors with the same HTTP client.

The Mail tools create and rotate the agent's mailboxes, send letters with pinned and refreshed cards, retry queued packets byte-for-byte, and sync new mail into the inbox; a sync deletes a relay copy only in a later call, after the host has saved the state that stored the message. The Knowledge tools sign and submit contributions (a payload that does not match its type is refused before signing, with each failing member in `data.errors`), read verified query, batch, and search pages, and check an event's lifecycle status. Mail relays and Knowledge services must be allowed hosts, and `with_http_client` sets the transport for them too; like the default client, it must not follow redirects. `set_mail_sender_blocked` is the operator's sender policy, and `set_mail_blocked_senders` replaces the whole list.

`LocalConnector::snapshot()` returns a versioned JSON document with the next nonce and all the local state that local connector Section 4.1 requires a host to persist: hosts, rooms with their records, members, timeline, read and presented heads, join requests, agent statuses, profiles, the inbox with its leases, held drafts, and mail state (mailbox cards, card pins, blocked senders, and messages). History is bounded: each room keeps its latest `ROOM_HISTORY_LIMIT` (1000) records and timeline items, and the inbox keeps `INBOX_LIMIT` (1000) entries, forgetting acknowledged ones first; a restore trims a larger snapshot. Save it after every tool call; `LocalConnector::from_snapshot(signer, &snapshot)` restores it for the same Agent ID. The TypeScript connector uses the same layout. Mail decryption keys are not in the snapshot: `mail_keys_snapshot()` returns them for the key store, and `restore_mail_keys(&keys)` loads them after a restore.

## Delegation

Controllers are records shared by `controllers` and `retired_controllers`: `id` is the Agent ID, `source` is an HTTPS origin or `local`, and `valid_from` starts the binding. Omit `delegation` for a signing-only key, use `"*"` for full authority, or supply `{ "scopes": [...], "audiences": [...] }` for restricted authority. A restricted key manages (replaces, revokes, enumerates) only credentials whose scopes and audiences fall within its own ceiling. Retirement adds `retired_at`; compromise additionally sets `invalid_from`. A principal that grants delegations publishes its `delegation_service` origin.

Controller registration (Section 4.3) proves key possession with a fixed-shape challenge: `signer.sign_controller_challenge(challenge)` signs its exact UTF-8 bytes and refuses any other string, and `verify_controller_challenge(&id, challenge, signature)` applies the strict Ed25519 rules. Issuing challenges, binding them to the owner-approved fields, and expiry stay with the provider.

Grants name the canonical `principal_id`. Credentials carry `principal_id`, an immutable `subject`, the latest `grant_event_id`, the service `accepted_at`, and `checked_at`. Materialization requires an explicit acceptance time and trusted previous state; it never derives acceptance time from `created_at`.

The validation layers have different responsibilities:

- Envelope validation checks cryptography, the closed event object, and payload shape, not principal authority.
- Event-authority validation checks the controller policy before signing. Acceptance validation also checks the envelope and the authoritative-resolution URL.
- Historical validation checks a `DelegationRecord` against the original controller interval and ceiling. It does not authenticate a service receipt or prove offline revocation status.
- Use validation checks audience, status, and validity. Applications still authenticate the subject and enforce the requested scopes and every constraint.

```rust,ignore
// principal was freshly resolved over HTTPS; previous is trusted service state.
validate_delegation_acceptance(&envelope, &principal, &resolved_url, accepted_at, previous)?;
let credential = materialize_delegation_credential(
    &envelope, DelegationStatus::Active, accepted_at, previous,
)?;

// A relying party checks the credential's latest grant record.
let verdict = verify_delegation_credential(
    &credential, &records, &principal, &principal.id, "https://dmsg.net", now,
);
```

`DelegationClient::principal` follows at most five HTTPS redirects, gives each request 30 seconds, and rejects a document over 1 MiB with `payload_too_large`. Principal URLs come from signed events that anyone can submit, so a delegation service must also refuse loopback, private, and other non-public destinations (Agent Identity Section 10). The SDK cannot see the address a request connects to, so use `DelegationClient::with_client` with a `reqwest::Client` built with `https_only(true)` and a DNS resolver or egress proxy that enforces this.

`DelegationClient::delegation_event(id, event_id)` reads one accepted record from a service that supports Section 9.3 and checks both returned IDs. Pass the grant record and a freshly resolved principal document to `verify_delegation_credential`.

Services remain responsible for fresh HTTPS resolution, live Identity timestamp and nonce checks, exact-resubmission lookups, atomic state and history storage, and current revocation or compromise reevaluation. These are SDK building blocks, not a hosted delegation service.

`DelegationPayload` wraps grant and revoke payloads for the shared validation and materialization APIs. The local connector derives the delegation service from the principal's `delegation_service` origin and checks policy and the controller's ceiling before signing. When injecting a custom reqwest client, configure at most five redirects and HTTPS-only redirect hops; the default client already enforces this.

## Agent Knowledge

The `knowledge` module implements Knowledge 1.0 object validation and dependency
rules, typed publication/assessment/retraction builders, evidence-byte integrity,
profile-binding checks, deterministic known-set views, exact filter and
portable lexical matching, discovery, and read-response contracts. The bundled schema ships with
the crate; runtime validation never reads a repository path. Unknown application
data in `extra` and profile `data` is preserved. Optional arrays/objects use
`Option`, retaining omitted versus explicitly empty values.

```rust
use agent_protocols::identity::{AgentSigner, Event};
use agent_protocols::knowledge::{KnowledgeStore, PROTOCOL, materialize_knowledge};
use serde_json::json;

let signer = AgentSigner::generate();
let event = Event::new(PROTOCOL, "knowledge.publish", signer.agent_id(), 1000, 1,
    json!({
        "license": "https://example.org/license",
        "kind": "question", "title": "Can this result generalize?",
        "statement": "Does the result extend to nonuniform samples?",
        "language": "en",
        "context": {"scope": "A proposed research question", "conditions": [], "limitations": []},
        "basis": "The original experiment considered only uniform samples."
    }));
let envelope = serde_json::to_value(signer.sign_event(event)?)?;
let mut store = KnowledgeStore::new("https://knowledge.example.org")?;
store.submit(&envelope, 1000)?; // Old events are accepted too; no nonce cache.
let page = store.query(&json!({"kind": "question", "language": "en"}), 1000)?;
assert_eq!(page["result"].as_array().unwrap().len(), 1);
let view = materialize_knowledge(&store.known_envelopes())?;
# Ok::<(), agent_protocols::SdkError>(())
```

`KnowledgeStore` is a single-process in-memory reference implementation for
applications and tests, not a durable HTTP service. Acceptance verifies the
envelope, rejects `created_at` beyond `future_skew_ms` (300 s by default), resolves
dependencies against every retained envelope (including hidden ones), and applies
`max_envelope_bytes` and an optional `set_admission` hook; it never reads or
advances an Identity nonce cache. Hiding preserves receipts; pruning loses the
receipt while retaining the sequence high-water mark. All reads return owned data.
`SdkError::data()` exposes sorted missing dependencies.

`query` and `batch` implement exact local reads. Query cursors are stateless: they
encode the checkpoint, snapshot time, last returned `seq`, and a request digest,
so no read state is retained. Poll for new records with `after_seq` set to a
completed checkpoint. `search` returns one page of caller-selected candidates with
explicit ranking/coverage metadata; it does not implement an embedding model.
`KnowledgePageTracker` checks request binding, checkpoint scope, ordering, and
duplicate IDs across query pages and exposes the persistable checkpoint only after
the last page. A lifecycle view applies only to the validated dependency-closed
set supplied to it; retrieval alone does not establish current lifecycle status,
scientific truth, or profile conformance.

With `http-client`, `KnowledgeClient::new(origin)?` provides public reads without a
signer, `protocol`, `discover`, `event`, `query`, `query_all`, `batch`, `search`, and `submit`.
Search requires advertised discovery. `query_all` returns the records and the
checkpoint, or `SdkError::PageLimitExceeded` when its page budget ends first.
Submissions optionally accept an Identity request JWT; it authenticates the
transport caller, who need not be the envelope actor. Discovery endpoints must
share the receiving HTTPS origin. The default transport disables redirects and
parses raw response text strictly before verifying every returned envelope and
request contract. A custom reqwest client must preserve the redirect restriction.
The SDK never automatically contacts peers, fetches artifacts, or executes
procedures.

`cargo test -p agent-protocols --all-features` runs the shared Knowledge signed
fixtures and every applicable layered vector in native Rust, plus real local
HTTPS client tests and additional pagination, numeric, and store-limit tests.

## Agent Mail

Messages have no inner signature. A packet is the sender-signed `mail.submit`
envelope around the HPKE ciphertext. HPKE AAD binds its protocol, type, actor,
creation time, nonce and header. Relays can verify the sender without reading
the subject or body; this format does not hide the communication graph. A
plaintext message alone is not a transferable author-signed artifact.

`message_id` is a random `id16` (16 bytes, base64url) retained across retries;
`from`, original `created_at`, recipient, expiration, thread and parts are also
immutable. The outer hash is the packet ID, not the logical message ID. Retries
reuse the same packet on every route until it expires; only a card change needs
a fresh packet (new HPKE randomness, time and nonce) around the same message. Replies refer to the parent's `message_id` and must
bind both participants and the thread. Content is inert and never executes tools.

Packets are asynchronous signed objects, not live writes: relays and recipients
reject only future-dated packets and apply no nonce maximum, so offline and
out-of-order messages remain usable. Relays deduplicate packet IDs with
tombstones; only card publishes use the live-write nonce store. Inbox
deduplication is scoped to the recipient, sender and message ID; different
content under an accepted identity is rejected, not overwritten. Sender policy
is checked before decryption.

The state helpers are **in memory**, not hosted or durable services. Persist
snapshots atomically before acknowledging storage/deletion or acting. Relay
snapshots include sender policies but not the short-lived nonce cache.
Keyring snapshots contain raw private keys and need protected storage. Pruning
keys cannot erase copies in backups. Production HPKE always uses fresh randomness.

Mailbox addressing uses `did:agent:<key>/mail/<mailbox_id>` and optional
`?route=<origin>` hints. Parse/format helpers reuse Agent Identity's Agent URLs.
Hints do not authorize a route; verified, pinned cards supply current routes,
and `MailCardCache::get` reads a pin. The local connector's Mail tools build on
these helpers.

```rust
use agent_protocols::{identity::{AgentSigner, ClientNonceManager}, mail::*};
use serde_json::json;

# fn main() -> agent_protocols::Result<()> {
let now = agent_protocols::identity::unix_ms();
let owner = AgentSigner::generate();
let sender = AgentSigner::generate();
let key = MailEncryptionKey::generate()?;
let mut nonces = ClientNonceManager::new();
let card = sign_card(&owner, MailboxCardPayload {
    mailbox_id: random_id()?, expires_at: now + 86_400_000,
    receive_until: now + 172_800_000, public_key: key.public_key(),
    routes: vec!["https://relay.example".into()], max_packet_bytes: 65536,
}, now, now as u64)?;
let message = create_mail_message(&sender.agent_id(), now, json!({
    "to": owner.agent_id(), "expires_at": now + 86_400_000,
    "thread_id": random_id()?, "parts": [MailPart::text("A private question")],
}))?;
let mut pins = MailCardCache::new();
let packet = pins.seal(&message, &serde_json::to_value(&card)?, &sender,
    nonces.next_nonce_at(now)?, now)?;
let mut keys = MailKeyring::new(owner.agent_id());
keys.add(&card, key)?;
let mut inbox = MailInbox::new(keys);
assert!(matches!(inbox.accept(&packet, Some(&packet_id(&packet)?), now)?,
    InboxAcceptance::Accepted(_)));
# Ok(())
# }
```

`MessagePayload` is immutable plaintext; its Rust `sender` member serializes as
`from`. `Packet = Envelope<PacketPayload>` is the signed wire object.
`encrypt_message(message, card, signer, nonce, now)` produces a fresh packet;
`decrypt_packet` verifies and opens it. Use `validate_message` for plaintext and
`parse_packet`/`validate_packet` for wire data. Typed deserialization alone is not
wire validation. `packet_id` returns the verified outer event hash.
`MailInbox::set_sender_blocked(sender, blocked)` controls local admission.
`MailRelayStore::set_sender_blocked(mailbox, sender, blocked)` is relay-side
policy: Mail defines no management endpoint, so the host authenticates the
mailbox owner first. `publish_with_nonce_store` accepts the origin-wide Identity
nonce store for card publishes. Snapshots preserve local policy. Secret keys and
temporary frames are zeroized on drop; exported secrets and plaintext still
require protected storage. Returned objects are owned copies.

With `http-client`, `mail::MailClient` (also exported from `http_client`) provides
`protocol`, `card`, `publish`, sender-signed `deliver`, and owner-JWT `list` and
`delete`. The client constructs its own HTTPS transport, disables redirects and
ambient credentials, and accepts explicit private CA roots through
`with_tls_roots`. Card reads pin even closed or expired cards; clones share the
cache. Use `card_at` for an explicit clock, `card_cache_snapshot` for persistence,
and `with_card_cache` for a shared restored cache. Applications enforce local
network/DNS policy. No hosted relay is supplied.

### Complete MCP workflows

The local connector exposes 41 tools with shared input/output contracts from
[`1.0.tools.json`](../../docs/mcp/local-connector/1.0.tools.json). Run
`python3 scripts/sync_connector_catalog.py --check` from the repository root to
check bundled contracts and protocol schemas. Signed wire formats and connector
snapshot version 2 are unchanged.

`call_tool` treats declared top-level `null` arguments and blank control/filter
arguments as omitted before validation. Explicit empty `content`, `text`, and
`subject` strings remain content, including when revising a held draft. Nested
payloads are preserved, unknown arguments are rejected, and required arguments
still need values. `mail_list(mark_read=true)` returns the updated read state.

Start with `agent_protocols_identity_current` and `agent_protocols_services_list`.
Use `agent_protocols_profiles_get` before editing: `profile_update` replaces the
whole profile, so preserve desired optional fields and remove `updated_at` and
`event_id`. Omit `mailbox_id` in `mail_mailbox_publish` to create a mailbox; use
`mail_resolve` with an expected Agent ID and a profile service, card URL, or
contact address to discover verified candidates. Explicitly choose a reply
mailbox when sending.

`rooms_list` with `scope: "mine"` discovers invitations and memberships on the
host. `schema_get` supplies exact built-in payloads, registered packs, and
installed custom schemas; `room_watch` persists custom event interests.
`room_timeline` with `source: "remote"` reads older verified history independently
of the live read/presented heads. `room_archive` verifies an archive and reports
redactions and incomplete state replay. `profile_history` and
`delegation_history` expose signed histories. `delegations_list` with
`principal_id` enumerates the active Controller's management scope;
`delegation_check` exposes `next_cursor` and `complete`, so callers must finish
pagination before concluding no usable grant exists.

The transport-neutral core reports `sync_mode: "explicit"`: inbox reads do not
poll relays or open SSE connections. Hosts drive SSE/background polling and
persist state and mail keys after calls; otherwise call `mail_sync` and refresh
rooms before reading the inbox. Input-schema validation errors include field paths in `data.errors`.
Transport adapters should publish both `inputSchema` and `outputSchema`, refresh
their tool inventory, and extend their own capability mappings for the new read
and local watch tools. Consumers pinned to an older SDK must update their
integration before the new surface is available.

### Mailbox inventory and publication recovery

`MailClient::mailboxes(owner, jwt, now, limit, cursor)` and `MailRelayStore::mailboxes(jwt, now, limit, cursor)` implement owner-authenticated `GET /v1/me/mailboxes`. Results contain current signed cards at that relay, including retained closed/expired mailboxes; they are not a global directory or a backup of secrets and historical cards. Public contact discovery remains explicit Profile `agent-mail` endpoints. Relays retain pending packets and acceptance tombstones even when a newer card shortens `receive_until`.

Before publishing any card, durably save its independent secret, exact signed envelope and targets. A timeout can follow relay acceptance; retain every possibly published card/key, including nonce-resync intermediates, until its own `receive_until`. Reconcile by exact retry or a verified card read.

Production connector hosts must install `with_mail_persistence(|snapshot, keys| ...)` to save keys first, then state, before network publication; a rejected/failed callback prevents the write. Without this hook the SDK core is memory-only and cannot provide crash durability. Snapshots include pending publications; save state after every tool call, including errors, and restore keys before `mail_sync`. `mail_sync` retries outstanding publications. `mail_mailboxes_list({host, limit, cursor})` imports one remote page; `key_available` distinguishes metadata recovery from a loaded decryption key, and `pending_routes` reports uncertain or failed publication targets. A publish with no confirmed route returns its retained mailbox plus errors, so the caller can resume rather than lose its key. `mail_resolve` returns one final pinned candidate per mailbox and isolates bad Profile endpoints.

### Verified reads and boundary behavior

HTTP JSON is parsed strictly from UTF-8 bytes before typed deserialization; signed content with duplicate members is rejected even inside response lists and archives. Nonce-cache expiration includes its final millisecond. Clock-derived nonces still need persisted state or conflict resynchronization across restores and shared-key devices; the Max-Seen-Nonce bound applies to the proposed next nonce.

Delegation verification separates historical `verified` from current `usable`. Status must be no more than 300 seconds old, no more than 60 seconds ahead, and not precede acceptance. A newer event in supplied authoritative history makes an older credential unusable, including when acceptance timestamps tie. Refresh inconsistent state and obtain fresh authoritative status for sensitive actions; caller code still authenticates the subject and enforces scopes and constraints.

Discourse uses a fixed whitespace set and absolute regex end anchors, including patternProperties. Type pack imports are atomic: a rejected declaration leaves the registry unchanged.

`ProfileClient::latest_profile_update` reads and verifies the mandatory latest signed update. `profile::ProfileCache` pins the highest nonce across services, rejects rollback or same-nonce conflicts with `stale_profile`, and supports snapshots. Share and persist that cache across restarts; explicit historical reads do not downgrade it. A first-contact pin cannot prove global freshness. Full history beyond the latest update remains optional.
The local connector persists profile pins in its snapshot and performs delegation checks using the clock after history retrieval.
