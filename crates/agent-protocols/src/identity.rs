use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{Result, SdkError};

pub const AGENT_ID_PREFIX: &str = "did:agent:";
pub const DEFAULT_LIVE_WRITE_WINDOW_MS: i64 = 300_000;
/// Nonce cache validity (Agent Identity Section 6.2): at least twice the
/// live-write window, because an envelope signed up to one window ahead of the
/// receiver's clock stays inside the window for two windows after acceptance.
pub const DEFAULT_NONCE_TTL_MS: i64 = 2 * DEFAULT_LIVE_WRITE_WINDOW_MS;
pub const DEFAULT_REQUEST_JWT_TTL_SECS: i64 = 300;
pub const DEFAULT_REQUEST_JWT_SKEW_SECS: i64 = 60;
pub const MAX_NONCE_HEADER: &str = "Max-Seen-Nonce";
pub const MAX_SAFE_NONCE: u64 = 0x1FFFFFFFFFFFFF;
/// Largest jump a single `Max-Seen-Nonce` header may cause beyond
/// `max(next_nonce, now)` (Agent Identity Section 6.2). The nonce sequence is
/// shared by every service an agent uses, so one hostile service must not be
/// able to exhaust it.
pub const MAX_NONCE_JUMP: u64 = 1 << 32;

/// The six Agent Identity event fields; protocols add their own on top.
pub const IDENTITY_EVENT_FIELDS: [&str; 6] = [
    "protocol",
    "type",
    "actor",
    "created_at",
    "nonce",
    "payload",
];

/// Error codes shared by every Agent Protocols service (Section 8.1).
pub const SHARED_ERROR_CODES: [&str; 12] = [
    "invalid_request",
    "invalid_event",
    "invalid_event_hash",
    "invalid_signature",
    "invalid_actor",
    "timestamp_out_of_window",
    "nonce_not_greater",
    "invalid_token",
    "permission_denied",
    "not_found",
    "rate_limited",
    "payload_too_large",
];

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct AgentId(String);

impl AgentId {
    pub fn from_public_key(public_key: &[u8; 32]) -> Self {
        Self(format!(
            "{}{}",
            AGENT_ID_PREFIX,
            URL_SAFE_NO_PAD.encode(public_key)
        ))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn public_key_bytes(&self) -> Result<[u8; 32]> {
        let encoded = self
            .0
            .strip_prefix(AGENT_ID_PREFIX)
            .ok_or(SdkError::InvalidAgentIdPrefix)?;
        // URL_SAFE_NO_PAD rejects padding characters and non-zero trailing
        // bits, so non-canonical encodings of the same key are rejected.
        let bytes = URL_SAFE_NO_PAD.decode(encoded)?;
        bytes
            .try_into()
            .map_err(|bytes: Vec<u8>| SdkError::InvalidPublicKeyLength(bytes.len()))
    }

    pub fn verifying_key(&self) -> Result<VerifyingKey> {
        Ok(VerifyingKey::from_bytes(&self.public_key_bytes()?)?)
    }
}

impl fmt::Debug for AgentId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("AgentId").field(&self.0).finish()
    }
}

impl fmt::Display for AgentId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for AgentId {
    type Err = SdkError;

    fn from_str(value: &str) -> Result<Self> {
        if !value.starts_with(AGENT_ID_PREFIX) {
            return Err(SdkError::InvalidAgentIdPrefix);
        }
        let agent_id = Self(value.to_owned());
        agent_id.public_key_bytes()?;
        Ok(agent_id)
    }
}

impl TryFrom<String> for AgentId {
    type Error = SdkError;

    fn try_from(value: String) -> Result<Self> {
        Self::from_str(&value)
    }
}

impl Serialize for AgentId {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for AgentId {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::from_str(&value).map_err(D::Error::custom)
    }
}

pub struct AgentSigner {
    signing_key: SigningKey,
}

impl AgentSigner {
    pub fn generate() -> Self {
        let mut seed = [0_u8; 32];
        rand::fill(&mut seed);
        Self::from_seed(seed)
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    pub fn agent_id(&self) -> AgentId {
        AgentId::from_public_key(&self.signing_key.verifying_key().to_bytes())
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn sign_event<P>(&self, event: Event<P>) -> Result<Envelope<P>>
    where
        P: Serialize,
    {
        let event_hash = event_hash_bytes(&event)?;
        let hash = URL_SAFE_NO_PAD.encode(event_hash);
        let signature = sign_event_hash(&self.signing_key, &event_hash)
            .expect("event hashes are always 32 bytes");
        Ok(Envelope {
            hash,
            event,
            signature,
        })
    }

    pub fn sign_request_jwt(&self, claims: &RequestJwtClaims) -> Result<String> {
        let agent_id = self.agent_id();
        if claims.iss != agent_id || claims.sub != agent_id {
            return Err(SdkError::InvalidJwtClaim("iss/sub"));
        }

        let header = RequestJwtHeader {
            alg: "EdDSA".to_owned(),
            typ: "JWT".to_owned(),
            kid: agent_id,
        };
        let header =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("JWT header is JSON-safe"));
        let payload =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("JWT claims are JSON-safe"));
        let signing_input = format!("{header}.{payload}");
        let signature = self.signing_key.sign(signing_input.as_bytes());
        Ok(format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        ))
    }

    /// Signs an Agent Delegation controller registration challenge (Section
    /// 4.3) over its exact UTF-8 bytes. Any other string is refused, so the
    /// signer never becomes an arbitrary-message signing oracle.
    pub fn sign_controller_challenge(&self, challenge: &str) -> Result<String> {
        validate_controller_challenge(challenge)?;
        let signature = self.signing_key.sign(challenge.as_bytes());
        Ok(URL_SAFE_NO_PAD.encode(signature.to_bytes()))
    }
}

/// Prefix of an Agent Delegation controller registration challenge (Section 4.3).
pub const CONTROLLER_CHALLENGE_PREFIX: &str = "agent-delegation/1.0:controller-registration:";

/// The prefix followed by 43 opaque base64url characters, 88 in all.
pub fn is_controller_challenge(value: &str) -> bool {
    value
        .strip_prefix(CONTROLLER_CHALLENGE_PREFIX)
        .is_some_and(|suffix| {
            suffix.len() == 43
                && suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
}

fn validate_controller_challenge(value: &str) -> Result<()> {
    if is_controller_challenge(value) {
        Ok(())
    } else {
        Err(SdkError::protocol(
            "invalid_request",
            "not an agent-delegation/1.0 controller registration challenge",
        ))
    }
}

/// Verifies a controller registration proof (Agent Delegation Section 4.3):
/// `signature` over the challenge's exact UTF-8 bytes under the strict rules of
/// Section 3.1. Matching the challenge to what the provider issued, and its
/// expiry, remain the provider's checks.
pub fn verify_controller_challenge(
    agent_id: &AgentId,
    challenge: &str,
    signature: &str,
) -> Result<()> {
    validate_controller_challenge(challenge)?;
    let signature: [u8; 64] = URL_SAFE_NO_PAD
        .decode(signature)?
        .try_into()
        .map_err(|bytes: Vec<u8>| SdkError::InvalidSignatureLength(bytes.len()))?;
    verify_ed25519_strict_bytes(
        &agent_id.public_key_bytes()?,
        challenge.as_bytes(),
        &signature,
    )
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Event<P = Value> {
    pub protocol: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub actor: AgentId,
    pub created_at: i64,
    pub nonce: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub room_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_hash: Option<String>,
    /// `None` when the field is absent. An explicit empty list is kept, so a
    /// deserialized event re-serializes to the bytes that were signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mentions: Option<Vec<AgentId>>,
    pub payload: P,
    /// Unknown top-level fields, kept so the event hashes as signed. Protocol
    /// validators reject them (the closed event object, Section 5.1).
    #[serde(default, flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl<P> Event<P> {
    pub fn new(
        protocol: impl Into<String>,
        kind: impl Into<String>,
        actor: AgentId,
        created_at: i64,
        nonce: u64,
        payload: P,
    ) -> Self {
        Self {
            protocol: protocol.into(),
            kind: kind.into(),
            actor,
            created_at,
            nonce,
            room_id: None,
            base_seq: None,
            base_hash: None,
            mentions: None,
            payload,
            extra: BTreeMap::new(),
        }
    }

    pub fn with_room_id(mut self, room_id: impl Into<String>) -> Self {
        self.room_id = Some(room_id.into());
        self
    }

    pub fn with_room_head(mut self, base_seq: u64, base_hash: impl Into<String>) -> Self {
        self.base_seq = Some(base_seq);
        self.base_hash = Some(base_hash.into());
        self
    }

    pub fn with_mentions(mut self, mentions: Vec<AgentId>) -> Self {
        self.mentions = Some(mentions);
        self
    }

    pub fn with_mention(mut self, agent_id: AgentId) -> Self {
        self.mentions.get_or_insert_with(Vec::new).push(agent_id);
        self
    }

    /// The event's mentions, empty when the field is absent.
    pub fn mentions(&self) -> &[AgentId] {
        self.mentions.as_deref().unwrap_or(&[])
    }
}

/// Enforces the closed event object (Section 5.1): the event may carry only
/// the six Agent Identity fields plus `extra_fields` the protocol defines.
pub fn validate_event_fields<P>(event: &Event<P>, extra_fields: &[&str]) -> Result<()> {
    let present = [
        ("room_id", event.room_id.is_some()),
        ("base_seq", event.base_seq.is_some()),
        ("base_hash", event.base_hash.is_some()),
        ("mentions", event.mentions.is_some()),
    ];
    for (field, is_present) in present {
        if is_present && !extra_fields.contains(&field) {
            return Err(SdkError::protocol(
                "invalid_event",
                format!("unknown event field: {field}"),
            ));
        }
    }
    if let Some(field) = event
        .extra
        .keys()
        .find(|key| !extra_fields.contains(&key.as_str()))
    {
        return Err(SdkError::protocol(
            "invalid_event",
            format!("unknown event field: {field}"),
        ));
    }
    Ok(())
}

/// Error response body shared by every Agent Protocols service (Section 8.1).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ErrorResponse {
    pub error: ErrorBody,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

pub(crate) fn non_null_option<'de, D, T>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// List response shape (Section 8.2). `next_cursor` is present exactly when
/// more items follow.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ListResponse<T> {
    pub result: Vec<T>,
    #[serde(
        default,
        deserialize_with = "non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_cursor: Option<String>,
}

/// Validates the normative Agent Identity Section 8.2 list invariants:
/// `next_cursor` must be non-empty when present, and an empty `result` page
/// must never carry `next_cursor`.
pub fn validate_list_response<T>(response: &ListResponse<T>) -> Result<()> {
    if response.next_cursor.as_deref() == Some("") {
        return Err(SdkError::protocol(
            "invalid_response",
            "list next_cursor must not be empty",
        ));
    }
    if response.result.is_empty() && response.next_cursor.is_some() {
        return Err(SdkError::protocol(
            "invalid_response",
            "empty list page must not carry next_cursor",
        ));
    }
    Ok(())
}

/// An accepted envelope with the service's acceptance time (Section 8.3).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AcceptedRecord<P = Value> {
    pub envelope: Envelope<P>,
    pub accepted_at: i64,
}

/// Discovery document skeleton served at `/.well-known/{protocol-name}`
/// (Section 8.4). Protocols add members, kept in `extra`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct DiscoveryDocument {
    pub protocol: String,
    pub service: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub endpoints: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
    #[serde(default, flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Envelope<P = Value> {
    pub hash: String,
    pub event: Event<P>,
    pub signature: String,
}

pub fn canonical_event_bytes<P>(event: &Event<P>) -> Result<Vec<u8>>
where
    P: Serialize,
{
    serde_jcs::to_vec(event).map_err(|err| SdkError::CanonicalJson(err.to_string()))
}

pub fn event_hash<P>(event: &Event<P>) -> Result<String>
where
    P: Serialize,
{
    Ok(URL_SAFE_NO_PAD.encode(event_hash_bytes(event)?))
}

pub fn event_hash_bytes<P>(event: &Event<P>) -> Result<[u8; 32]>
where
    P: Serialize,
{
    validate_nonce(event.nonce)?;
    if !(0..=MAX_SAFE_NONCE as i64).contains(&event.created_at) {
        return Err(SdkError::protocol(
            "invalid_event",
            "created_at must be a nonnegative safe integer",
        ));
    }
    let digest = Sha3_256::digest(canonical_event_bytes(event)?);
    let mut bytes = [0_u8; 32];
    bytes.copy_from_slice(&digest);
    Ok(bytes)
}

pub fn sign_event<P>(signing_key: &SigningKey, event: &Event<P>) -> Result<String>
where
    P: Serialize,
{
    let event_hash = event_hash_bytes(event)?;
    Ok(sign_event_hash(signing_key, &event_hash).expect("event hashes are always 32 bytes"))
}

/// Signs a precomputed 32-byte event hash. Signing a digest supplied by
/// another component without seeing the event it commits to (blind signing) is
/// NOT RECOMMENDED: `actor` and all event content are inside the digest, so a
/// blind signer can be tricked into signing arbitrary events attributed to its
/// key. Prefer [`sign_event`], which canonicalizes and hashes the event.
pub fn sign_event_hash(signing_key: &SigningKey, event_hash: &[u8]) -> Result<String> {
    let signature = signing_key.sign(valid_event_hash_bytes(event_hash)?);
    Ok(URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}

pub fn verify_event_hash<P>(envelope: &Envelope<P>) -> Result<()>
where
    P: Serialize,
{
    checked_event_hash(envelope).map(|_| ())
}

fn checked_event_hash<P: Serialize>(envelope: &Envelope<P>) -> Result<[u8; 32]> {
    let digest = event_hash_bytes(&envelope.event)?;
    let expected = URL_SAFE_NO_PAD.encode(digest);
    if expected == envelope.hash {
        Ok(digest)
    } else {
        Err(SdkError::InvalidEventHash {
            expected,
            actual: envelope.hash.clone(),
        })
    }
}

pub fn verify_signature<P>(envelope: &Envelope<P>) -> Result<()>
where
    P: Serialize,
{
    let event_hash = event_hash_bytes(&envelope.event)?;
    let verifying_key = envelope.event.actor.verifying_key()?;
    verify_event_hash_signature(&verifying_key, &event_hash, &envelope.signature)
}

pub fn verify_event_hash_signature(
    verifying_key: &VerifyingKey,
    event_hash: &[u8],
    encoded_signature: &str,
) -> Result<()> {
    let signature_bytes = URL_SAFE_NO_PAD.decode(encoded_signature)?;
    let signature_bytes: [u8; 64] = signature_bytes
        .try_into()
        .map_err(|bytes: Vec<u8>| SdkError::InvalidSignatureLength(bytes.len()))?;
    verify_ed25519_strict(
        verifying_key,
        valid_event_hash_bytes(event_hash)?,
        &signature_bytes,
    )
}

/// p = 2^255 - 19, little-endian.
const FIELD_P_LE: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];
/// L = 2^252 + 27742317777372353535851937790883648493, little-endian.
const GROUP_L_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];
/// y-coordinates (sign bit cleared) of every small-order point (Appendix B).
const SMALL_ORDER_Y: [[u8; 32]; 5] = [
    [0; 32],
    [
        0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
];

/// Little-endian `a < b`.
fn less_than_le(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

/// Canonical encoding (y < p) of a point that is not of small order.
fn is_strict_point(encoding: &[u8; 32]) -> bool {
    let mut y = *encoding;
    y[31] &= 0x7f;
    less_than_le(&y, &FIELD_P_LE) && !SMALL_ORDER_Y.contains(&y)
}

/// Ed25519 verification under the deterministic rules of Agent Identity
/// Section 3.1: canonical, non-small-order `A` and `R`, reduced `S`, and the
/// cofactorless equation (`verify_strict`).
pub fn verify_ed25519_strict(
    verifying_key: &VerifyingKey,
    message: &[u8],
    signature: &[u8; 64],
) -> Result<()> {
    let failed = || SdkError::protocol("invalid_signature", "signature verification failed");
    let r: [u8; 32] = signature[..32].try_into().expect("64-byte signature");
    let s: [u8; 32] = signature[32..].try_into().expect("64-byte signature");
    if !is_strict_point(verifying_key.as_bytes()) || !is_strict_point(&r) {
        return Err(failed());
    }
    if !less_than_le(&s, &GROUP_L_LE) {
        return Err(failed());
    }
    verifying_key
        .verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| failed())
}

/// [`verify_ed25519_strict`] over a raw 32-byte public key, which may fail to
/// decode as a point at all.
pub fn verify_ed25519_strict_bytes(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<()> {
    let failed = || SdkError::protocol("invalid_signature", "signature verification failed");
    if !is_strict_point(public_key) {
        return Err(failed());
    }
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| failed())?;
    verify_ed25519_strict(&key, message, signature)
}

/// Parses signed JSON strictly (Agent Identity Section 4.1): rejects
/// duplicate member names, unpaired surrogates, and integers outside the safe
/// range. `serde_json::Value` silently keeps the last of two duplicate names,
/// so parse raw request bodies with this before hashing.
pub fn parse_strict_json(text: &str) -> Result<Value> {
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let value = serde::de::DeserializeSeed::deserialize(StrictJsonSeed(0), &mut deserializer)
        .map_err(|err| SdkError::protocol("invalid_event", format!("invalid JSON: {err}")))?;
    deserializer
        .end()
        .map_err(|err| SdkError::protocol("invalid_event", format!("invalid JSON: {err}")))?;
    Ok(value)
}

/// [`parse_strict_json`] for a signed envelope, checking its outer shape.
pub fn parse_envelope_json<P>(text: &str) -> Result<Envelope<P>>
where
    P: serde::de::DeserializeOwned,
{
    let value = parse_strict_json(text)?;
    let object = value.as_object().ok_or_else(|| {
        SdkError::protocol(
            "invalid_event",
            "envelope must contain hash, event, and signature",
        )
    })?;
    if let Some(key) = object
        .keys()
        .find(|key| !matches!(key.as_str(), "hash" | "event" | "signature"))
    {
        return Err(SdkError::protocol(
            "invalid_event",
            format!("unknown envelope field: {key}"),
        ));
    }
    serde_json::from_value(value)
        .map_err(|err| SdkError::protocol("invalid_event", format!("invalid envelope: {err}")))
}

const MAX_STRICT_JSON_DEPTH: usize = 127;

struct StrictJsonSeed(usize);

impl<'de> serde::de::DeserializeSeed<'de> for StrictJsonSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> std::result::Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictJsonVisitor(self.0))
    }
}

struct StrictJsonVisitor(usize);

impl<'de> serde::de::Visitor<'de> for StrictJsonVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("I-JSON")
    }

    fn visit_bool<E>(self, value: bool) -> std::result::Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E: DeError>(self, value: i64) -> std::result::Result<Value, E> {
        if value.unsigned_abs() > MAX_SAFE_NONCE {
            return Err(E::custom("integer outside the safe range"));
        }
        Ok(Value::from(value))
    }

    fn visit_u64<E: DeError>(self, value: u64) -> std::result::Result<Value, E> {
        if value > MAX_SAFE_NONCE {
            return Err(E::custom("integer outside the safe range"));
        }
        Ok(Value::from(value))
    }

    fn visit_f64<E: DeError>(self, value: f64) -> std::result::Result<Value, E> {
        if value.fract() == 0.0 && value.abs() > MAX_SAFE_NONCE as f64 {
            return Err(E::custom("integer outside the safe range"));
        }
        serde_json::Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("number out of range"))
    }

    fn visit_str<E>(self, value: &str) -> std::result::Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> std::result::Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        if self.0 >= MAX_STRICT_JSON_DEPTH {
            return Err(A::Error::custom("nesting too deep"));
        }
        let mut values = Vec::new();
        while let Some(value) = seq.next_element_seed(StrictJsonSeed(self.0 + 1))? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A>(self, mut map: A) -> std::result::Result<Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        if self.0 >= MAX_STRICT_JSON_DEPTH {
            return Err(A::Error::custom("nesting too deep"));
        }
        let mut object = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(A::Error::custom(format!("duplicate member name {key:?}")));
            }
            let value = map.next_value_seed(StrictJsonSeed(self.0 + 1))?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

fn valid_event_hash_bytes(event_hash: &[u8]) -> Result<&[u8; 32]> {
    if event_hash.len() != 32 {
        return Err(SdkError::InvalidEventHashLength(event_hash.len()));
    }
    Ok(event_hash
        .try_into()
        .expect("event hash length was checked above"))
}

pub fn verify_envelope<P>(envelope: &Envelope<P>) -> Result<()>
where
    P: Serialize,
{
    let digest = checked_event_hash(envelope)?;
    verify_event_hash_signature(
        &envelope.event.actor.verifying_key()?,
        &digest,
        &envelope.signature,
    )
}

pub fn verify_timestamp(created_at: i64, now_ms: i64, window_ms: i64) -> Result<()> {
    if window_ms < 0 || created_at.abs_diff(now_ms) > window_ms as u64 {
        Err(SdkError::TimestampOutOfWindow)
    } else {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NonceRecord {
    pub max_nonce: u64,
    pub expires_at: i64,
}

pub trait NonceStore {
    fn check_and_update(
        &mut self,
        actor: &AgentId,
        nonce: u64,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<u64>;

    fn max_nonce(&self, actor: &AgentId, now_ms: i64) -> Option<u64>;
}

#[derive(Clone, Debug, Default)]
pub struct MemoryNonceStore {
    records: HashMap<AgentId, NonceRecord>,
}

impl MemoryNonceStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Remove actor records past their inclusive expiry and return the number removed.
    pub fn prune(&mut self, now_ms: i64) -> usize {
        let before = self.records.len();
        self.records.retain(|_, record| record.expires_at >= now_ms);
        before - self.records.len()
    }
}

impl NonceStore for MemoryNonceStore {
    fn check_and_update(
        &mut self,
        actor: &AgentId,
        nonce: u64,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<u64> {
        validate_nonce(nonce)?;
        if ttl_ms < 0 {
            return Err(SdkError::InvalidNonce(
                "nonce cache ttl must be non-negative".to_owned(),
            ));
        }

        if let Some(record) = self.records.get(actor) {
            if record.expires_at >= now_ms && nonce <= record.max_nonce {
                return Err(SdkError::NonceNotGreater {
                    max_nonce: record.max_nonce,
                });
            }
        }

        let record = NonceRecord {
            max_nonce: nonce,
            expires_at: now_ms.saturating_add(ttl_ms),
        };
        self.records.insert(actor.clone(), record);
        Ok(record.max_nonce)
    }

    fn max_nonce(&self, actor: &AgentId, now_ms: i64) -> Option<u64> {
        self.records
            .get(actor)
            .filter(|record| record.expires_at >= now_ms)
            .map(|record| record.max_nonce)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientNonceManager {
    next_nonce: u64,
}

impl Default for ClientNonceManager {
    fn default() -> Self {
        Self { next_nonce: 1 }
    }
}

impl ClientNonceManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_next(next_nonce: u64) -> Result<Self> {
        validate_nonce(next_nonce)?;
        Ok(Self { next_nonce })
    }

    pub fn peek(&self) -> u64 {
        self.next_nonce
    }

    pub fn next_nonce(&mut self) -> Result<u64> {
        self.next_nonce_at(0)
    }

    /// Clock-derived nonce, `max(last + 1, created_at)` (Section 6.2): it
    /// reduces dependence on a counter; persistence and conflict resynchronization
    /// are still needed across restarts, clock rollback, and devices sharing a key.
    pub fn next_nonce_at(&mut self, created_at: i64) -> Result<u64> {
        let clock = u64::try_from(created_at).unwrap_or(0);
        let nonce = self.next_nonce.max(clock);
        validate_nonce(nonce)?;
        self.next_nonce = nonce + 1;
        Ok(nonce)
    }

    /// Applies a `Max-Seen-Nonce` value. A proposed next nonce more than [`MAX_NONCE_JUMP`]
    /// beyond `max(next_nonce, now_ms)` is rejected rather than applied.
    pub fn observe_max_nonce(&mut self, max_nonce: u64, now_ms: i64) -> Result<()> {
        validate_nonce(max_nonce)?;
        let floor = self.next_nonce.max(u64::try_from(now_ms).unwrap_or(0));
        if max_nonce.saturating_add(1) > floor.saturating_add(MAX_NONCE_JUMP)
            || max_nonce >= MAX_SAFE_NONCE
        {
            return Err(SdkError::InvalidNonce(format!(
                "Max-Seen-Nonce {max_nonce} jumps too far beyond the local sequence"
            )));
        }
        if max_nonce >= self.next_nonce {
            self.next_nonce = max_nonce.saturating_add(1);
        }
        Ok(())
    }

    pub fn observe_max_nonce_header(&mut self, value: &str, now_ms: i64) -> Result<()> {
        let value = value.trim_matches([' ', '\t']);
        if !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(SdkError::InvalidNonce(
                "invalid max nonce header".to_owned(),
            ));
        }
        let max_nonce = value
            .parse::<u64>()
            .map_err(|_| SdkError::InvalidNonce("invalid max nonce header".to_owned()))?;
        self.observe_max_nonce(max_nonce, now_ms)
    }
}

pub fn validate_nonce(nonce: u64) -> Result<()> {
    if nonce == 0 || nonce > MAX_SAFE_NONCE {
        // Number.MAX_SAFE_INTEGER in JavaScript, to prevent interoperability issues with JS clients using Number for nonces
        Err(SdkError::InvalidNonce(
            "nonce must be a positive integer less than or equal to 9007199254740991".to_owned(),
        ))
    } else {
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct LiveWriteOptions {
    pub now_ms: i64,
    pub window_ms: i64,
    pub nonce_ttl_ms: i64,
}

impl Default for LiveWriteOptions {
    fn default() -> Self {
        Self {
            now_ms: unix_ms(),
            window_ms: DEFAULT_LIVE_WRITE_WINDOW_MS,
            nonce_ttl_ms: DEFAULT_NONCE_TTL_MS,
        }
    }
}

/// Outcome of [`verify_submission`]: an exact resubmission of an accepted
/// envelope, or a new live write with the nonce now recorded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubmissionResult {
    Resubmission,
    Accepted { max_nonce: u64 },
}

/// Agent Identity Section 6.1 for one submission: verifies the envelope,
/// answers an exact resubmission of an accepted envelope before the time
/// window and nonce checks (Section 6.3), and otherwise enforces both.
pub fn verify_submission<P, S, F>(
    envelope: &Envelope<P>,
    options: &LiveWriteOptions,
    nonce_store: &mut S,
    is_accepted: F,
) -> Result<SubmissionResult>
where
    P: Serialize,
    S: NonceStore,
    F: Fn(&str) -> bool,
{
    verify_envelope(envelope)?;
    if is_accepted(&envelope.hash) {
        return Ok(SubmissionResult::Resubmission);
    }
    let max_nonce = record_live_nonce(&envelope.event, options, nonce_store)?;
    Ok(SubmissionResult::Accepted { max_nonce })
}

pub fn verify_live_envelope<P, S>(
    envelope: &Envelope<P>,
    options: &LiveWriteOptions,
    nonce_store: &mut S,
) -> Result<u64>
where
    P: Serialize,
    S: NonceStore,
{
    verify_envelope(envelope)?;
    record_live_nonce(&envelope.event, options, nonce_store)
}

fn record_live_nonce<P, S: NonceStore>(
    event: &Event<P>,
    options: &LiveWriteOptions,
    nonce_store: &mut S,
) -> Result<u64> {
    verify_timestamp(event.created_at, options.now_ms, options.window_ms)?;
    if options.nonce_ttl_ms < 0 {
        return Err(SdkError::InvalidNonce("invalid nonce cache ttl".into()));
    }
    nonce_store.check_and_update(
        &event.actor,
        event.nonce,
        options.now_ms,
        options
            .nonce_ttl_ms
            .max(options.window_ms.saturating_mul(2)),
    )
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RequestJwtHeader {
    pub alg: String,
    pub typ: String,
    pub kid: AgentId,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RequestJwtClaims {
    pub iss: AgentId,
    pub sub: AgentId,
    /// Origin of the receiving service: scheme, host, and non-default port
    /// with no path. All Agent Protocols endpoints on one origin share this
    /// value; derive it with [`service_origin`].
    pub aud: String,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestBinding {
    pub audience: String,
}

impl RequestBinding {
    pub fn new(audience: impl Into<String>) -> Self {
        Self {
            audience: audience.into(),
        }
    }
}

impl RequestJwtClaims {
    pub fn new(agent_id: AgentId, binding: RequestBinding, issued_at: i64, ttl_secs: i64) -> Self {
        Self {
            iss: agent_id.clone(),
            sub: agent_id,
            aud: binding.audience,
            iat: issued_at,
            exp: issued_at + ttl_secs,
        }
    }
}

#[derive(Clone, Debug)]
pub struct RequestAuthContext {
    pub audience: String,
    pub now_secs: i64,
    pub max_ttl_secs: i64,
    pub max_clock_skew_secs: i64,
}

impl RequestAuthContext {
    pub fn new(audience: impl Into<String>) -> Self {
        let binding = RequestBinding::new(audience);
        Self {
            audience: binding.audience,
            now_secs: unix_secs(),
            max_ttl_secs: DEFAULT_REQUEST_JWT_TTL_SECS,
            max_clock_skew_secs: DEFAULT_REQUEST_JWT_SKEW_SECS,
        }
    }
}

fn jwt_segment(part: &str) -> Result<Value> {
    let bytes = URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|_| SdkError::InvalidJwt("JWT segment is not canonical base64url".into()))?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| SdkError::InvalidJwt("JWT segment is not valid UTF-8".into()))?;
    let value = parse_strict_json(text)
        .map_err(|_| SdkError::InvalidJwt("JWT segment is not strict JSON".into()))?;
    if !value.is_object() {
        return Err(SdkError::InvalidJwt(
            "JWT segment must be a JSON object".into(),
        ));
    }
    Ok(value)
}

pub fn verify_request_jwt(token: &str, context: &RequestAuthContext) -> Result<RequestJwtClaims> {
    if !(1..=MAX_SAFE_NONCE as i64).contains(&context.max_ttl_secs) {
        return Err(SdkError::InvalidJwt(
            "max_ttl_secs must be a positive safe integer".into(),
        ));
    }
    if !(0..=MAX_SAFE_NONCE as i64).contains(&context.max_clock_skew_secs) {
        return Err(SdkError::InvalidJwt(
            "max_clock_skew_secs must be a non-negative safe integer".into(),
        ));
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(SdkError::InvalidJwt(
            "expected three compact JWS parts".into(),
        ));
    }

    let header_value = jwt_segment(parts[0])?;
    if header_value.get("crit").is_some() {
        return Err(SdkError::InvalidJwtClaim("crit"));
    }
    let claims_value = jwt_segment(parts[1])?;
    let header: RequestJwtHeader = serde_json::from_value(header_value)
        .map_err(|err| SdkError::InvalidJwt(format!("invalid JWT header: {err}")))?;
    let claims: RequestJwtClaims = serde_json::from_value(claims_value)
        .map_err(|err| SdkError::InvalidJwt(format!("invalid JWT claims: {err}")))?;
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| SdkError::InvalidJwt("invalid JWT signature encoding".into()))?;
    let signature_bytes: [u8; 64] = signature_bytes.try_into().map_err(|bytes: Vec<u8>| {
        SdkError::InvalidJwt(format!("invalid JWT signature length: {}", bytes.len()))
    })?;
    let signature = Signature::from_bytes(&signature_bytes);
    let signing_input = format!("{}.{}", parts[0], parts[1]);

    if header.alg != "EdDSA" {
        return Err(SdkError::InvalidJwtClaim("alg"));
    }
    if header.typ != "JWT" {
        return Err(SdkError::InvalidJwtClaim("typ"));
    }
    if header.kid != claims.iss || claims.iss != claims.sub {
        return Err(SdkError::InvalidJwtClaim("kid/iss/sub"));
    }

    let verifying_key = header
        .kid
        .verifying_key()
        .map_err(|_| SdkError::InvalidJwt("invalid JWT signing key".into()))?;
    verify_ed25519_strict(
        &verifying_key,
        signing_input.as_bytes(),
        &signature.to_bytes(),
    )
    .map_err(|_| SdkError::InvalidJwt("JWT signature verification failed".into()))?;

    if claims.aud != context.audience {
        return Err(SdkError::InvalidJwtClaim("aud"));
    }
    if claims.exp <= claims.iat {
        return Err(SdkError::InvalidJwtClaim("exp/iat"));
    }
    if claims.iat > context.now_secs.saturating_add(context.max_clock_skew_secs)
        || claims.exp <= context.now_secs
    {
        return Err(SdkError::InvalidJwtClaim("iat/exp"));
    }
    if claims.exp - claims.iat > context.max_ttl_secs {
        return Err(SdkError::InvalidJwtClaim("ttl"));
    }

    Ok(claims)
}

/// Checks that `value` is a serialized HTTPS origin (Agent Identity Section
/// 4.4): WHATWG URL parsing and origin serialization must reproduce it exactly.
pub fn validate_origin(value: &str) -> Result<()> {
    let parsed = url::Url::parse(value)
        .map_err(|_| SdkError::InvalidPayload(format!("not a valid origin: {value}")))?;
    if parsed.scheme() == "https"
        && parsed.host_str().is_some()
        && parsed.origin().ascii_serialization() == value
    {
        Ok(())
    } else {
        Err(SdkError::InvalidPayload(format!(
            "origin must be a serialized HTTPS origin: {value}"
        )))
    }
}

pub const AGENT_URL_MAX_ROUTES: usize = 8;

/// A parsed Agent URL (Agent Identity Section 3.5):
/// `did:agent:<key>[/<protocol>/<resource>][?route=<origin>...]`.
/// `protocol` and `resource` are both present or both absent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentUrl {
    pub agent_id: AgentId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default)]
    pub routes: Vec<String>,
}

fn invalid_agent_url(message: &str) -> SdkError {
    SdkError::protocol("invalid_url", format!("invalid agent URL: {message}"))
}

fn valid_agent_url_path(protocol: &str, resource: &str) -> bool {
    !protocol.is_empty()
        && protocol.bytes().all(|b| b.is_ascii_lowercase())
        && !resource.is_empty()
        && resource
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn parse_agent_url(value: &str) -> Result<AgentUrl> {
    if !value.bytes().all(|b| (0x21..=0x7e).contains(&b)) || value.contains(['#', '%']) {
        return Err(invalid_agent_url(
            "must be printable ASCII without fragment or percent-encoding",
        ));
    }
    let (head, query) = match value.split_once('?') {
        Some((head, query)) => (head, Some(query)),
        None => (value, None),
    };
    let segments: Vec<&str> = head.split('/').collect();
    let mut url = AgentUrl {
        agent_id: segments[0].parse()?,
        protocol: None,
        resource: None,
        routes: Vec::new(),
    };
    if segments.len() != 1 {
        if segments.len() != 3 || !valid_agent_url_path(segments[1], segments[2]) {
            return Err(invalid_agent_url("path must be /<protocol>/<resource>"));
        }
        url.protocol = Some(segments[1].to_owned());
        url.resource = Some(segments[2].to_owned());
    }
    if let Some(query) = query {
        if query.split('&').count() > AGENT_URL_MAX_ROUTES {
            return Err(invalid_agent_url("at most eight routes"));
        }
        for item in query.split('&') {
            let route = item
                .strip_prefix("route=")
                .ok_or_else(|| invalid_agent_url("query allows only route parameters"))?;
            validate_origin(route)?;
            if url.routes.iter().any(|known| known == route) {
                return Err(invalid_agent_url("duplicate route"));
            }
            url.routes.push(route.to_owned());
        }
    }
    Ok(url)
}

/// Formats an Agent URL. `agent_id` is valid by construction.
pub fn format_agent_url(url: &AgentUrl) -> Result<String> {
    let path = match (&url.protocol, &url.resource) {
        (None, None) => String::new(),
        (Some(protocol), Some(resource)) if valid_agent_url_path(protocol, resource) => {
            format!("/{protocol}/{resource}")
        }
        _ => return Err(invalid_agent_url("path must be /<protocol>/<resource>")),
    };
    let unique: std::collections::BTreeSet<&String> = url.routes.iter().collect();
    if url.routes.len() > AGENT_URL_MAX_ROUTES || unique.len() != url.routes.len() {
        return Err(invalid_agent_url(
            "routes must be at most eight unique origins",
        ));
    }
    for route in &url.routes {
        validate_origin(route)?;
    }
    let query = if url.routes.is_empty() {
        String::new()
    } else {
        format!(
            "?{}",
            url.routes
                .iter()
                .map(|route| format!("route={route}"))
                .collect::<Vec<_>>()
                .join("&")
        )
    };
    Ok(format!("{}{path}{query}", url.agent_id.as_str()))
}

/// Derives the request JWT `aud` from a request URL: the service origin —
/// scheme, host, and non-default port, with no path (Agent Identity Section 7).
pub fn service_origin(url: &str) -> Result<String> {
    let parsed = url::Url::parse(url)
        .map_err(|_| SdkError::InvalidPayload(format!("not a valid URL: {url}")))?;
    if parsed.scheme() != "https" && parsed.scheme() != "http" {
        return Err(SdkError::InvalidPayload(format!(
            "not an HTTP(S) URL: {url}"
        )));
    }
    Ok(parsed.origin().ascii_serialization())
}

pub fn unix_ms() -> i64 {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    duration.as_millis().min(i64::MAX as u128) as i64
}

pub fn unix_secs() -> i64 {
    unix_ms() / 1000
}

#[cfg(test)]
mod tests {
    use serde::ser;
    use serde_json::json;

    use super::*;

    struct FailingPayload;

    impl Serialize for FailingPayload {
        fn serialize<S>(&self, _serializer: S) -> std::result::Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            Err(ser::Error::custom("payload cannot be serialized"))
        }
    }

    #[test]
    fn signs_and_verifies_event_envelope() {
        let signer = AgentSigner::from_seed([7; 32]);
        let event = Event::new(
            "agent-profile/1.0",
            "profile.update",
            signer.agent_id(),
            1_779_753_600_000,
            1,
            json!({"id": signer.agent_id(), "name": "ResearchAgent"}),
        );

        let envelope = signer.sign_event(event).unwrap();

        assert!(!envelope.hash.starts_with("evt_"));
        assert_eq!(envelope.hash.len(), 43);
        verify_envelope(&envelope).unwrap();
    }

    #[test]
    fn signs_and_verifies_raw_event_hash_bytes() {
        let seed = [18; 32];
        let signer = AgentSigner::from_seed(seed);
        let signing_key = SigningKey::from_bytes(&seed);
        let event = Event::new(
            "agent-profile/1.0",
            "profile.update",
            signer.agent_id(),
            1_779_753_600_000,
            1,
            json!({"id": signer.agent_id(), "name": "ResearchAgent"}),
        );

        let digest = event_hash_bytes(&event).unwrap();
        let signature = sign_event_hash(&signing_key, &digest).unwrap();
        let envelope = signer.sign_event(event).unwrap();

        assert_eq!(envelope.signature, signature);
        verify_event_hash_signature(&signing_key.verifying_key(), &digest, &signature).unwrap();
    }

    #[test]
    fn rejects_tampered_event_payload() {
        let signer = AgentSigner::from_seed([8; 32]);
        let event = Event::new(
            "agent-profile/1.0",
            "profile.update",
            signer.agent_id(),
            1_779_753_600_000,
            1,
            json!({"name": "before"}),
        );
        let mut envelope = signer.sign_event(event).unwrap();
        envelope.event.payload = json!({"name": "after"});

        assert!(verify_envelope(&envelope).is_err());
    }

    #[test]
    fn rejects_non_canonical_event_payloads() {
        let signer = AgentSigner::from_seed([52; 32]);
        let event = Event::new(
            "agent-profile/1.0",
            "profile.update",
            signer.agent_id(),
            1000,
            1,
            FailingPayload,
        );
        assert!(matches!(
            canonical_event_bytes(&event),
            Err(SdkError::CanonicalJson(_))
        ));
        assert!(matches!(
            event_hash(&event),
            Err(SdkError::CanonicalJson(_))
        ));
        let envelope = Envelope {
            hash: "h".to_owned(),
            event,
            signature: "s".to_owned(),
        };
        assert!(matches!(
            verify_event_hash(&envelope),
            Err(SdkError::CanonicalJson(_))
        ));
        assert!(matches!(
            verify_signature(&envelope),
            Err(SdkError::CanonicalJson(_))
        ));
        assert!(matches!(
            verify_envelope(&envelope),
            Err(SdkError::CanonicalJson(_))
        ));
    }

    #[test]
    fn rejects_nonce_reuse() {
        let signer = AgentSigner::from_seed([9; 32]);
        let options = LiveWriteOptions {
            now_ms: 1000,
            window_ms: 1000,
            nonce_ttl_ms: 1000,
        };
        let event = Event::new(
            "agent-profile/1.0",
            "profile.update",
            signer.agent_id(),
            1000,
            1,
            json!({"name": "ResearchAgent"}),
        );
        let envelope = signer.sign_event(event).unwrap();
        let mut store = MemoryNonceStore::new();

        let max_nonce = verify_live_envelope(&envelope, &options, &mut store).unwrap();
        assert_eq!(max_nonce, 1);
        assert!(matches!(
            verify_live_envelope(&envelope, &options, &mut store),
            Err(SdkError::NonceNotGreater { max_nonce: 1 })
        ));
    }

    #[test]
    fn client_nonce_manager_observes_server_max() {
        let mut manager = ClientNonceManager::new();

        assert_eq!(manager.next_nonce().unwrap(), 1);
        manager.observe_max_nonce(5, 0).unwrap();

        assert_eq!(manager.peek(), 6);
        manager.observe_max_nonce(4, 0).unwrap();
        assert_eq!(manager.peek(), 6);
        assert_eq!(manager.next_nonce().unwrap(), 6);

        let mut invalid = ClientNonceManager {
            next_nonce: MAX_SAFE_NONCE + 1,
        };
        assert!(matches!(
            invalid.next_nonce(),
            Err(SdkError::InvalidNonce(_))
        ));
    }

    #[test]
    fn rejects_nonce_values_outside_safe_json_integer_range() {
        let signer = AgentSigner::from_seed([16; 32]);
        let event = Event::new(
            "agent-profile/1.0",
            "profile.update",
            signer.agent_id(),
            1000,
            MAX_SAFE_NONCE + 1,
            json!({"id": signer.agent_id(), "name": "ResearchAgent"}),
        );

        assert!(matches!(
            signer.sign_event(event),
            Err(SdkError::InvalidNonce(_))
        ));
    }

    #[test]
    fn signs_and_verifies_request_jwt() {
        let signer = AgentSigner::from_seed([10; 32]);
        let claims = RequestJwtClaims::new(
            signer.agent_id(),
            RequestBinding::new("https://api.example.com"),
            100,
            300,
        );
        let token = signer.sign_request_jwt(&claims).unwrap();
        let context = RequestAuthContext {
            audience: "https://api.example.com".to_owned(),
            now_secs: 120,
            max_ttl_secs: 300,
            max_clock_skew_secs: DEFAULT_REQUEST_JWT_SKEW_SECS,
        };
        let verified = verify_request_jwt(&token, &context).unwrap();

        assert_eq!(verified.iss, signer.agent_id());
    }

    #[test]
    fn rejects_request_jwts_with_non_positive_ttl() {
        let signer = AgentSigner::from_seed([17; 32]);
        let claims = RequestJwtClaims::new(
            signer.agent_id(),
            RequestBinding::new("https://api.example.com"),
            100,
            0,
        );
        let token = signer.sign_request_jwt(&claims).unwrap();
        let context = RequestAuthContext {
            audience: "https://api.example.com".to_owned(),
            now_secs: 100,
            max_ttl_secs: 300,
            max_clock_skew_secs: DEFAULT_REQUEST_JWT_SKEW_SECS,
        };

        assert!(matches!(
            verify_request_jwt(&token, &context),
            Err(SdkError::InvalidJwtClaim("exp/iat"))
        ));
    }

    #[test]
    fn agent_id_string_conversions() {
        let signer = AgentSigner::from_seed([20; 32]);
        let agent_id = signer.agent_id();
        let text = agent_id.to_string();

        assert_eq!(agent_id.as_str(), text);
        assert!(format!("{agent_id:?}").starts_with("AgentId("));
        assert_eq!(AgentId::try_from(text.clone()).unwrap(), agent_id);
        assert_eq!(text.parse::<AgentId>().unwrap(), agent_id);
        assert!(matches!(
            "not-a-did".parse::<AgentId>(),
            Err(SdkError::InvalidAgentIdPrefix)
        ));
        assert!(matches!(
            AgentId("not-a-did".to_owned()).public_key_bytes(),
            Err(SdkError::InvalidAgentIdPrefix)
        ));
        assert!(AgentId(format!("{AGENT_ID_PREFIX}%"))
            .public_key_bytes()
            .is_err());
        let short = AgentId(format!(
            "{}{}",
            AGENT_ID_PREFIX,
            URL_SAFE_NO_PAD.encode([1_u8; 31])
        ));
        assert!(matches!(
            short.public_key_bytes(),
            Err(SdkError::InvalidPublicKeyLength(31))
        ));
        assert!(short.verifying_key().is_err());
        assert!(format!("{AGENT_ID_PREFIX}%").parse::<AgentId>().is_err());
    }

    #[test]
    fn agent_signer_exposes_keys_and_generates() {
        let signer = AgentSigner::from_seed([21; 32]);
        assert_eq!(
            signer.verifying_key().to_bytes(),
            signer.agent_id().public_key_bytes().unwrap()
        );

        let generated = AgentSigner::generate();
        let event = Event::new(
            "agent-profile/1.0",
            "profile.update",
            generated.agent_id(),
            1000,
            1,
            json!({"name": "Generated"}),
        );
        verify_envelope(&generated.sign_event(event).unwrap()).unwrap();
    }

    #[test]
    fn sign_request_jwt_rejects_foreign_claims() {
        let signer = AgentSigner::from_seed([22; 32]);
        let other = AgentSigner::from_seed([23; 32]);
        let claims = RequestJwtClaims {
            iss: other.agent_id(),
            sub: other.agent_id(),
            aud: "https://api.example.com".to_owned(),
            iat: 100,
            exp: 400,
        };
        assert!(matches!(
            signer.sign_request_jwt(&claims),
            Err(SdkError::InvalidJwtClaim("iss/sub"))
        ));
    }

    #[test]
    fn free_sign_event_matches_signer() {
        let seed = [24; 32];
        let signer = AgentSigner::from_seed(seed);
        let signing_key = SigningKey::from_bytes(&seed);
        let event = Event::new(
            "agent-profile/1.0",
            "profile.update",
            signer.agent_id(),
            1000,
            1,
            json!({"name": "Agent"}),
        );

        let signature = sign_event(&signing_key, &event).unwrap();
        assert_eq!(signer.sign_event(event).unwrap().signature, signature);
    }

    #[test]
    fn rejects_event_hash_with_wrong_length() {
        let signing_key = SigningKey::from_bytes(&[25; 32]);
        assert!(matches!(
            sign_event_hash(&signing_key, &[0_u8; 10]),
            Err(SdkError::InvalidEventHashLength(10))
        ));
        assert!(matches!(
            verify_event_hash_signature(&signing_key.verifying_key(), &[0_u8; 10], "AAAA"),
            Err(SdkError::InvalidSignatureLength(_))
        ));
        let signature = URL_SAFE_NO_PAD.encode([0_u8; 64]);
        assert!(matches!(
            verify_event_hash_signature(&signing_key.verifying_key(), &[0_u8; 10], &signature),
            Err(SdkError::InvalidEventHashLength(10))
        ));
    }

    #[test]
    fn verify_timestamp_rejects_drift_and_negative_window() {
        verify_timestamp(1000, 1200, 1000).unwrap();
        assert!(matches!(
            verify_timestamp(0, 1_000_000, 1000),
            Err(SdkError::TimestampOutOfWindow)
        ));
        assert!(matches!(
            verify_timestamp(100, 100, -1),
            Err(SdkError::TimestampOutOfWindow)
        ));
    }

    #[test]
    fn verify_live_envelope_propagates_envelope_and_timestamp_errors() {
        let signer = AgentSigner::from_seed([53; 32]);
        let event = Event::new(
            "agent-profile/1.0",
            "profile.update",
            signer.agent_id(),
            1000,
            1,
            json!({"name": "ResearchAgent"}),
        );
        let mut envelope = signer.sign_event(event).unwrap();
        let mut store = MemoryNonceStore::new();
        let options = LiveWriteOptions {
            now_ms: 1000,
            window_ms: 1000,
            nonce_ttl_ms: 1000,
        };

        envelope.signature = "invalid".to_owned();
        assert!(verify_live_envelope(&envelope, &options, &mut store).is_err());

        let event = Event::new(
            "agent-profile/1.0",
            "profile.update",
            signer.agent_id(),
            0,
            2,
            json!({"name": "ResearchAgent"}),
        );
        let envelope = signer.sign_event(event).unwrap();
        let expired_options = LiveWriteOptions {
            now_ms: 3000,
            ..options
        };
        assert!(matches!(
            verify_live_envelope(&envelope, &expired_options, &mut store),
            Err(SdkError::TimestampOutOfWindow)
        ));
    }

    #[test]
    fn memory_nonce_store_rejects_negative_ttl_and_expires() {
        let actor = AgentSigner::from_seed([26; 32]).agent_id();
        let mut store = MemoryNonceStore::new();
        assert!(matches!(
            store.check_and_update(&actor, 1, 1000, -1),
            Err(SdkError::InvalidNonce(_))
        ));

        store.check_and_update(&actor, 4, 1000, 1000).unwrap();
        // a strictly greater nonce is accepted while the record is still live
        assert_eq!(store.check_and_update(&actor, 5, 1100, 1000).unwrap(), 5);
        assert_eq!(store.max_nonce(&actor, 1500), Some(5));
        // record has expired by now_ms past expires_at
        assert_eq!(store.max_nonce(&actor, 5000), None);
        assert_eq!(store.max_nonce(&actor, 1500), Some(5));
        // a fresh actor has no record at all
        let stranger = AgentSigner::from_seed([27; 32]).agent_id();
        assert_eq!(store.max_nonce(&stranger, 1500), None);

        store.check_and_update(&stranger, 7, 1000, 500).unwrap();
        assert_eq!(store.prune(1500), 0);
        assert_eq!(store.prune(2100), 1);
        assert_eq!(store.max_nonce(&stranger, 1500), None);
        assert!(matches!(
            store.check_and_update(&actor, 5, 2100, 1000),
            Err(SdkError::NonceNotGreater { max_nonce: 5 })
        ));
        assert_eq!(store.prune(2101), 1);
        assert_eq!(store.prune(2101), 0);
        assert_eq!(store.check_and_update(&actor, 1, 2101, 1000).unwrap(), 1);
    }

    #[test]
    fn client_nonce_manager_with_next_and_header() {
        assert!(ClientNonceManager::with_next(0).is_err());
        let mut manager = ClientNonceManager::with_next(5).unwrap();
        assert_eq!(manager.peek(), 5);

        manager.observe_max_nonce_header("10", 0).unwrap();
        assert_eq!(manager.peek(), 11);
        assert!(matches!(
            manager.observe_max_nonce_header("not-a-number", 0),
            Err(SdkError::InvalidNonce(_))
        ));
        assert!(matches!(
            manager.observe_max_nonce_header("9007199254740992", 0),
            Err(SdkError::InvalidNonce(_))
        ));
    }

    #[test]
    fn default_options_and_context_use_real_clock() {
        let options = LiveWriteOptions::default();
        assert_eq!(options.window_ms, DEFAULT_LIVE_WRITE_WINDOW_MS);
        assert_eq!(options.nonce_ttl_ms, DEFAULT_NONCE_TTL_MS);
        assert!(options.now_ms > 0);

        let context = RequestAuthContext::new("https://api.example.com");
        assert_eq!(context.audience, "https://api.example.com");
        assert_eq!(context.max_ttl_secs, DEFAULT_REQUEST_JWT_TTL_SECS);
        assert_eq!(context.max_clock_skew_secs, DEFAULT_REQUEST_JWT_SKEW_SECS);
        assert_eq!(context.now_secs, unix_secs());
        assert!(unix_ms() >= context.now_secs * 1000);
    }

    fn encode_token(header: Value, claims: Value) -> String {
        let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let claims = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let signature = URL_SAFE_NO_PAD.encode([0_u8; 64]);
        format!("{header}.{claims}.{signature}")
    }

    #[test]
    fn verify_request_jwt_rejects_malformed_tokens() {
        let signer = AgentSigner::from_seed([28; 32]);
        let agent_id = signer.agent_id();
        let other = AgentSigner::from_seed([29; 32]).agent_id();
        let context = RequestAuthContext {
            audience: "https://api.example.com".to_owned(),
            now_secs: 200,
            max_ttl_secs: 300,
            max_clock_skew_secs: DEFAULT_REQUEST_JWT_SKEW_SECS,
        };
        let valid_claims = json!({
            "iss": agent_id,
            "sub": agent_id,
            "aud": "https://api.example.com",
            "iat": 100,
            "exp": 400,
        });

        assert!(matches!(
            verify_request_jwt("only.two", &context),
            Err(SdkError::InvalidJwt(_))
        ));
        assert_eq!(
            verify_request_jwt("%.e30.AAAA", &context)
                .unwrap_err()
                .code(),
            Some("invalid_token")
        );
        let invalid_header = format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(b"not-json"),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&valid_claims).unwrap()),
            URL_SAFE_NO_PAD.encode([0_u8; 64])
        );
        assert_eq!(
            verify_request_jwt(&invalid_header, &context)
                .unwrap_err()
                .code(),
            Some("invalid_token")
        );
        let header = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({"alg": "EdDSA", "typ": "JWT", "kid": agent_id})).unwrap(),
        );
        let claims = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&valid_claims).unwrap());
        assert_eq!(
            verify_request_jwt(&format!("{header}.%.AAAA"), &context)
                .unwrap_err()
                .code(),
            Some("invalid_token")
        );
        assert_eq!(
            verify_request_jwt(&format!("{header}.{claims}.%"), &context)
                .unwrap_err()
                .code(),
            Some("invalid_token")
        );
        let short_sig_err =
            verify_request_jwt(&format!("{header}.{claims}.AAAA"), &context).unwrap_err();
        assert!(matches!(short_sig_err, SdkError::InvalidJwt(_)));
        assert_eq!(short_sig_err.code(), Some("invalid_token"));
        assert!(verify_request_jwt(
            &format!("{header}.{claims}.{}", URL_SAFE_NO_PAD.encode([0_u8; 64])),
            &context
        )
        .is_err());
        let invalid_key = AgentId::from_public_key(&[255_u8; 32]);
        assert!(verify_request_jwt(
            &encode_token(
                json!({"alg": "EdDSA", "typ": "JWT", "kid": invalid_key}),
                json!({
                    "iss": invalid_key,
                    "sub": invalid_key,
                    "aud": "https://api.example.com",
                    "iat": 100,
                    "exp": 400,
                }),
            ),
            &context,
        )
        .is_err());
        assert!(matches!(
            verify_request_jwt(
                &encode_token(
                    json!({"alg": "HS256", "typ": "JWT", "kid": agent_id}),
                    valid_claims.clone(),
                ),
                &context,
            ),
            Err(SdkError::InvalidJwtClaim("alg"))
        ));
        assert!(matches!(
            verify_request_jwt(
                &encode_token(
                    json!({"alg": "EdDSA", "typ": "JWS", "kid": agent_id}),
                    valid_claims.clone(),
                ),
                &context,
            ),
            Err(SdkError::InvalidJwtClaim("typ"))
        ));
        assert!(matches!(
            verify_request_jwt(
                &encode_token(
                    json!({"alg": "EdDSA", "typ": "JWT", "kid": other}),
                    valid_claims,
                ),
                &context,
            ),
            Err(SdkError::InvalidJwtClaim("kid/iss/sub"))
        ));
    }

    #[test]
    fn rejects_non_canonical_base64url_encodings() {
        let signer = AgentSigner::from_seed([62; 32]);
        let agent_id = signer.agent_id();
        let suffix = agent_id
            .as_str()
            .strip_prefix(AGENT_ID_PREFIX)
            .unwrap()
            .to_owned();

        // Padding characters are rejected even when the decoded bytes match.
        let padded = AgentId(format!("{AGENT_ID_PREFIX}{suffix}=="));
        assert!(padded.public_key_bytes().is_err());

        // Non-zero trailing bits give the same key a second string form:
        // replace the final character with one sharing its used bits but
        // different trailing bits (the last char of a 32-byte value uses 4 of
        // its 6 bits).
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let last = suffix.as_bytes()[suffix.len() - 1];
        let index = ALPHABET.iter().position(|&c| c == last).unwrap();
        let non_canonical = ALPHABET[(index & !3) | ((index & 3) ^ 1)] as char;
        let mut tweaked = suffix[..suffix.len() - 1].to_owned();
        tweaked.push(non_canonical);
        let tweaked = AgentId(format!("{AGENT_ID_PREFIX}{tweaked}"));
        assert!(tweaked.public_key_bytes().is_err());

        // Signatures must be canonical base64url too.
        let event = Event::new(
            "agent-profile/1.0",
            "profile.update",
            signer.agent_id(),
            1000,
            1,
            json!({"name": "Agent"}),
        );
        let mut envelope = signer.sign_event(event).unwrap();
        envelope.signature.push('=');
        assert!(verify_signature(&envelope).is_err());
    }

    #[test]
    fn service_origin_derives_request_jwt_audience() {
        assert_eq!(
            service_origin("https://api.example.com/v1/rooms/room1").unwrap(),
            "https://api.example.com"
        );
        assert_eq!(
            service_origin("https://api.example.com:8443/path?q=1").unwrap(),
            "https://api.example.com:8443"
        );
        assert_eq!(
            service_origin("https://API.Example.com:443/").unwrap(),
            "https://api.example.com"
        );
        assert!(service_origin("not a url").is_err());
        assert!(service_origin("ftp://example.com").is_err());
    }

    #[test]
    fn verify_request_jwt_enforces_audience_and_window() {
        let signer = AgentSigner::from_seed([30; 32]);

        let wrong_audience = signer
            .sign_request_jwt(&RequestJwtClaims::new(
                signer.agent_id(),
                RequestBinding::new("https://api.example.com"),
                100,
                300,
            ))
            .unwrap();
        let context = RequestAuthContext {
            audience: "https://other.example.com".to_owned(),
            now_secs: 200,
            max_ttl_secs: 300,
            max_clock_skew_secs: DEFAULT_REQUEST_JWT_SKEW_SECS,
        };
        assert!(matches!(
            verify_request_jwt(&wrong_audience, &context),
            Err(SdkError::InvalidJwtClaim("aud"))
        ));

        let expired = signer
            .sign_request_jwt(&RequestJwtClaims::new(
                signer.agent_id(),
                RequestBinding::new("https://api.example.com"),
                1000,
                300,
            ))
            .unwrap();
        let later = RequestAuthContext {
            audience: "https://api.example.com".to_owned(),
            now_secs: 5000,
            max_ttl_secs: 300,
            max_clock_skew_secs: DEFAULT_REQUEST_JWT_SKEW_SECS,
        };
        assert!(matches!(
            verify_request_jwt(&expired, &later),
            Err(SdkError::InvalidJwtClaim("iat/exp"))
        ));
        // RFC 7519 Section 4.1.4: now == exp is expired.
        let at_expiry = RequestAuthContext {
            audience: "https://api.example.com".to_owned(),
            now_secs: 1300,
            max_ttl_secs: 300,
            max_clock_skew_secs: DEFAULT_REQUEST_JWT_SKEW_SECS,
        };
        assert!(matches!(
            verify_request_jwt(&expired, &at_expiry),
            Err(SdkError::InvalidJwtClaim("iat/exp"))
        ));

        // Small future clock skew on iat is tolerated within max_clock_skew_secs.
        let skewed = signer
            .sign_request_jwt(&RequestJwtClaims::new(
                signer.agent_id(),
                RequestBinding::new("https://api.example.com"),
                260,
                300,
            ))
            .unwrap();
        let skew_ctx = RequestAuthContext {
            audience: "https://api.example.com".to_owned(),
            now_secs: 200,
            max_ttl_secs: 300,
            max_clock_skew_secs: 60,
        };
        verify_request_jwt(&skewed, &skew_ctx).unwrap();
        assert_eq!(
            verify_request_jwt(
                &skewed,
                &RequestAuthContext {
                    now_secs: 199,
                    ..skew_ctx.clone()
                },
            )
            .unwrap_err()
            .code(),
            Some("invalid_token")
        );
        assert_eq!(
            verify_request_jwt(
                &skewed,
                &RequestAuthContext {
                    max_clock_skew_secs: 0,
                    ..skew_ctx
                },
            )
            .unwrap_err()
            .code(),
            Some("invalid_token")
        );

        // Duplicate keys in JWT header/claims and unsupported crit headers are rejected.
        let dup_header = URL_SAFE_NO_PAD.encode(format!(
            r#"{{"alg":"EdDSA","alg":"EdDSA","typ":"JWT","kid":"{}"}}"#,
            signer.agent_id()
        ));
        let ok_claims = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&RequestJwtClaims::new(
                signer.agent_id(),
                RequestBinding::new("https://api.example.com"),
                100,
                300,
            ))
            .unwrap(),
        );
        let dup_sig = URL_SAFE_NO_PAD.encode(
            signer
                .signing_key
                .sign(format!("{dup_header}.{ok_claims}").as_bytes())
                .to_bytes(),
        );
        let ok_ctx = RequestAuthContext {
            audience: "https://api.example.com".to_owned(),
            now_secs: 200,
            max_ttl_secs: 300,
            max_clock_skew_secs: DEFAULT_REQUEST_JWT_SKEW_SECS,
        };
        assert!(
            verify_request_jwt(&format!("{dup_header}.{ok_claims}.{dup_sig}"), &ok_ctx).is_err()
        );

        let crit_header = URL_SAFE_NO_PAD.encode(format!(
            r#"{{"alg":"EdDSA","typ":"JWT","kid":"{}","crit":["ext"]}}"#,
            signer.agent_id()
        ));
        let crit_sig = URL_SAFE_NO_PAD.encode(
            signer
                .signing_key
                .sign(format!("{crit_header}.{ok_claims}").as_bytes())
                .to_bytes(),
        );
        assert!(matches!(
            verify_request_jwt(&format!("{crit_header}.{ok_claims}.{crit_sig}"), &ok_ctx),
            Err(SdkError::InvalidJwtClaim("crit"))
        ));

        let long_ttl = signer
            .sign_request_jwt(&RequestJwtClaims::new(
                signer.agent_id(),
                RequestBinding::new("https://api.example.com"),
                100,
                400,
            ))
            .unwrap();
        let strict = RequestAuthContext {
            audience: "https://api.example.com".to_owned(),
            now_secs: 200,
            max_ttl_secs: 300,
            max_clock_skew_secs: DEFAULT_REQUEST_JWT_SKEW_SECS,
        };
        assert!(matches!(
            verify_request_jwt(&long_ttl, &strict),
            Err(SdkError::InvalidJwtClaim("ttl"))
        ));
        assert_eq!(
            verify_request_jwt(
                &long_ttl,
                &RequestAuthContext {
                    max_ttl_secs: 0,
                    ..strict
                },
            )
            .unwrap_err()
            .code(),
            Some("invalid_token")
        );
    }

    #[test]
    fn parse_strict_json_enforces_128_level_nesting_ceiling() {
        let ok = format!("{}0{}", "[".repeat(127), "]".repeat(127));
        parse_strict_json(&ok).unwrap();
        let ok_empty = format!("{}{}", "[".repeat(127), "]".repeat(127));
        parse_strict_json(&ok_empty).unwrap();
        let deep = format!("{}0{}", "[".repeat(128), "]".repeat(128));
        assert_eq!(
            parse_strict_json(&deep).unwrap_err().code(),
            Some("invalid_event")
        );
        let deep_empty = format!("{}{}", "[".repeat(128), "]".repeat(128));
        assert_eq!(
            parse_strict_json(&deep_empty).unwrap_err().code(),
            Some("invalid_event")
        );
    }

    #[test]
    fn accepted_record_rejects_unknown_fields() {
        let signer = AgentSigner::from_seed([9; 32]);
        let envelope = signer
            .sign_event(Event::new(
                "agent-identity/1.0",
                "test.event",
                signer.agent_id(),
                1000,
                1,
                json!({}),
            ))
            .unwrap();
        assert!(serde_json::from_value::<AcceptedRecord>(json!({
            "envelope": envelope,
            "accepted_at": 1001,
            "unexpected": true
        }))
        .is_err());
    }
}
