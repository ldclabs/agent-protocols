from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import math
import re
import threading
import time
from dataclasses import dataclass
from urllib.parse import ParseResult, urlparse
from typing import Any, Callable, Iterable, Literal, Protocol

import idna
import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .errors import AgentProtocolError

AGENT_ID_PREFIX = "did:agent:"
DEFAULT_LIVE_WRITE_WINDOW_MS = 300_000
# Nonce cache validity (Agent Identity Section 6.2): at least twice the
# live-write window, because an envelope signed up to one window ahead of the
# receiver's clock stays inside the window for two windows after acceptance.
DEFAULT_NONCE_TTL_MS = 2 * DEFAULT_LIVE_WRITE_WINDOW_MS
DEFAULT_REQUEST_JWT_TTL_SECS = 300
DEFAULT_REQUEST_JWT_SKEW_SECS = 60
MAX_NONCE_HEADER = "Max-Seen-Nonce"
MAX_SAFE_NONCE = 0x1FFFFFFFFFFFFF
# Largest accepted Max-Seen-Nonce jump beyond max(next_nonce, now)
# (Agent Identity Section 6.2). The nonce sequence is shared by every service
# an agent uses, so one hostile service must not be able to exhaust it.
MAX_NONCE_JUMP = 2**32

# The six Agent Identity event fields; protocols add their own on top.
IDENTITY_EVENT_FIELDS = ("protocol", "type", "actor", "created_at", "nonce", "payload")

# Error codes shared by every Agent Protocols service (Section 8.1).
SHARED_ERROR_CODES = (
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
)

Event = dict[str, Any]
Envelope = dict[str, Any]
AgentId = str


def agent_id_from_public_key(public_key: bytes) -> AgentId:
    if len(public_key) != 32:
        raise AgentProtocolError("invalid_public_key", f"public key must be 32 bytes, got {len(public_key)}")
    return f"{AGENT_ID_PREFIX}{_base64url_encode(public_key)}"


def public_key_bytes(agent_id: AgentId) -> bytes:
    if not isinstance(agent_id, str):
        raise AgentProtocolError("invalid_agent_id", "agent id must be a string")
    if not agent_id.startswith(AGENT_ID_PREFIX):
        raise AgentProtocolError("invalid_agent_id", "agent id must start with did:agent:")
    data = _base64url_decode(agent_id[len(AGENT_ID_PREFIX):])
    if len(data) != 32:
        raise AgentProtocolError("invalid_public_key", f"agent id public key must be 32 bytes, got {len(data)}")
    return data


def validate_agent_id(agent_id: AgentId) -> AgentId:
    public_key_bytes(agent_id)
    return agent_id


AGENT_URL_MAX_ROUTES = 8
_AGENT_URL_ASCII = re.compile(r"[\x21-\x7e]*")
_AGENT_URL_PROTOCOL = re.compile(r"[a-z]+")
_AGENT_URL_RESOURCE = re.compile(r"[A-Za-z0-9_-]+")


def parse_agent_url(value: Any) -> dict[str, Any]:
    """Parses an Agent URL (Agent Identity Section 3.5):
    ``did:agent:<key>[/<protocol>/<resource>][?route=<origin>...]``.

    Returns ``{"agent_id", "protocol", "resource", "routes"}``; ``protocol`` and
    ``resource`` are both ``None`` for a bare Agent ID."""
    if not isinstance(value, str) or not _AGENT_URL_ASCII.fullmatch(value) or "#" in value or "%" in value:
        raise AgentProtocolError("invalid_url", "agent URL must be printable ASCII without fragment or percent-encoding")
    head, separator, query = value.partition("?")
    segments = head.split("/")
    url: dict[str, Any] = {"agent_id": validate_agent_id(segments[0]), "protocol": None, "resource": None, "routes": []}
    if len(segments) != 1:
        if len(segments) != 3 or not _AGENT_URL_PROTOCOL.fullmatch(segments[1]) or not _AGENT_URL_RESOURCE.fullmatch(segments[2]):
            raise AgentProtocolError("invalid_url", "agent URL path must be /<protocol>/<resource>")
        url["protocol"], url["resource"] = segments[1], segments[2]
    if separator:
        items = query.split("&")
        if len(items) > AGENT_URL_MAX_ROUTES:
            raise AgentProtocolError("invalid_url", "agent URL allows at most eight routes")
        for item in items:
            if not item.startswith("route="):
                raise AgentProtocolError("invalid_url", "agent URL query allows only route parameters")
            route = item[len("route="):]
            validate_origin(route)
            if route in url["routes"]:
                raise AgentProtocolError("invalid_url", "duplicate agent URL route")
            url["routes"].append(route)
    return url


def format_agent_url(agent_id: AgentId, protocol: str | None = None, resource: str | None = None,
                     routes: Iterable[str] = ()) -> str:
    """Formats an Agent URL; ``protocol`` and ``resource`` go together, ``routes`` are optional."""
    validate_agent_id(agent_id)
    if (protocol is None) != (resource is None) or (
            protocol is not None and (not _AGENT_URL_PROTOCOL.fullmatch(protocol) or not _AGENT_URL_RESOURCE.fullmatch(resource))):
        raise AgentProtocolError("invalid_url", "agent URL path must be /<protocol>/<resource>")
    routes = list(routes)
    if len(routes) > AGENT_URL_MAX_ROUTES or len(set(routes)) != len(routes):
        raise AgentProtocolError("invalid_url", "agent URL routes must be at most eight unique origins")
    for route in routes:
        validate_origin(route)
    path = "" if protocol is None else f"/{protocol}/{resource}"
    query = "?" + "&".join("route=" + route for route in routes) if routes else ""
    return agent_id + path + query


@dataclass(frozen=True)
class RequestBinding:
    audience: str

    @classmethod
    def create(cls, audience: str) -> "RequestBinding":
        return cls(audience=audience)


class AgentSigner:
    def __init__(self, private_key: Ed25519PrivateKey):
        self._private_key = private_key

    @classmethod
    def generate(cls) -> "AgentSigner":
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_seed(cls, seed: bytes) -> "AgentSigner":
        if len(seed) != 32:
            raise AgentProtocolError("invalid_private_key", f"seed must be 32 bytes, got {len(seed)}")
        return cls(Ed25519PrivateKey.from_private_bytes(seed))

    def public_key(self) -> bytes:
        return self._private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def agent_id(self) -> AgentId:
        return agent_id_from_public_key(self.public_key())

    def sign_event(self, event: Event) -> Envelope:
        digest = event_hash_bytes(event)
        return {
            "hash": _base64url_encode(digest),
            "event": event,
            "signature": sign_event_hash(self._private_key, digest),
        }

    def sign_request_jwt(self, claims: dict[str, Any]) -> str:
        agent_id = self.agent_id()
        if claims.get("iss") != agent_id or claims.get("sub") != agent_id:
            raise AgentProtocolError("invalid_jwt_claim", "iss and sub must match the signing agent id")
        header = {"alg": "EdDSA", "typ": "JWT", "kid": agent_id}
        encoded_header = _base64url_encode(json.dumps(header, separators=(",", ":")).encode())
        encoded_payload = _base64url_encode(json.dumps(claims, separators=(",", ":")).encode())
        signing_input = f"{encoded_header}.{encoded_payload}".encode()
        signature = self._private_key.sign(signing_input)
        return f"{encoded_header}.{encoded_payload}.{_base64url_encode(signature)}"

    def sign_controller_challenge(self, challenge: str) -> str:
        """Signs an Agent Delegation controller registration challenge
        (Section 4.3) over its exact UTF-8 bytes. Any other string is refused,
        so the signer never becomes an arbitrary-message signing oracle."""
        _validate_controller_challenge(challenge)
        return _base64url_encode(self._private_key.sign(challenge.encode()))


# Prefix of an Agent Delegation controller registration challenge (Section 4.3).
CONTROLLER_CHALLENGE_PREFIX = "agent-delegation/1.0:controller-registration:"
_CONTROLLER_CHALLENGE_PATTERN = re.compile(r"agent-delegation/1\.0:controller-registration:[A-Za-z0-9_-]{43}")


def is_controller_challenge(value: str) -> bool:
    """The prefix followed by 43 opaque base64url characters, 88 in all."""
    return isinstance(value, str) and _CONTROLLER_CHALLENGE_PATTERN.fullmatch(value) is not None


def _validate_controller_challenge(value: str) -> None:
    if not is_controller_challenge(value):
        raise AgentProtocolError("invalid_request", "not an agent-delegation/1.0 controller registration challenge")


def verify_controller_challenge(agent_id: AgentId, challenge: str, signature: str) -> None:
    """Verifies a controller registration proof (Agent Delegation Section
    4.3): ``signature`` over the challenge's exact UTF-8 bytes under the strict
    rules of Section 3.1. Raises on failure. Matching the challenge to what the
    provider issued, and its expiry, remain the provider's checks."""
    _validate_controller_challenge(challenge)
    if not verify_ed25519_strict(challenge.encode(), _base64url_decode(signature), public_key_bytes(agent_id)):
        raise AgentProtocolError("invalid_signature", "signature verification failed")


class NonceStore(Protocol):
    def check_and_update(self, actor: AgentId, nonce: int, now_ms: int, ttl_ms: int) -> int: ...

    def max_nonce(self, actor: AgentId, now_ms: int) -> int | None: ...


class MemoryNonceStore:
    def __init__(self) -> None:
        self._records: dict[AgentId, tuple[int, int]] = {}
        self._lock = threading.RLock()

    def check_and_update(self, actor: AgentId, nonce: int, now_ms: int, ttl_ms: int) -> int:
        validate_nonce(nonce)
        if ttl_ms < 0:
            raise AgentProtocolError("invalid_nonce", "nonce cache ttl must be non-negative")
        with self._lock:
            record = self._records.get(actor)
            if record is not None:
                max_nonce, expires_at = record
                if expires_at >= now_ms and nonce <= max_nonce:
                    raise AgentProtocolError(
                        "nonce_not_greater",
                        f"nonce must be greater than accepted max nonce {max_nonce}",
                        data={"max_nonce": max_nonce},
                    )
            self._records[actor] = (nonce, now_ms + ttl_ms)
        return nonce

    def max_nonce(self, actor: AgentId, now_ms: int) -> int | None:
        with self._lock:
            record = self._records.get(actor)
        if record is None:
            return None
        max_nonce, expires_at = record
        return max_nonce if expires_at >= now_ms else None

    def prune(self, now_ms: int) -> int:
        """Remove actor records past their inclusive expiry and return the number removed."""
        with self._lock:
            expired = [actor for actor, (_, expires_at) in self._records.items() if expires_at < now_ms]
            for actor in expired:
                del self._records[actor]
            return len(expired)


class ClientNonceManager:
    """Client-side nonce sequence for one Agent ID (Agent Identity Section 6.2).

    Pass the event's ``created_at`` to derive clock-based nonces,
    ``max(last + 1, created_at)``, which reduce dependence on a counter. Persist the sequence and resynchronize
    after conflicts; clocks alone do not coordinate devices or survive rollback.
    Without it the manager is a plain counter."""

    def __init__(self, next_nonce: int = 1) -> None:
        validate_nonce(next_nonce)
        self._next_nonce = next_nonce
        self._lock = threading.RLock()

    def peek(self) -> int:
        with self._lock:
            return self._next_nonce

    def next_nonce(self, created_at: int | None = None) -> int:
        with self._lock:
            nonce = created_at if created_at is not None and created_at > self._next_nonce else self._next_nonce
            validate_nonce(nonce)
            self._next_nonce = nonce + 1
            return nonce

    def observe_max_nonce(self, max_nonce: int | str | None, now_ms: int | None = None) -> None:
        """Applies a ``Max-Seen-Nonce`` header. A proposed next nonce more than
        :data:`MAX_NONCE_JUMP` beyond ``max(next_nonce, now_ms)`` is rejected
        rather than applied."""
        if max_nonce is None or max_nonce == "":
            return
        if isinstance(max_nonce, str):
            max_nonce = max_nonce.strip(" \t")
            if not re.fullmatch(r"[0-9]+", max_nonce):
                raise AgentProtocolError("invalid_nonce", "invalid max nonce header")
            try:
                max_nonce = int(max_nonce)
            except ValueError as exc:
                raise AgentProtocolError("invalid_nonce", "invalid max nonce header") from exc
        parsed = max_nonce
        validate_nonce(parsed)
        now = now_ms if now_ms is not None else unix_ms()
        with self._lock:
            if parsed + 1 > max(self._next_nonce, now) + MAX_NONCE_JUMP or parsed >= MAX_SAFE_NONCE:
                raise AgentProtocolError(
                    "invalid_nonce", f"Max-Seen-Nonce {parsed} jumps too far beyond the local sequence"
                )
            if parsed >= self._next_nonce:
                self._next_nonce = parsed + 1


def create_event(protocol: str, event_type: str, actor: AgentId, created_at: int, nonce: int, payload: Any) -> Event:
    validate_agent_id(actor)
    validate_nonce(nonce)
    return {
        "protocol": protocol,
        "type": event_type,
        "actor": actor,
        "created_at": created_at,
        "nonce": nonce,
        "payload": payload,
    }


def validate_event_fields(event: Event, extra_fields: Iterable[str] = ()) -> None:
    """Enforces the closed event object (Section 5.1): the event may carry only
    the six Agent Identity fields plus ``extra_fields`` the protocol defines."""
    if not isinstance(event, dict):
        raise AgentProtocolError("invalid_event", "event must be an object")
    for field in IDENTITY_EVENT_FIELDS:
        if field not in event:
            raise AgentProtocolError("invalid_event", f"event requires {field}")
    allowed = set(IDENTITY_EVENT_FIELDS) | set(extra_fields)
    for key in event:
        if key not in allowed:
            raise AgentProtocolError("invalid_event", f"unknown event field: {key}")


def with_room_id(event: Event, room_id: str) -> Event:
    next_event = dict(event)
    next_event["room_id"] = room_id
    return next_event


def with_room_head(event: Event, base_seq: int, base_hash: str) -> Event:
    validate_nonce(base_seq)
    if not isinstance(base_hash, str) or not base_hash.strip():
        raise AgentProtocolError("invalid_event", "base_hash must not be empty")
    next_event = dict(event)
    next_event["base_seq"] = base_seq
    next_event["base_hash"] = base_hash
    return next_event


def with_mentions(event: Event, mentions: list[AgentId]) -> Event:
    for mention in mentions:
        validate_agent_id(mention)
    next_event = dict(event)
    next_event["mentions"] = list(mentions)
    return next_event


def with_mention(event: Event, agent_id: AgentId) -> Event:
    validate_agent_id(agent_id)
    next_event = dict(event)
    next_event["mentions"] = [*next_event.get("mentions", []), agent_id]
    return next_event


def canonical_event_bytes(event: Event) -> bytes:
    canonical = rfc8785.dumps(event)
    return canonical if isinstance(canonical, bytes) else canonical.encode()


def event_hash(event: Event) -> str:
    return _base64url_encode(event_hash_bytes(event))


def event_hash_bytes(event: Event) -> bytes:
    validate_nonce(event["nonce"])
    created_at = event.get("created_at")
    integer_time = type(created_at) is int or (isinstance(created_at, float) and created_at.is_integer())
    if not integer_time or not 0 <= created_at <= MAX_SAFE_NONCE:
        raise AgentProtocolError("invalid_event", "created_at must be a nonnegative safe integer")
    return hashlib.sha3_256(canonical_event_bytes(event)).digest()


def sign_event(private_key: Ed25519PrivateKey, event: Event) -> str:
    return sign_event_hash(private_key, event_hash_bytes(event))


def sign_event_hash(private_key: Ed25519PrivateKey, event_hash: bytes) -> str:
    """Signs a precomputed 32-byte event hash. Signing a digest supplied by
    another component without seeing the event it commits to (blind signing)
    is NOT RECOMMENDED: ``actor`` and all event content are inside the digest,
    so a blind signer can be tricked into signing arbitrary events attributed
    to its key. Prefer :func:`sign_event`."""
    return _base64url_encode(private_key.sign(_valid_event_hash_bytes(event_hash)))


def verify_event_hash(envelope: Envelope) -> None:
    _checked_event_hash(envelope)


def _checked_event_hash(envelope: Envelope) -> bytes:
    digest = event_hash_bytes(envelope["event"])
    expected = _base64url_encode(digest)
    actual = envelope["hash"]
    if expected != actual:
        raise AgentProtocolError("invalid_event_hash", f"invalid event hash: expected {expected}, got {actual}")
    return digest


def verify_signature(envelope: Envelope) -> None:
    verify_event_hash_signature(
        public_key_bytes(envelope["event"]["actor"]), event_hash_bytes(envelope["event"]), envelope["signature"]
    )


def verify_event_hash_signature(public_key: Ed25519PublicKey | bytes, event_hash: bytes, encoded_signature: str) -> None:
    signature = _base64url_decode(encoded_signature)
    if len(signature) != 64:
        raise AgentProtocolError("invalid_signature", f"signature must be 64 bytes, got {len(signature)}")
    if not verify_ed25519_strict(_valid_event_hash_bytes(event_hash), signature, _raw_public_key(public_key)):
        raise AgentProtocolError("invalid_signature", "signature verification failed")


# p = 2^255 - 19 and L = 2^252 + 27742317777372353535851937790883648493.
_FIELD_P = (1 << 255) - 19
_GROUP_L = (1 << 252) + 27742317777372353535851937790883648493
# y-coordinates (sign bit cleared) of every small-order point (Appendix B).
_SMALL_ORDER_Y = frozenset(
    {
        0,
        1,
        _FIELD_P - 1,
        int.from_bytes(bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"), "little"),
        int.from_bytes(bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"), "little"),
    }
)


def _is_strict_point(encoding: bytes) -> bool:
    """Canonical encoding (y < p) of a point that is not of small order."""
    y = int.from_bytes(encoding, "little") & ((1 << 255) - 1)
    return y < _FIELD_P and y not in _SMALL_ORDER_Y


def verify_ed25519_strict(message: bytes, signature: bytes, public_key: bytes) -> bool:
    """Ed25519 verification under the deterministic rules of Agent Identity
    Section 3.1: canonical, non-small-order ``A`` and ``R``, reduced ``S``,
    and the cofactorless equation."""
    if len(signature) != 64 or len(public_key) != 32:
        return False
    if not _is_strict_point(public_key) or not _is_strict_point(signature[:32]):
        return False
    if int.from_bytes(signature[32:], "little") >= _GROUP_L:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


def _raw_public_key(public_key: Ed25519PublicKey | bytes) -> bytes:
    if isinstance(public_key, (bytes, bytearray)):
        return bytes(public_key)
    return public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)


def parse_strict_json(text: str | bytes) -> Any:
    """Parses signed JSON strictly (Agent Identity Section 4.1): rejects
    duplicate member names, unpaired surrogates, and integers outside the safe
    range. ``json.loads`` silently keeps the last of two duplicate names, so
    parse raw request bodies with this before hashing."""

    def fail(message: str) -> AgentProtocolError:
        return AgentProtocolError("invalid_event", f"invalid JSON: {message}")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise fail(f"duplicate member name {json.dumps(key)}")
            result[key] = value
        return result

    def parse_int(value: str) -> int:
        number = int(value)
        if abs(number) > MAX_SAFE_NONCE:
            raise fail("integer outside the safe range")
        return number

    def parse_float(value: str) -> float:
        number = float(value)
        if not math.isfinite(number):
            raise fail("number out of range")
        if number.is_integer() and abs(number) > MAX_SAFE_NONCE:
            raise fail("integer outside the safe range")
        return number

    def parse_constant(value: str) -> Any:
        raise fail(f"unexpected token {value}")

    try:
        value = json.loads(
            text.decode("utf-8") if isinstance(text, (bytes, bytearray)) else text,
            object_pairs_hook=pairs,
            parse_int=parse_int,
            parse_float=parse_float,
            parse_constant=parse_constant,
        )
    except AgentProtocolError:
        raise
    except (ValueError, RecursionError) as exc:
        raise fail(str(exc)) from exc
    _reject_unpaired_surrogates(value, 0, fail)
    return value


def _reject_unpaired_surrogates(value: Any, depth: int, fail: Callable[[str], AgentProtocolError]) -> None:
    # json.loads joins escaped surrogate pairs, so any surrogate left is unpaired.
    if isinstance(value, str):
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            raise fail("unpaired surrogate in string")
    elif isinstance(value, dict):
        if depth >= 127:
            raise fail("nesting too deep")
        for key, item in value.items():
            _reject_unpaired_surrogates(key, 0, fail)
            _reject_unpaired_surrogates(item, depth + 1, fail)
    elif isinstance(value, list):
        if depth >= 127:
            raise fail("nesting too deep")
        for item in value:
            _reject_unpaired_surrogates(item, depth + 1, fail)


def parse_envelope_json(text: str | bytes) -> Envelope:
    """:func:`parse_strict_json` for a signed envelope, checking its outer shape."""
    value = parse_strict_json(text)
    if (
        not isinstance(value, dict)
        or not isinstance(value.get("hash"), str)
        or not isinstance(value.get("signature"), str)
        or not isinstance(value.get("event"), dict)
    ):
        raise AgentProtocolError("invalid_event", "envelope must contain hash, event, and signature")
    for key in value:
        if key not in ("hash", "event", "signature"):
            raise AgentProtocolError("invalid_event", f"unknown envelope field: {key}")
    return value


def verify_envelope(envelope: Envelope) -> None:
    digest = _checked_event_hash(envelope)
    verify_event_hash_signature(public_key_bytes(envelope["event"]["actor"]), digest, envelope["signature"])


def verify_timestamp(created_at: int, now_ms: int, window_ms: int) -> None:
    if window_ms < 0 or abs(created_at - now_ms) > window_ms:
        raise AgentProtocolError("timestamp_out_of_window", "timestamp is outside the allowed live-write window")


@dataclass(frozen=True)
class SubmissionResult:
    """Outcome of :func:`verify_submission`: an exact resubmission of an
    accepted envelope, or a new live write with the nonce now recorded."""

    kind: Literal["resubmission", "accepted"]
    max_nonce: int | None = None


def verify_submission(
    envelope: Envelope,
    nonce_store: NonceStore,
    *,
    is_accepted: Callable[[str], bool] | None = None,
    now_ms: int | None = None,
    window_ms: int = DEFAULT_LIVE_WRITE_WINDOW_MS,
    nonce_ttl_ms: int = DEFAULT_NONCE_TTL_MS,
) -> SubmissionResult:
    """Agent Identity Section 6.1 for one submission: verifies the envelope,
    answers an exact resubmission of an accepted envelope before the time
    window and nonce checks (Section 6.3), and otherwise enforces both."""
    verify_envelope(envelope)
    if is_accepted is not None and is_accepted(envelope["hash"]):
        return SubmissionResult("resubmission")
    max_nonce = _record_live_nonce(envelope, nonce_store, now_ms, window_ms, nonce_ttl_ms)
    return SubmissionResult("accepted", max_nonce)


def verify_live_envelope(envelope: Envelope, nonce_store: NonceStore, *, now_ms: int | None = None, window_ms: int = DEFAULT_LIVE_WRITE_WINDOW_MS, nonce_ttl_ms: int = DEFAULT_NONCE_TTL_MS) -> int:
    verify_envelope(envelope)
    return _record_live_nonce(envelope, nonce_store, now_ms, window_ms, nonce_ttl_ms)


def _record_live_nonce(envelope: Envelope, nonce_store: NonceStore, now_ms: int | None,
                       window_ms: int, nonce_ttl_ms: int) -> int:
    now = unix_ms() if now_ms is None else now_ms
    event = envelope["event"]
    verify_timestamp(event["created_at"], now, window_ms)
    if type(nonce_ttl_ms) is not int or nonce_ttl_ms < 0:
        raise AgentProtocolError("invalid_nonce", "invalid nonce cache ttl")
    return nonce_store.check_and_update(event["actor"], event["nonce"], now, max(nonce_ttl_ms, 2 * window_ms))


def create_request_jwt_claims(agent_id: AgentId, binding: RequestBinding, issued_at: int, ttl_secs: int) -> dict[str, Any]:
    return {
        "iss": agent_id,
        "sub": agent_id,
        "aud": binding.audience,
        "iat": issued_at,
        "exp": issued_at + ttl_secs,
    }


def verify_request_jwt(
    token: str,
    *,
    audience: str,
    now_secs: int | None = None,
    max_ttl_secs: int = DEFAULT_REQUEST_JWT_TTL_SECS,
    max_clock_skew_secs: int = DEFAULT_REQUEST_JWT_SKEW_SECS,
) -> dict[str, Any]:
    if not isinstance(token, str):
        raise AgentProtocolError("invalid_token", "expected three compact JWS parts")
    parts = token.split(".")
    if len(parts) != 3:
        raise AgentProtocolError("invalid_token", "expected three compact JWS parts")
    header = _jwt_segment(parts[0])
    claims = _jwt_segment(parts[1])
    try:
        signature = _base64url_decode(parts[2])
    except AgentProtocolError as exc:
        raise AgentProtocolError("invalid_token", str(exc)) from exc
    signing_input = f"{parts[0]}.{parts[1]}".encode()
    if "crit" in header:
        raise AgentProtocolError("invalid_token", "unsupported crit header")
    if any(type(claims.get(name)) is not int or abs(claims[name]) > MAX_SAFE_NONCE for name in ("iat", "exp")):
        raise AgentProtocolError("invalid_token", "iat and exp must be integers")

    if header.get("alg") != "EdDSA":
        raise AgentProtocolError("invalid_token", "alg must be EdDSA")
    if header.get("typ") != "JWT":
        raise AgentProtocolError("invalid_token", "typ must be JWT")
    if (
        not isinstance(header.get("kid"), str)
        or header.get("kid") != claims.get("iss")
        or claims.get("iss") != claims.get("sub")
    ):
        raise AgentProtocolError("invalid_token", "kid, iss, and sub must identify the same Agent ID")

    try:
        public_key = public_key_bytes(header["kid"])
    except AgentProtocolError as exc:
        raise AgentProtocolError("invalid_token", str(exc)) from exc
    if not verify_ed25519_strict(signing_input, signature, public_key):
        raise AgentProtocolError("invalid_token", "JWT signature verification failed")

    if claims.get("aud") != audience:
        raise AgentProtocolError("invalid_token", "aud mismatch")

    if type(max_ttl_secs) is not int or max_ttl_secs < 1 or max_ttl_secs > MAX_SAFE_NONCE:
        raise AgentProtocolError("invalid_token", "invalid max_ttl_secs")
    if type(max_clock_skew_secs) is not int or max_clock_skew_secs < 0 or max_clock_skew_secs > MAX_SAFE_NONCE:
        raise AgentProtocolError("invalid_token", "invalid max_clock_skew_secs")

    now = now_secs if now_secs is not None else unix_secs()
    if claims["exp"] <= claims["iat"]:
        raise AgentProtocolError("invalid_token", "exp must be greater than iat")
    if claims["iat"] > now + max_clock_skew_secs or claims["exp"] <= now:
        raise AgentProtocolError("invalid_token", "iat/exp outside valid time window")
    if claims["exp"] - claims["iat"] > max_ttl_secs:
        raise AgentProtocolError("invalid_token", "JWT ttl exceeds maximum")
    return claims


def validate_origin(value: Any) -> None:
    """Checks that ``value`` is a serialized HTTPS origin (Agent Identity
    Section 4.4): WHATWG URL parsing and origin serialization must reproduce it
    exactly. Python has no WHATWG parser, so this re-serializes the host the
    way WHATWG does for the ASCII, IPv4, and IPv6 forms that can appear."""
    if not isinstance(value, str) or any(c.isspace() for c in value) or "\\" in value or "%" in value:
        raise AgentProtocolError("invalid_url", f"origin must be a serialized HTTPS origin: {value!r}")
    try:
        parsed = urlparse(value)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError("not an https URL")
        canonical = _serialize_origin(parsed)
        host = parsed.hostname
        if re.fullmatch(r"(?:[0-9]+|0[xX][0-9a-fA-F]+)", host.rstrip(".").split(".")[-1]):
            ipaddress.IPv4Address(host)
    except (ValueError, UnicodeError, AttributeError) as exc:
        raise AgentProtocolError("invalid_url", f"origin must be a serialized HTTPS origin: {value!r}") from exc
    if value != canonical:
        raise AgentProtocolError("invalid_url", f"origin must be a serialized HTTPS origin: {value!r}")


def _serialize_origin(parsed: ParseResult) -> str:
    host = parsed.hostname
    if ":" in host:
        host = "[" + ipaddress.IPv6Address(host).compressed + "]"
    elif not host.isascii():
        # Keep ASCII labels such as knowledge_api when encoding Unicode labels.
        host = ".".join(
            label if label.isascii() else idna.alabel(label).decode("ascii")
            for label in idna.uts46_remap(host, std3_rules=False).split(".")
        )
    port = parsed.port
    default_port = 443 if parsed.scheme == "https" else 80
    return f"{parsed.scheme}://{host}" + (f":{port}" if port not in (None, default_port) else "")


def service_origin(url: str) -> str:
    """Derives the request JWT ``aud`` from a request URL: the service origin —
    scheme, host, and non-default port, with no path (Agent Identity Section 7)."""
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ("https", "http") or not parsed.hostname:
            raise ValueError("missing HTTP(S) host")
        return _serialize_origin(parsed)
    except (ValueError, UnicodeError) as exc:
        raise AgentProtocolError("invalid_url", f"not an HTTP(S) URL: {url}") from exc


def unix_ms() -> int:
    return int(time.time() * 1000)


def unix_secs() -> int:
    return int(time.time())


def validate_nonce(nonce: int) -> None:
    if type(nonce) is not int or nonce < 1 or nonce > MAX_SAFE_NONCE:
        raise AgentProtocolError("invalid_nonce", "nonce must be a positive integer less than or equal to 9007199254740991")


def _base64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _jwt_segment(value: str) -> dict[str, Any]:
    """A JWT header or claims segment: canonical base64url of a strict I-JSON object."""
    try:
        parsed = parse_strict_json(_base64url_decode(value).decode("utf-8"))
    except (AgentProtocolError, UnicodeDecodeError) as exc:
        raise AgentProtocolError("invalid_token", "JWT segment is not strict JSON") from exc
    if not isinstance(parsed, dict):
        raise AgentProtocolError("invalid_token", "JWT segment must be a JSON object")
    return parsed


def _base64url_decode(value: str) -> bytes:
    """Canonical base64url decoding: URL-safe alphabet, no padding, zero
    trailing bits. Receivers MUST reject non-canonical encodings, otherwise
    one value gains multiple distinct string forms and corrupts string-keyed
    comparisons."""
    if not re.fullmatch(r"[A-Za-z0-9_-]*", value):
        raise AgentProtocolError("invalid_encoding", "expected canonical base64url without padding")
    padding = "=" * ((4 - len(value) % 4) % 4)
    try:
        data = base64.urlsafe_b64decode(value + padding)
    except (ValueError, TypeError) as exc:
        raise AgentProtocolError("invalid_encoding", "expected canonical base64url without padding") from exc
    if _base64url_encode(data) != value:
        raise AgentProtocolError("invalid_encoding", "expected canonical base64url without padding")
    return data


def _valid_event_hash_bytes(event_hash: bytes) -> bytes:
    if len(event_hash) != 32:
        raise AgentProtocolError("invalid_event_hash", f"event hash must be 32 bytes, got {len(event_hash)}")
    return event_hash


def validate_list_response(response: Any) -> None:
    """Validates the shared ``ListResponse`` invariants (Agent Identity Section 8.2):
    ``result`` must be a list, ``next_cursor`` (when present) must be a non-empty
    string, and an empty ``result`` page must not carry ``next_cursor``."""
    if not isinstance(response, dict) or not isinstance(response.get("result"), list):
        raise AgentProtocolError("invalid_response", "list response requires a result array")
    if "next_cursor" in response:
        cursor = response["next_cursor"]
        if not isinstance(cursor, str) or not cursor:
            raise AgentProtocolError("invalid_response", "next_cursor must be a non-empty string")
        if not response["result"]:
            raise AgentProtocolError("invalid_response", "empty list page must not carry next_cursor")

