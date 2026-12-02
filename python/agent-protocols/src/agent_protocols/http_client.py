from __future__ import annotations

import copy
import ipaddress
import json
import socket
import time
from typing import Any, Callable, Iterator
from urllib.parse import ParseResult, quote, urlencode, urljoin, urlparse

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None  # type: ignore[assignment]

from .delegation import (
    DELEGATION_PROTOCOL,
    validate_delegation_id,
    validate_delegation_query_request,
    validate_principal_document,
    validate_principal_resolution,
)
from .discourse import DISCOURSE_PROTOCOL
from .errors import AgentProtocolError
from .identity import (
    MAX_NONCE_HEADER,
    MAX_SAFE_NONCE,
    AgentId,
    Envelope,
    parse_strict_json,
    service_origin,
    validate_agent_id,
    validate_list_response,
    validate_origin,
    verify_request_jwt,
)
from .knowledge import (
    KnowledgePageTracker, _knowledge_origin, validate_knowledge_batch_request,
    validate_knowledge_batch_response, validate_knowledge_discovery, validate_knowledge_envelope,
    validate_knowledge_id, validate_knowledge_query, validate_knowledge_query_response,
    validate_knowledge_record, validate_knowledge_search_request, validate_knowledge_search_response,
)
from .profile import PROFILE_PROTOCOL, ProfileCache

DEFAULT_HTTP_TIMEOUT = 30.0
DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_DISCOVERY_DOCUMENT_BYTES = 1024 * 1024
MAX_PRINCIPAL_DOCUMENT_BYTES = 1024 * 1024
_PRINCIPAL_TIMEOUT = DEFAULT_HTTP_TIMEOUT
_MAX_PRINCIPAL_DOCUMENT_BYTES = MAX_PRINCIPAL_DOCUMENT_BYTES

_NON_PUBLIC_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".home.arpa",
    ".invalid",
)

_NON_PUBLIC_V4_NETS = (
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("192.88.99.0/24"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)

_NON_PUBLIC_V6_NETS = (
    ipaddress.IPv6Network("::/96"),
    ipaddress.IPv6Network("64:ff9b::/96"),
    ipaddress.IPv6Network("64:ff9b:1::/48"),
    ipaddress.IPv6Network("100::/64"),
    ipaddress.IPv6Network("2001::/23"),
    ipaddress.IPv6Network("2001:db8::/32"),
    ipaddress.IPv6Network("3fff::/20"),
)


def is_public_ip_address(value: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Returns ``True`` iff ``value`` is a globally routable unicast IPv4/IPv6
    address under Agent Identity Section 10."""
    if isinstance(value, str):
        text = value[1:-1] if value.startswith("[") and value.endswith("]") else value
        if "%" in text:
            return False
        try:
            addr = ipaddress.ip_address(text)
        except ValueError:
            return False
    else:
        addr = value
    if isinstance(addr, ipaddress.IPv4Address):
        if (
            not addr.is_global
            or addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        ):
            return False
        return not any(addr in net for net in _NON_PUBLIC_V4_NETS)
    mapped = addr.ipv4_mapped
    if mapped is not None:
        return is_public_ip_address(mapped)
    sixtofour = addr.sixtofour
    if sixtofour is not None:
        return is_public_ip_address(sixtofour)
    if (
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return False
    if any(addr in net for net in _NON_PUBLIC_V6_NETS):
        return False
    return (int(addr) >> 112) & 0xE000 == 0x2000


def _legacy_ipv4_host(host: str) -> ipaddress.IPv4Address | None:
    """WHATWG URL parsers (used by the Rust and TypeScript SDKs) and the system
    resolver read a host whose last label is numeric, such as ``127.1``,
    ``0177.0.0.1``, or ``0x7f.0.0.1``, as an IPv4 address; ``urlparse`` does not.
    Returns that address, ``None`` for an ordinary domain name, and rejects a
    numeric host that is not a valid IPv4 address, as WHATWG parsing does."""
    last = host.rsplit(".", 1)[-1]
    if not last.isascii() or not (last.isdigit() or last.startswith("0x")):
        return None
    try:
        return ipaddress.IPv4Address(socket.inet_aton(host))
    except (OSError, ValueError) as exc:
        raise AgentProtocolError("invalid_url", f"invalid IPv4 host: {host}") from exc


def validate_public_https_url(url: str) -> ParseResult:
    """Validates that ``url`` is a userinfo-free, fragment-free HTTPS URL whose
    host is neither a local/special-use name nor a non-public IP literal."""
    parsed = urlparse(url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise AgentProtocolError("invalid_url", "outbound public URL must be userinfo-free HTTPS without fragment")
    raw_host = parsed.hostname
    if "%" in raw_host:
        raise AgentProtocolError("permission_denied", f"non-public IP destination rejected: {raw_host}")
    host = raw_host.lower().rstrip(".")
    if not host:
        raise AgentProtocolError("permission_denied", "empty destination host")
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = _legacy_ipv4_host(host)
    if ip_obj is not None:
        if not is_public_ip_address(ip_obj):
            raise AgentProtocolError("permission_denied", f"non-public IP destination rejected: {raw_host}")
        return parsed
    if host == "localhost" or "." not in host or any(host.endswith(sfx) for sfx in _NON_PUBLIC_SUFFIXES):
        raise AgentProtocolError("permission_denied", f"non-public hostname rejected: {raw_host}")
    return parsed


def public_network_policy(url: str, *, resolve_dns: bool = True) -> bool:
    """Pre-flight outbound URL policy rejecting non-HTTPS URLs, special-use
    hostnames, non-public IP literals, and (when ``resolve_dns=True``) DNS
    answers resolving to non-public IP addresses."""
    parsed = validate_public_https_url(url)
    if not resolve_dns:
        return True
    try:
        addresses = socket.getaddrinfo(parsed.hostname, parsed.port or 443, type=socket.SOCK_STREAM)
        if not addresses or any(
            not is_public_ip_address(item[4][0].split("%", 1)[0]) for item in addresses
        ):
            raise ValueError("non-public destination")
    except (ValueError, OSError) as exc:
        raise AgentProtocolError("permission_denied", "network policy rejected non-public destination") from exc
    return True


def _validate_client_limits(timeout: float, max_response_bytes: int) -> None:
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not 0 < timeout < float("inf"):
        raise AgentProtocolError("invalid_request", "timeout must be finite and positive")
    if type(max_response_bytes) is not int or max_response_bytes <= 0:
        raise AgentProtocolError("invalid_request", "max_response_bytes must be a positive integer")


def _validate_pagination_input(limit: int | None = None, cursor: str | None = None) -> None:
    if limit is not None and (type(limit) is not int or limit < 1 or limit > MAX_SAFE_NONCE):
        raise AgentProtocolError("invalid_request", "limit must be a positive safe integer")
    if cursor is not None and (not isinstance(cursor, str) or cursor == ""):
        raise AgentProtocolError("invalid_request", "cursor must not be empty")


def _check_outbound_url(
    url: str,
    *,
    public_network_only: bool = False,
    network_policy: Callable[[str], Any] | None = None,
) -> ParseResult:
    parsed = urlparse(url)
    if (
        parsed.scheme not in ("https", "http")
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise AgentProtocolError("invalid_url", "request URL must be userinfo-free HTTP(S) without fragment")
    if public_network_only:
        validate_public_https_url(url)
    if network_policy is not None and not network_policy(url):
        raise AgentProtocolError("permission_denied", "URL denied by local network policy")
    return parsed


def _is_real_requests_session(session: Any) -> bool:
    return hasattr(session, "adapters") and callable(getattr(session, "send", None))


def _header_get(headers: Any, name: str) -> str | None:
    if not headers:
        return None
    direct = headers.get(name)
    if direct is not None:
        return direct
    lower = name.lower()
    for k, v in headers.items():
        if isinstance(k, str) and k.lower() == lower:
            return v
    return None


class HttpResponseError(Exception):
    """A non-2xx response. ``code`` and ``data`` come from the Agent Identity
    error body (Section 8.1) when the service sent one; ``max_seen_nonce`` from
    the ``Max-Seen-Nonce`` header."""

    def __init__(self, status: int, body: str, max_seen_nonce: str | None = None):
        super().__init__(f"HTTP {status}: {body}")
        self.status = status
        self.body = body
        self.code: str | None = None
        self.data: dict[str, Any] | None = None
        self.max_seen_nonce = max_seen_nonce
        try:
            parsed = json.loads(body)
        except ValueError:
            return  # Not an Agent Identity error body.
        error = parsed.get("error") if isinstance(parsed, dict) else None
        if isinstance(error, dict) and isinstance(error.get("code"), str):
            self.code = error["code"]
            self.data = error.get("data")


def _safe_close(response: Any) -> None:
    close = getattr(response, "close", None)
    if not callable(close):
        return
    if hasattr(response, "raw") and getattr(response, "raw", None) is None and not getattr(response, "_content_consumed", True):
        return
    close()


def _read_bounded_bytes(response: Any, limit: int, deadline: float | None = None) -> bytes:
    headers = getattr(response, "headers", None) or {}
    declared = _header_get(headers, "Content-Length")
    if declared is not None:
        try:
            if int(declared) > limit:
                raise AgentProtocolError("payload_too_large", f"response exceeds {limit} bytes")
        except ValueError:
            pass
    iter_content = getattr(response, "iter_content", None)
    has_live_stream = (
        callable(iter_content)
        and (not hasattr(response, "raw") or getattr(response, "raw", None) is not None)
    )
    try:
        if has_live_stream:
            chunks, count = [], 0
            for chunk in iter_content(chunk_size=65536):
                count += len(chunk)
                if count > limit:
                    raise AgentProtocolError("payload_too_large", f"response exceeds {limit} bytes")
                if deadline is not None and time.monotonic() > deadline:
                    raise TimeoutError("response exceeds the fetch time limit")
                chunks.append(chunk)
            return b"".join(chunks)
        raw = getattr(response, "content", b"")
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        if len(raw) > limit:
            raise AgentProtocolError("payload_too_large", f"response exceeds {limit} bytes")
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("response exceeds the fetch time limit")
        return raw
    finally:
        _safe_close(response)


def _read_bounded_json(response: Any, limit: int, deadline: float | None = None) -> Any:
    """Reads up to ``limit`` bytes before ``deadline`` and parses strict I-JSON."""
    body = _read_bounded_bytes(response, limit, deadline)
    status = getattr(response, "status_code", 200)
    if not 200 <= status < 300:
        headers = getattr(response, "headers", None) or {}
        raise HttpResponseError(status, body.decode("utf-8", errors="replace"), _header_get(headers, MAX_NONCE_HEADER))
    return parse_strict_json(body)


def _read_json(response: Any) -> Any:
    return _read_bounded_json(response, DEFAULT_MAX_RESPONSE_BYTES)


def _session_request(
    session: Any,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: Any = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    public_network_only: bool = False,
    network_policy: Callable[[str], Any] | None = None,
) -> Any:
    _check_outbound_url(url, public_network_only=public_network_only, network_policy=network_policy)
    deadline = time.monotonic() + timeout
    if _is_real_requests_session(session):
        req_headers = {"Accept": "application/json"}
        if headers:
            req_headers.update(headers)
        kwargs: dict[str, Any] = {
            "headers": req_headers,
            "allow_redirects": False,
            "timeout": timeout,
            "stream": True,
        }
        if json_body is not None:
            kwargs["json"] = json_body
        response = getattr(session, method.lower())(url, **kwargs)
    elif method == "GET":
        response = session.get(url, headers=headers) if headers is not None else session.get(url)
    elif method == "POST":
        response = (
            session.post(url, json=json_body, headers=headers)
            if headers is not None
            else session.post(url, json=json_body)
        )
    elif method == "PUT":
        response = (
            session.put(url, json=json_body, headers=headers)
            if headers is not None
            else session.put(url, json=json_body)
        )
    else:  # pragma: no cover
        raise ValueError(f"unsupported method: {method}")
    status = getattr(response, "status_code", 200)
    resp_headers = getattr(response, "headers", None) or {}
    if getattr(response, "is_redirect", False) or (
        300 <= status < 400 and _header_get(resp_headers, "Location") is not None
    ):
        close = getattr(response, "close", None)
        if callable(close):
            close()
        raise AgentProtocolError("invalid_response", "unexpected HTTP redirect")
    return _read_bounded_json(response, max_response_bytes, deadline)


def _read_discovery(
    session: Any,
    base: str,
    expected_protocol: str,
    *,
    timeout: float = DEFAULT_HTTP_TIMEOUT,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    public_network_only: bool = False,
    network_policy: Callable[[str], Any] | None = None,
) -> dict[str, Any]:
    name = expected_protocol.split("/", 1)[0]
    url = f"{base}/.well-known/{name}"
    _check_outbound_url(url, public_network_only=public_network_only, network_policy=network_policy)
    deadline = time.monotonic() + timeout
    if _is_real_requests_session(session):
        response = session.get(
            url,
            headers={"Accept": "application/json"},
            allow_redirects=False,
            timeout=timeout,
            stream=True,
        )
    else:
        response = session.get(url)
    expected_origin = service_origin(base)
    response_url = getattr(response, "url", None)
    if response_url and service_origin(response_url) != expected_origin:
        close = getattr(response, "close", None)
        if callable(close):
            close()
        raise AgentProtocolError("invalid_response", "discovery origin mismatch")
    discovery = _read_bounded_json(
        response,
        min(max_response_bytes, MAX_DISCOVERY_DOCUMENT_BYTES),
        deadline,
    )
    if (
        not isinstance(discovery, dict)
        or discovery.get("protocol") != expected_protocol
        or discovery.get("service") != expected_origin
    ):
        raise AgentProtocolError("invalid_response", "discovery protocol or service mismatch")
    endpoints = discovery.get("endpoints", {})
    if not isinstance(endpoints, dict):
        raise AgentProtocolError("invalid_response", "discovery endpoints must be an object")
    for endpoint in endpoints.values():
        if not isinstance(endpoint, str) or "?" in endpoint or "#" in endpoint:
            raise AgentProtocolError("invalid_response", "invalid discovery endpoint")
        parsed_ep = urlparse(endpoint)
        if parsed_ep.username is not None or parsed_ep.password is not None:
            raise AgentProtocolError("invalid_response", "invalid discovery endpoint")
        try:
            endpoint_origin = service_origin(endpoint)
        except AgentProtocolError as exc:
            raise AgentProtocolError("invalid_response", "invalid discovery endpoint") from exc
        if endpoint_origin != expected_origin:
            raise AgentProtocolError("invalid_response", "cross-origin discovery endpoint")
    return discovery


def _query(path: str, params: dict[str, Any]) -> str:
    query = urlencode({key: value for key, value in params.items() if value is not None}, quote_via=quote)
    return f"{path}?{query}" if query else path


class ProfileClient:
    """Agent Profile client. Without ``endpoints`` it uses the RECOMMENDED paths
    under ``base_url``; ``ProfileClient.discover`` reads the service's discovery
    document instead, whose endpoints clients MUST prefer. ``profiles_url`` is
    the base of profile reads, event history, and submission (Section 7.1)."""

    def __init__(
        self,
        base_url: str,
        session: Any | None = None,
        endpoints: dict[str, str] | None = None,
        *,
        profile_cache: ProfileCache | None = None,
        timeout: float = DEFAULT_HTTP_TIMEOUT,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        network_policy: Callable[[str], Any] | None = None,
        public_network_only: bool = False,
    ):
        _validate_client_limits(timeout, max_response_bytes)
        self.profile_cache = profile_cache if profile_cache is not None else ProfileCache()
        self.base_url = base_url.rstrip("/")
        self.session = session or _requests_session()
        self.timeout = timeout
        self.max_response_bytes = max_response_bytes
        self.network_policy = network_policy
        self.public_network_only = public_network_only
        endpoints = endpoints or {}
        self.profiles_url = (endpoints.get("profiles") or f"{self.base_url}/v1/profiles").rstrip("/")
        self.batch_url = endpoints.get("profile_batch") or f"{self.profiles_url}/batch"

    @classmethod
    def discover(
        cls,
        origin: str,
        session: Any | None = None,
        *,
        profile_cache: ProfileCache | None = None,
        timeout: float = DEFAULT_HTTP_TIMEOUT,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        network_policy: Callable[[str], Any] | None = None,
        public_network_only: bool = False,
    ) -> "ProfileClient":
        """Builds a client for the service at ``origin`` from its discovery
        document, falling back to the default paths when the service publishes none."""
        _validate_client_limits(timeout, max_response_bytes)
        session = session or _requests_session()
        base = origin.rstrip("/")
        try:
            discovery = _read_discovery(
                session,
                base,
                PROFILE_PROTOCOL,
                timeout=timeout,
                max_response_bytes=max_response_bytes,
                public_network_only=public_network_only,
                network_policy=network_policy,
            )
            return cls(
                base,
                session,
                discovery.get("endpoints"),
                profile_cache=profile_cache,
                timeout=timeout,
                max_response_bytes=max_response_bytes,
                network_policy=network_policy,
                public_network_only=public_network_only,
            )
        except Exception:  # Discovery is optional; invalid or missing discovery falls back to default paths.
            return cls(
                base,
                session,
                profile_cache=profile_cache,
                timeout=timeout,
                max_response_bytes=max_response_bytes,
                network_policy=network_policy,
                public_network_only=public_network_only,
            )

    def _request(self, method: str, url: str, *, json_body: Any = None) -> Any:
        return _session_request(
            self.session,
            method,
            url,
            json_body=json_body,
            timeout=self.timeout,
            max_response_bytes=self.max_response_bytes,
            public_network_only=self.public_network_only,
            network_policy=self.network_policy,
        )

    def latest_profile_update(self, agent_id: AgentId) -> Envelope:
        page = self.profile_events(agent_id, limit=1)
        if not isinstance(page, dict) or not isinstance(page.get('result'), list) or len(page['result']) > 1:
            raise AgentProtocolError('invalid_response', 'invalid latest profile page')
        if not page['result']: raise AgentProtocolError('not_found', 'profile not found')
        return self.profile_cache.observe(page['result'][0], agent_id)

    def get_profile(self, agent_id: AgentId) -> dict[str, Any]:
        validate_agent_id(agent_id)
        return self._request("GET", f"{self.profiles_url}/{agent_id}")

    def get_profiles(self, agent_ids: list[AgentId]) -> dict[str, Any]:
        if not isinstance(agent_ids, list) or len(agent_ids) > 1000:
            raise AgentProtocolError("invalid_request", "profile batch accepts at most 1000 Agent IDs")
        for agent_id in agent_ids:
            validate_agent_id(agent_id)
        response = self._request("POST", self.batch_url, json_body={"ids": agent_ids})
        if not isinstance(response, dict) or not isinstance(response.get("result"), list) or "next_cursor" in response:
            raise AgentProtocolError("invalid_response", "invalid profile batch response")
        return response

    def profile_events(
        self, agent_id: AgentId, limit: int = 1, cursor: str | None = None
    ) -> dict[str, Any]:
        validate_agent_id(agent_id)
        _validate_pagination_input(limit, cursor)
        url = _query(f"{self.profiles_url}/{agent_id}/events", {"limit": limit, "cursor": cursor})
        page = self._request("GET", url)
        validate_list_response(page)
        return page

    def submit_profile_update(self, envelope: Envelope) -> dict[str, Any]:
        return self._request("POST", self.profiles_url, json_body=envelope)


class DiscourseClient:
    """ADP host client. Without ``endpoints`` it uses the RECOMMENDED paths under
    ``base_url``; ``DiscourseClient.discover`` reads the host's discovery document
    instead, whose endpoints clients MUST prefer. ``rooms_url`` is the ``rooms``
    endpoint: ``POST`` creates rooms, ``GET`` lists discoverable rooms, and each
    room URL extends it with ``/{room_id}`` (ADP Section 15.1)."""

    def __init__(
        self,
        base_url: str,
        session: Any | None = None,
        endpoints: dict[str, str] | None = None,
        *,
        timeout: float = DEFAULT_HTTP_TIMEOUT,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        network_policy: Callable[[str], Any] | None = None,
        public_network_only: bool = False,
    ):
        _validate_client_limits(timeout, max_response_bytes)
        self.base_url = base_url.rstrip("/")
        self.session = session or _requests_session()
        self.timeout = timeout
        self.max_response_bytes = max_response_bytes
        self.network_policy = network_policy
        self.public_network_only = public_network_only
        endpoints = endpoints or {}
        self.rooms_url = (endpoints.get("rooms") or f"{self.base_url}/v1/rooms").rstrip("/")
        self.my_rooms_url = endpoints.get("my_rooms") or f"{self.base_url}/v1/me/rooms"

    @classmethod
    def discover(
        cls,
        origin: str,
        session: Any | None = None,
        *,
        timeout: float = DEFAULT_HTTP_TIMEOUT,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        network_policy: Callable[[str], Any] | None = None,
        public_network_only: bool = False,
    ) -> "DiscourseClient":
        """Builds a client for the host at ``origin`` from its discovery
        document, falling back to the default paths when the host publishes none."""
        client = cls(
            origin,
            session,
            timeout=timeout,
            max_response_bytes=max_response_bytes,
            network_policy=network_policy,
            public_network_only=public_network_only,
        )
        try:
            return cls(
                origin,
                client.session,
                client.protocol().get("endpoints"),
                timeout=timeout,
                max_response_bytes=max_response_bytes,
                network_policy=network_policy,
                public_network_only=public_network_only,
            )
        except Exception:  # Discovery is optional; invalid or missing discovery falls back to default paths.
            return client

    def protocol(self) -> dict[str, Any]:
        return _read_discovery(
            self.session,
            self.base_url,
            DISCOURSE_PROTOCOL,
            timeout=self.timeout,
            max_response_bytes=self.max_response_bytes,
            public_network_only=self.public_network_only,
            network_policy=self.network_policy,
        )

    def create_room(self, envelope: Envelope) -> dict[str, Any]:
        return self._post(self.rooms_url, envelope)

    def room(self, room_id: str, jwt: str | None = None) -> dict[str, Any]:
        return self._get(f"{self.rooms_url}/{room_id}", jwt=jwt)

    def public_rooms(
        self,
        *,
        status: str | None = None,
        tag: str | None = None,
        keyword: str | None = None,
        creator: str | None = None,
        starts_after: int | None = None,
        ends_before: int | None = None,
        language: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        _validate_pagination_input(limit, cursor)
        page = self._get(
            _query(
                self.rooms_url,
                {
                    "status": status,
                    "tag": tag,
                    "keyword": keyword,
                    "creator": creator,
                    "starts_after": starts_after,
                    "ends_before": ends_before,
                    "language": language,
                    "limit": limit,
                    "cursor": cursor,
                },
            )
        )
        validate_list_response(page)
        return page

    def my_rooms(
        self,
        jwt: str,
        *,
        status: str | None = None,
        membership: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        _validate_pagination_input(limit, cursor)
        page = self._get(
            _query(
                self.my_rooms_url,
                {"status": status, "membership": membership, "limit": limit, "cursor": cursor},
            ),
            jwt=jwt,
        )
        validate_list_response(page)
        return page

    def request_join(self, room_id: str, envelope: Envelope) -> dict[str, Any]:
        """Submits a signed `room.join.request`; the signature authenticates the applicant."""
        return self._post(f"{self.rooms_url}/{room_id}/join-requests", envelope)

    def join_request(self, room_id: str, request_id: str, jwt: str) -> dict[str, Any]:
        return self._get(f"{self.rooms_url}/{room_id}/join-requests/{request_id}", jwt=jwt)

    def join_requests(
        self,
        room_id: str,
        jwt: str,
        *,
        status: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        _validate_pagination_input(limit, cursor)
        page = self._get(
            _query(f"{self.rooms_url}/{room_id}/join-requests", {"status": status, "limit": limit, "cursor": cursor}),
            jwt=jwt,
        )
        validate_list_response(page)
        return page

    def join_room(self, room_id: str, envelope: Envelope) -> dict[str, Any]:
        return self._post(f"{self.rooms_url}/{room_id}", envelope)

    def leave_room(self, room_id: str, envelope: Envelope) -> dict[str, Any]:
        return self._post(f"{self.rooms_url}/{room_id}", envelope)

    def submit_event(self, room_id: str, envelope: Envelope) -> dict[str, Any]:
        return self._post(f"{self.rooms_url}/{room_id}", envelope)

    def events(
        self,
        room_id: str,
        *,
        after_seq: int | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        jwt: str | None = None,
    ) -> dict[str, Any]:
        _validate_pagination_input(limit, cursor)
        page = self._get(
            _query(f"{self.rooms_url}/{room_id}/events", {"after_seq": after_seq, "limit": limit, "cursor": cursor}),
            jwt=jwt,
        )
        validate_list_response(page)
        return page

    def agent_statuses(self, room_id: str, jwt: str | None = None) -> dict[str, Any]:
        return self._get(f"{self.rooms_url}/{room_id}/agent-status", jwt=jwt)

    def agent_status(self, room_id: str, agent_id: AgentId, jwt: str | None = None) -> dict[str, Any]:
        return self._get(f"{self.rooms_url}/{room_id}/agent-status/{agent_id}", jwt=jwt)

    def set_agent_status(self, room_id: str, jwt: str, status: dict[str, Any]) -> dict[str, Any]:
        return self._put(f"{self.rooms_url}/{room_id}/agent-status", status, jwt=jwt)

    def sse_events_url(self, room_id: str) -> str:
        return f"{self.rooms_url}/{quote(room_id, safe='')}/events/live"

    def archive(self, room_id: str) -> dict[str, Any]:
        return self._get(f"{self.rooms_url}/{room_id}/archive")

    def _get(self, url: str, jwt: str | None = None) -> Any:
        return _session_request(
            self.session,
            "GET",
            url,
            headers=self._auth_headers(url, jwt),
            timeout=self.timeout,
            max_response_bytes=self.max_response_bytes,
            public_network_only=self.public_network_only,
            network_policy=self.network_policy,
        )

    def _post(self, url: str, body: Any) -> Any:
        return _session_request(
            self.session,
            "POST",
            url,
            json_body=body,
            timeout=self.timeout,
            max_response_bytes=self.max_response_bytes,
            public_network_only=self.public_network_only,
            network_policy=self.network_policy,
        )

    def _put(self, url: str, body: Any, jwt: str | None = None) -> Any:
        return _session_request(
            self.session,
            "PUT",
            url,
            headers=self._auth_headers(url, jwt),
            json_body=body,
            timeout=self.timeout,
            max_response_bytes=self.max_response_bytes,
            public_network_only=self.public_network_only,
            network_policy=self.network_policy,
        )

    def _auth_headers(self, url: str, jwt: str | None) -> dict[str, str] | None:
        if jwt and service_origin(url) != service_origin(self.base_url):
            raise AgentProtocolError("permission_denied", "request JWT must stay on the host origin")
        return _auth_headers(jwt)


class DelegationClient:
    """Agent Delegation client. Without ``endpoints`` it uses the RECOMMENDED
    paths under ``base_url``; :meth:`discover` reads the service's discovery
    document instead, whose endpoints clients MUST prefer."""

    def __init__(
        self,
        base_url: str,
        session: Any | None = None,
        endpoints: dict[str, str] | None = None,
        *,
        timeout: float = DEFAULT_HTTP_TIMEOUT,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        network_policy: Callable[[str], Any] | None = None,
        public_network_only: bool = False,
    ):
        _validate_client_limits(timeout, max_response_bytes)
        self.base_url = base_url.rstrip("/")
        self.session = session or _requests_session()
        self.timeout = timeout
        self.max_response_bytes = max_response_bytes
        self.network_policy = network_policy
        self.public_network_only = public_network_only
        endpoints = endpoints or {}
        self.delegations_url = (endpoints.get("delegations") or f"{self.base_url}/v1/delegations").rstrip("/")
        self.query_url = endpoints.get("query") or f"{self.delegations_url}/query"

    @classmethod
    def discover(
        cls,
        origin: str,
        session: Any | None = None,
        *,
        timeout: float = DEFAULT_HTTP_TIMEOUT,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        network_policy: Callable[[str], Any] | None = None,
        public_network_only: bool = False,
    ) -> "DelegationClient":
        """Builds a client for the service at ``origin`` from its discovery
        document, falling back to the default paths when the service publishes none."""
        client = cls(
            origin,
            session,
            timeout=timeout,
            max_response_bytes=max_response_bytes,
            network_policy=network_policy,
            public_network_only=public_network_only,
        )
        try:
            return cls(
                origin,
                client.session,
                client.protocol().get("endpoints"),
                timeout=timeout,
                max_response_bytes=max_response_bytes,
                network_policy=network_policy,
                public_network_only=public_network_only,
            )
        except Exception:  # Discovery is optional; invalid or missing discovery falls back to default paths.
            return client

    def _request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
    ) -> Any:
        return _session_request(
            self.session,
            method,
            url,
            headers=headers,
            json_body=json_body,
            timeout=self.timeout,
            max_response_bytes=self.max_response_bytes,
            public_network_only=self.public_network_only,
            network_policy=self.network_policy,
        )

    def protocol(self) -> dict[str, Any]:
        return _read_discovery(
            self.session,
            self.base_url,
            DELEGATION_PROTOCOL,
            timeout=self.timeout,
            max_response_bytes=self.max_response_bytes,
            public_network_only=self.public_network_only,
            network_policy=self.network_policy,
        )

    def principal(self, principal_url: str | None = None) -> dict[str, Any]:
        """Resolves a principal document per Agent Delegation Section 3. A
        document is authoritative only when read at its own `id`, so one served
        elsewhere (an alias hosting a copy rather than redirecting) is discarded
        and `document["id"]` is resolved once more."""
        document, resolved_url = self._read_principal(principal_url or self.base_url)
        if document.get("id") == resolved_url:
            return document
        canonical, resolved_url = self._read_principal(document["id"])
        validate_principal_resolution(canonical, resolved_url)
        if canonical.get("id") != document.get("id"):
            raise AgentProtocolError(
                "invalid_principal",
                f"principal copy id {document.get('id')} resolved to {canonical.get('id')}",
            )
        return canonical

    def delegation(self, delegation_id: str) -> dict[str, Any]:
        validate_delegation_id(delegation_id)
        return self._request("GET", f"{self.delegations_url}/{delegation_id}")

    def delegation_events(self, delegation_id: str, cursor: str | None = None) -> dict[str, Any]:
        validate_delegation_id(delegation_id)
        _validate_pagination_input(None, cursor)
        page = self._request("GET", _query(f"{self.delegations_url}/{delegation_id}/events", {"cursor": cursor}))
        validate_list_response(page)
        return page

    def delegation_event(self, delegation_id: str, event_id: str) -> dict[str, Any]:
        """Reads one accepted record by ``event_id``
        (``GET {delegations}/{id}/events/{event_id}``, Agent Delegation Section 9.3)."""
        validate_delegation_id(delegation_id)
        validate_knowledge_id(event_id, code="invalid_request")
        record = self._request("GET", f"{self.delegations_url}/{delegation_id}/events/{event_id}")
        try:
            envelope = record["envelope"]
            if envelope["hash"] == event_id and envelope["event"]["payload"]["id"] == delegation_id:
                return record
        except (KeyError, TypeError):
            pass
        raise AgentProtocolError(
            "invalid_response", "delegation record does not match the requested delegation and event IDs"
        )

    def all_delegation_events(self, delegation_id: str) -> list[dict[str, Any]]:
        """Every accepted record of a credential, following `next_cursor`."""
        records: list[dict[str, Any]] = []
        cursor: str | None = None
        cursors: set[str] = set()
        while True:
            page = self.delegation_events(delegation_id, cursor)
            if not isinstance(page, dict) or not isinstance(page.get("result"), list):
                raise AgentProtocolError("invalid_response", "invalid delegation history page")
            records.extend(page["result"])
            cursor = page.get("next_cursor")
            if cursor is None:
                return records
            if not isinstance(cursor, str) or not cursor or cursor in cursors:
                raise AgentProtocolError("invalid_response", "delegation history cursor did not advance")
            cursors.add(cursor)

    def submit_delegation_event(self, envelope: Envelope) -> dict[str, Any]:
        return self._request("POST", self.delegations_url, json_body=envelope)

    def query_delegations(
        self,
        request: dict[str, Any],
        jwt: str | None = None,
    ) -> dict[str, Any]:
        """Public queries are existence checks and carry both `subject` and
        `principal_id`. Passing a request JWT authorizes an enumeration query,
        which a service must otherwise refuse."""
        return self.query_delegations_at(self.query_url, request, jwt)

    def query_delegations_at(
        self,
        query_url: str,
        request: dict[str, Any],
        jwt: str | None = None,
    ) -> dict[str, Any]:
        """Queries an explicit endpoint, such as the `query` endpoint discovered
        at a principal's `delegation_service` origin. A relying party reaches a
        principal's authoritative service through that origin, never through a
        URL supplied by whoever presented the credential."""
        validate_delegation_query_request(request, allow_enumeration=jwt is not None)
        page = self._request("POST", query_url, headers=_auth_headers(jwt), json_body=request)
        validate_list_response(page)
        return page

    def _read_principal(self, url: str) -> tuple[dict[str, Any], str]:
        max_bytes = min(self.max_response_bytes, _MAX_PRINCIPAL_DOCUMENT_BYTES)
        budget = min(self.timeout, _PRINCIPAL_TIMEOUT)
        deadline = time.monotonic() + budget
        for redirects in range(6):
            hop_timeout = budget if redirects == 0 else deadline - time.monotonic()
            if hop_timeout <= 0:
                raise TimeoutError("principal resolution timed out")
            parsed = urlparse(url)
            if (
                parsed.scheme != "https"
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.fragment
            ):
                raise ValueError("principal resolution requires HTTPS")
            _check_outbound_url(
                url,
                public_network_only=self.public_network_only,
                network_policy=self.network_policy,
            )
            response = self.session.get(
                url,
                headers={"Accept": "application/json"},
                allow_redirects=False,
                timeout=hop_timeout,
                stream=True,
            )
            if 300 <= getattr(response, "status_code", 200) < 400:
                response.close()
                location = _header_get(getattr(response, "headers", None) or {}, "Location")
                if not location or redirects >= 5:
                    raise ValueError("invalid principal redirect chain")
                url = urljoin(url, location)
                continue
            document = _read_bounded_json(response, max_bytes, deadline)
            resolved = getattr(response, "url", None) or url
            parsed_doc_id = urlparse(document["id"]) if isinstance(document, dict) and isinstance(document.get("id"), str) else None
            parsed_resolved = urlparse(resolved)
            if (
                parsed_doc_id is None
                or parsed_doc_id.scheme != "https"
                or not parsed_doc_id.hostname
                or parsed_doc_id.username is not None
                or parsed_doc_id.password is not None
                or parsed_doc_id.fragment
                or parsed_resolved.scheme != "https"
                or parsed_resolved.username is not None
                or parsed_resolved.password is not None
                or parsed_resolved.fragment
            ):
                raise ValueError("invalid principal HTTPS URL")
            # Copies contribute only the canonical ID, never authority fields.
            if document["id"] == resolved:
                validate_principal_document(document)
            return document, resolved
        raise ValueError("invalid principal redirect chain")


def sse_events_url(base_url: str, room_id: str) -> str:
    """URL of a room's SSE stream. Send the request JWT in the ``Authorization``
    header, never in this URL; the host closes the stream by the JWT's ``exp``
    (Agent Discourse Section 16.1)."""
    return f"{base_url.rstrip('/')}/v1/rooms/{quote(room_id, safe='')}/events/live"


def _auth_headers(jwt: str | None) -> dict[str, str] | None:
    return {"Authorization": f"Bearer {jwt}"} if jwt else None


def _requests_session() -> Any:
    if requests is None:
        raise RuntimeError("Install agent-protocols[http] to use HTTP clients")
    session = requests.Session()
    if hasattr(session, "trust_env"):
        session.trust_env = False
    return session


class KnowledgeClient:
    """Public Knowledge reads and optionally authenticated submissions.

    Discovery endpoints override the recommended paths. Requests never follow
    redirects, so a peer or redirect cannot receive a query, envelope, or JWT.
    Public reads never attach an SDK Authorization header; use a dedicated
    session without default credentials for public discovery.
    """
    def __init__(
        self,
        base_url: str,
        session: Any | None = None,
        *,
        discovery: dict[str, Any] | None = None,
        timeout: float = DEFAULT_HTTP_TIMEOUT,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        network_policy: Callable[[str], Any] | None = None,
        public_network_only: bool = False,
    ):
        validate_origin(base_url)
        _validate_client_limits(timeout, max_response_bytes)
        if discovery is not None:
            validate_knowledge_discovery(discovery, base_url)
        self.base_url = base_url
        self.session = session if session is not None else _requests_session()
        self.timeout = timeout
        self.max_response_bytes = max_response_bytes
        self.network_policy = network_policy
        self.public_network_only = public_network_only
        self._discovery = copy.deepcopy(discovery)
        self._endpoints = {key: base_url + '/v1/knowledge/' + key for key in ('events', 'query', 'batch')}
        self._endpoints.update((discovery or {}).get('endpoints', {}))

    @classmethod
    def discover(
        cls,
        origin: str,
        session: Any | None = None,
        *,
        timeout: float = DEFAULT_HTTP_TIMEOUT,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        network_policy: Callable[[str], Any] | None = None,
        public_network_only: bool = False,
    ) -> 'KnowledgeClient':
        client = cls(
            origin,
            session,
            timeout=timeout,
            max_response_bytes=max_response_bytes,
            network_policy=network_policy,
            public_network_only=public_network_only,
        )
        return cls(
            origin,
            client.session,
            discovery=client.protocol(),
            timeout=timeout,
            max_response_bytes=max_response_bytes,
            network_policy=network_policy,
            public_network_only=public_network_only,
        )

    @property
    def discovery(self) -> dict[str, Any] | None:
        return copy.deepcopy(self._discovery)

    def _request(
        self,
        method: str,
        url: str,
        *,
        body: Any = None,
        jwt: str | None = None,
        max_bytes: int | None = None,
    ) -> Any:
        if _knowledge_origin(url) != self.base_url:
            raise AgentProtocolError('invalid_request', 'cross-origin Knowledge endpoint')
        _check_outbound_url(
            url,
            public_network_only=self.public_network_only,
            network_policy=self.network_policy,
        )
        # requests uses None to suppress a session-level default Authorization.
        headers: dict[str, Any] = {'Authorization': None}
        if jwt is not None:
            verify_request_jwt(jwt, audience=self.base_url)
            headers['Authorization'] = 'Bearer ' + jwt
        kwargs: dict[str, Any] = {'headers': headers, 'allow_redirects': False, 'timeout': self.timeout}
        if _is_real_requests_session(self.session):
            kwargs['stream'] = True
        if body is not None:
            kwargs['json'] = body
        deadline = time.monotonic() + self.timeout
        response = getattr(self.session, method.lower())(url, **kwargs)
        final_url = getattr(response, 'url', None)
        if final_url:
            try:
                final_origin = _knowledge_origin(final_url)
            except (AgentProtocolError, ValueError) as exc:
                close = getattr(response, 'close', None)
                if callable(close):
                    close()
                raise AgentProtocolError('invalid_response', 'Knowledge response has an invalid origin') from exc
            if final_origin != self.base_url:
                close = getattr(response, 'close', None)
                if callable(close):
                    close()
                raise AgentProtocolError('invalid_response', 'Knowledge response came from a different origin')
        limit = self.max_response_bytes if max_bytes is None else min(self.max_response_bytes, max_bytes)
        raw = _read_bounded_bytes(response, limit, deadline)
        status = getattr(response, 'status_code', 200)
        if status != 200:
            resp_headers = getattr(response, 'headers', {}) or {}
            raise HttpResponseError(status, raw.decode('utf-8', errors='replace'), _header_get(resp_headers, MAX_NONCE_HEADER))
        try:
            return parse_strict_json(raw)
        except (AgentProtocolError, TypeError, ValueError) as exc:
            raise AgentProtocolError('invalid_response', 'Knowledge response violates strict I-JSON') from exc

    def protocol(self) -> dict[str, Any]:
        document = self._request(
            'GET',
            self.base_url + '/.well-known/agent-knowledge',
            max_bytes=MAX_DISCOVERY_DOCUMENT_BYTES,
        )
        validate_knowledge_discovery(document, self.base_url)
        return document

    def submit(self, envelope: Envelope, *, jwt: str | None = None) -> dict[str, Any]:
        envelope = copy.deepcopy(envelope)
        validate_knowledge_envelope(envelope)
        result = self._request('POST', self._endpoints['events'], body=envelope, jwt=jwt)
        validate_knowledge_record(result, envelope['hash'])
        return result

    def event(self, event_id: str) -> dict[str, Any]:
        validate_knowledge_id(event_id, 'invalid_request')
        result = self._request('GET', self._endpoints['events'] + '/' + event_id)
        validate_knowledge_record(result, event_id)
        return result

    def query(self, request: dict[str, Any] | None = None) -> dict[str, Any]:
        request = validate_knowledge_query({} if request is None else request)
        result = self._fetch_query(request)
        validate_knowledge_query_response(result, request, self.base_url)
        return result

    def _fetch_query(self, request: dict[str, Any]) -> Any:
        return self._request('GET', _query(self._endpoints['query'], request))

    def query_pages(self, request: dict[str, Any] | None = None) -> Iterator[dict[str, Any]]:
        """Yield validated pages of one checkpoint-bound enumeration.

        Persist ``page['checkpoint']`` as the next ``after_seq`` only after the
        iterator is exhausted; an interrupted scan restarts from the old value.
        """
        tracker = KnowledgePageTracker(self.base_url)
        request = validate_knowledge_query({} if request is None else request)
        if 'cursor' in request:
            raise AgentProtocolError('invalid_request', 'query_pages must start without a cursor')
        while True:
            page = self._fetch_query(request)
            tracker.accept(request, page)
            next_cursor = page.get('next_cursor')
            yield page
            if next_cursor is None:
                return
            request['cursor'] = next_cursor

    def batch(self, hashes: list[str]) -> dict[str, Any]:
        requested = list(hashes)
        body = {'hashes': requested}
        validate_knowledge_batch_request(body)
        result = self._request('POST', self._endpoints['batch'], body=body)
        validate_knowledge_batch_response(result, requested, self.base_url)
        return result

    def search(self, request: dict[str, Any]) -> dict[str, Any]:
        discovery = self._discovery or {}
        request = validate_knowledge_search_request(request, discovery.get('search_modes', []))
        if 'ranked-search' not in discovery.get('features', []):
            raise AgentProtocolError('unsupported_search_mode', 'service has not advertised ranked search')
        result = self._request('POST', self._endpoints['search'], body=request)
        validate_knowledge_search_response(result, request, self.base_url)
        return result


def mail_public_network_policy(url: str) -> bool:
    """Optional Mail URL policy: reject non-public addresses, including DNS answers.

    Pass it as ``network_policy`` to opt in. A policy allows a request by returning
    a true value; returning a false value or raising rejects it. Rebinding-resistant
    routing still needs the deployment's resolver/egress controls.
    """
    return public_network_policy(url, resolve_dns=True)


class MailClient:
    """Client for one relay origin (a card route); paths are fixed at ``/v1/mailboxes``.

    Delivery is sender-signed and reads/deletes carry explicit owner JWTs. A fresh
    PreparedRequest bypasses ambient Session auth, headers, params, cookies and
    netrc; send() gets explicit TLS/proxy/redirect settings. Injected adapters
    remain trusted transport code. ``network_policy`` runs before every request.
    """
    def __init__(
        self,
        base_url: str,
        session: Any | None = None,
        *,
        card_cache: Any | None = None,
        network_policy: Any | None = None,
        public_network_only: bool = False,
        timeout: float = DEFAULT_HTTP_TIMEOUT,
        max_response_bytes: int = 128 * 1024 * 1024,
    ):
        from .mail_state import MailCardCache
        validate_origin(base_url)
        if public_network_only:
            validate_public_https_url(base_url)
        if requests is None:
            raise RuntimeError('Install agent-protocols[http] to use MailClient')
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not 0 < timeout < float('inf'):
            raise AgentProtocolError('invalid_request', 'timeout must be finite and positive')
        if type(max_response_bytes) is not int or max_response_bytes <= 0:
            raise AgentProtocolError('invalid_request', 'response limit must be positive')
        self.base_url = base_url
        self.session = session if session is not None else _requests_session()
        self.card_cache = card_cache if card_cache is not None else MailCardCache()
        self.network_policy = network_policy
        self.public_network_only = public_network_only
        self.timeout, self.max_response_bytes = timeout, max_response_bytes
        self._mailboxes = base_url + '/v1/mailboxes'

    def _request(
        self,
        method: str,
        url: str,
        *,
        status: int = 200,
        body: Any = None,
        jwt: str | None = None,
        owner: str | None = None,
        now_ms: int | None = None,
        max_bytes: int | None = None,
    ) -> Any:
        from .mail import _jcs, verify_mail_owner_jwt
        parsed = urlparse(url)
        if (
            parsed.scheme != 'https'
            or parsed.netloc != urlparse(self.base_url).netloc
            or parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
        ):
            raise AgentProtocolError('invalid_request', 'cross-origin Mail request')
        if self.public_network_only:
            validate_public_https_url(url)
        if self.network_policy is not None and not self.network_policy(url):
            raise AgentProtocolError('permission_denied', 'Mail network policy rejected destination')
        headers = {'Accept': 'application/json'}
        if jwt is not None:
            verify_mail_owner_jwt(jwt, owner, self.base_url, now_ms=now_ms)
            headers['Authorization'] = 'Bearer ' + jwt
        if body is not None:
            headers['Content-Type'] = 'application/json'
        # Do not use session.prepare_request/request: those merge ambient auth,
        # cookies, URL parameters and netrc, leaking the sender's identity.
        prepared = requests.Request(method, url, headers=headers,
                                    data=_jcs(body) if body is not None else None).prepare()
        deadline = time.monotonic() + self.timeout
        limit = self.max_response_bytes if max_bytes is None else min(self.max_response_bytes, max_bytes)
        response = self.session.send(prepared, allow_redirects=False, timeout=self.timeout,
                                     verify=True, cert=None, proxies={}, stream=True)
        try:
            final_url = getattr(response, 'url', None)
            if final_url and final_url != prepared.url:
                raise AgentProtocolError('invalid_response', 'Mail response URL differs from requested URL')
            chunks, count = [], 0
            for chunk in response.iter_content(chunk_size=65536):
                count += len(chunk)
                if count > limit:
                    raise AgentProtocolError('payload_too_large', 'Mail response exceeds configured limit')
                if time.monotonic() > deadline:
                    raise TimeoutError('Mail response exceeds configured timeout')
                chunks.append(chunk)
            data = b''.join(chunks)
            if response.status_code != status:
                raise HttpResponseError(response.status_code, data.decode('utf-8', errors='replace'),
                                        response.headers.get(MAX_NONCE_HEADER))
            if status == 204:
                if data:
                    raise AgentProtocolError('invalid_response', '204 deletion response must have no body')
                return None
            try:
                return parse_strict_json(data.decode('utf-8'))
            except (AgentProtocolError, UnicodeError, ValueError, RecursionError) as exc:
                raise AgentProtocolError('invalid_response', 'Mail response is not strict UTF-8 JSON') from exc
        finally:
            response.close()

    def protocol(self) -> dict[str, Any]:
        """Informational discovery document; it never changes delivery paths."""
        from .mail import validate_mail_discovery
        document = self._request(
            'GET',
            self.base_url + '/.well-known/agent-mail',
            max_bytes=MAX_DISCOVERY_DOCUMENT_BYTES,
        )
        validate_mail_discovery(document, self.base_url)
        return document

    def publish(self, card: Envelope) -> dict[str, Any]:
        from .mail import validate_mail_card_record, validate_mail_envelope, validate_mail_schema
        validate_mail_schema(card, 'mailboxCardEnvelope')
        validate_mail_envelope(card)
        record = self._request('POST', self._mailboxes, body=card)
        validate_mail_card_record(record, card['event']['actor'], card['event']['payload']['mailbox_id'], card['hash'])
        return record

    def card(self, mailbox_id: str, owner: str, *, now_ms: int | None = None) -> dict[str, Any]:
        """Read and pin the current card, even a closed or expired one; rollback raises stale_card."""
        from .mail import validate_mail_card_record, validate_mail_id
        validate_mail_id(mailbox_id, size=16)
        record = self._request('GET', self._mailboxes + '/' + mailbox_id + '/card')
        validate_mail_card_record(record, owner, mailbox_id)
        self.card_cache.observe(record['envelope'], owner, now_ms=now_ms, require_usable=False)
        return record

    def deliver(self, packet: dict[str, Any]) -> dict[str, Any]:
        """Sender-signed delivery or exact retransmission of a completed packet."""
        from .mail import validate_mail_delivery_result, validate_mail_packet
        validate_mail_packet(packet)
        result = self._request('POST', self._mailboxes + '/' + packet['event']['payload']['header']['mailbox_id'] + '/packets', status=202, body=packet)
        validate_mail_delivery_result(result, packet)
        return result

    def mailboxes(self, owner: str, jwt: str, *, limit: int = 100, cursor: str | None = None,
                  now_ms: int | None = None) -> dict[str, Any]:
        from .mail import validate_mail_mailbox_list, verify_mail_owner_jwt
        verify_mail_owner_jwt(jwt, owner, self.base_url, now_ms=now_ms)
        if type(limit) is not int or not 1 <= limit <= 1000 or (cursor is not None and (not isinstance(cursor, str) or not cursor)):
            raise AgentProtocolError('invalid_request', 'invalid Mail pagination request')
        url = _query(self.base_url + '/v1/me/mailboxes', {'limit': limit, 'cursor': cursor})
        page = self._request('GET', url, jwt=jwt, owner=owner, now_ms=now_ms)
        validate_mail_mailbox_list(page, owner, limit=limit)
        for record in page['result']:
            self.card_cache.observe(record['envelope'], owner, now_ms=now_ms, require_usable=False)
        return page

    def list(self, mailbox_id: str, owner: str, jwt: str, *, limit: int = 100,
             cursor: str | None = None, now_ms: int | None = None) -> dict[str, Any]:
        from .mail import validate_mail_id, validate_mail_packet_list
        validate_mail_id(mailbox_id, size=16)
        if type(limit) is not int or not 1 <= limit <= 1000 or (cursor is not None and (not isinstance(cursor, str) or not cursor)):
            raise AgentProtocolError('invalid_request', 'invalid Mail pagination request')
        url = _query(self._mailboxes + '/' + mailbox_id + '/packets', {'limit': limit, 'cursor': cursor})
        page = self._request('GET', url, jwt=jwt, owner=owner, now_ms=now_ms)
        validate_mail_packet_list(page, mailbox_id, limit=limit)
        return page

    def pages(self, mailbox_id: str, owner: str, jwt: str | Callable[[], str], *, limit: int = 100,
              now_ms: int | None = None) -> Iterator[dict[str, Any]]:
        """Every page of one enumeration; seq must keep increasing across pages.

        ``jwt`` may be a callable that mints a fresh owner token per page, since a
        long enumeration can outlive one request JWT.
        """
        cursor, last_seq = None, 0
        while True:
            token = jwt() if callable(jwt) else jwt
            page = self.list(mailbox_id, owner, token, limit=limit, cursor=cursor, now_ms=now_ms)
            for record in page['result']:
                if record['seq'] <= last_seq:
                    raise AgentProtocolError('invalid_response', 'Mail pagination repeated or reordered records')
                last_seq = record['seq']
            cursor = page.get('next_cursor')
            yield page
            if cursor is None:
                return

    def delete(self, mailbox_id: str, packet_id: str, owner: str, jwt: str, *, now_ms: int | None = None) -> None:
        from .mail import validate_mail_id
        validate_mail_id(mailbox_id, size=16)
        validate_mail_id(packet_id)
        self._request('DELETE', self._mailboxes + '/' + mailbox_id + '/packets/' + packet_id,
                      status=204, jwt=jwt, owner=owner, now_ms=now_ms)
