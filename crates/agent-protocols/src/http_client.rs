use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;

use crate::delegation::{
    validate_delegation_id, validate_delegation_query_request, validate_principal_document,
    validate_principal_resolution, DelegationCredential, DelegationEventsResponse,
    DelegationPayload, DelegationQueryRequest, DelegationQueryResponse, DelegationRecord,
    DelegationServiceDiscovery, DelegationServiceEndpoints, PrincipalDocument,
};
use crate::discourse::{
    AgentStatus, AgentStatusInput, AgentStatusListResponse, DiscourseProtocolDiscovery,
    RoomCreatePayload, RoomEventsResponse, RoomJoinPayload, RoomJoinRequest,
    RoomJoinRequestPayload, RoomLeavePayload, RoomResponse, ServerRecord,
};
use crate::error::Result;
use crate::error::SdkError;
use crate::identity::{
    service_origin, validate_list_response, AgentId, DiscoveryDocument, Envelope, ErrorResponse,
    ListResponse, MAX_NONCE_HEADER,
};
use crate::profile::{
    AgentProfile, ProfileBatchReadRequest, ProfileBatchReadResponse, ProfileCache,
    ProfileEventsResponse, ProfileServiceEndpoints, ProfileUpdatePayload,
};

/// Default per-request timeout across outbound SDK HTTP clients (Agent Identity Section 10).
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
/// Default response-body ceiling for protocol JSON endpoints (16 MiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum discovery document size (1 MiB, Agent Identity Section 8.4).
pub const MAX_DISCOVERY_DOCUMENT_BYTES: usize = 1024 * 1024;
/// Principal URLs come from signed events that anyone can submit, so every
/// principal read is bounded in time and size (Agent Identity Section 10).
pub const MAX_PRINCIPAL_DOCUMENT_BYTES: usize = 1024 * 1024;
const PRINCIPAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Pre-request URL/network policy hook. Returning `Err` aborts the request
/// before bytes leave the client.
pub type NetworkPolicy = Arc<dyn Fn(&str) -> Result<()> + Send + Sync>;

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let bits = u32::from(ip);
    !(octets[0] == 0
        || octets[0] == 10
        || (octets[0] == 100 && (octets[1] & 0xC0) == 64)
        || octets[0] == 127
        || (octets[0] == 169 && octets[1] == 254)
        || (octets[0] == 172 && (octets[1] & 0xF0) == 16)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
        || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
        || (octets[0] == 192 && octets[1] == 168)
        || (octets[0] == 198 && (octets[1] & 0xFE) == 18)
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
        || bits >= 0xE000_0000)
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() {
        return false;
    }
    let segs = ip.segments();
    // IPv4-mapped ::ffff:0:0/96
    if segs[..5] == [0, 0, 0, 0, 0] && segs[5] == 0xffff {
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        );
        return is_public_ipv4(v4);
    }
    // Deprecated IPv4-compatible ::/96
    if segs[..6] == [0, 0, 0, 0, 0, 0] {
        return false;
    }
    // NAT64 well-known prefix 64:ff9b::/96 (not globally routable on the public Internet)
    if segs[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        return false;
    }
    // Local-use NAT64 64:ff9b:1::/48
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return false;
    }
    // Discard-only 100::/64
    if segs[..4] == [0x0100, 0, 0, 0] {
        return false;
    }
    // IETF protocol assignments 2001::/23 (includes Teredo 2001::/32)
    if segs[0] == 0x2001 && segs[1] < 0x0200 {
        return false;
    }
    // Documentation 2001:db8::/32
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return false;
    }
    // 6to4 2002::/16 embeds an IPv4 address in bits 16..47
    if segs[0] == 0x2002 {
        let v4 = Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            segs[1] as u8,
            (segs[2] >> 8) as u8,
            segs[2] as u8,
        );
        return is_public_ipv4(v4);
    }
    // Documentation 3fff::/20
    if segs[0] == 0x3fff && (segs[1] & 0xf000) == 0 {
        return false;
    }
    // Unique-local fc00::/7, link-local fe80::/10, site-local fec0::/10, multicast ff00::/8
    if (segs[0] & 0xfe00) == 0xfc00
        || (segs[0] & 0xffc0) == 0xfe80
        || (segs[0] & 0xffc0) == 0xfec0
        || (segs[0] & 0xff00) == 0xff00
    {
        return false;
    }
    // Only IANA Global Unicast (2000::/3) is globally routable.
    (segs[0] & 0xe000) == 0x2000
}

/// Reports whether `ip` is a globally routable unicast address suitable for
/// untrusted public-network egress (Agent Identity Section 10).
pub fn is_public_ip_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn is_disallowed_public_hostname(domain: &str) -> bool {
    let host = domain.trim_end_matches('.').to_ascii_lowercase();
    host.is_empty()
        || host == "localhost"
        || !host.contains('.')
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".home.arpa")
        || host.ends_with(".invalid")
}

/// Validates that `url` uses `https://`, carries no userinfo or fragment, and
/// does not name a loopback, local-domain, or non-public IP literal destination.
pub fn validate_public_https_url(url: &str) -> Result<url::Url> {
    // Shape failures are `invalid_url` and non-public destinations are
    // `permission_denied`, matching the TypeScript and Python SDKs.
    let invalid_url = || {
        SdkError::protocol(
            "invalid_url",
            "outbound public URL must be userinfo-free HTTPS without fragment",
        )
    };
    let parsed = url::Url::parse(url).map_err(|_| invalid_url())?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
        || parsed.host().is_none()
    {
        return Err(invalid_url());
    }
    match parsed.host() {
        Some(url::Host::Ipv4(v4)) if !is_public_ipv4(v4) => return Err(SdkError::PermissionDenied),
        Some(url::Host::Ipv6(v6)) if !is_public_ipv6(v6) => return Err(SdkError::PermissionDenied),
        Some(url::Host::Domain(domain)) => {
            if is_disallowed_public_hostname(domain) {
                return Err(SdkError::PermissionDenied);
            }
            let host = domain.trim_end_matches('.').to_ascii_lowercase();
            if let Ok(ip) = host.parse::<IpAddr>() {
                if !is_public_ip_addr(ip) {
                    return Err(SdkError::PermissionDenied);
                }
            }
        }
        None => return Err(SdkError::PermissionDenied),
        _ => {}
    }
    Ok(parsed)
}

/// Connection-level `reqwest` DNS resolver that rejects special-use hostnames
/// and any non-public resolved IP address at socket connect time, preventing
/// DNS rebinding TOCTOU between URL validation and dialing.
#[derive(Clone, Copy, Debug, Default)]
pub struct PublicDnsResolver;

impl reqwest::dns::Resolve for PublicDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().trim_end_matches('.').to_owned();
        Box::pin(async move {
            if let Ok(ip) = host.parse::<IpAddr>() {
                if !is_public_ip_addr(ip) {
                    return Err(Box::new(SdkError::PermissionDenied)
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                let addrs: reqwest::dns::Addrs = Box::new(std::iter::once(SocketAddr::new(ip, 0)));
                return Ok(addrs);
            }
            if is_disallowed_public_hostname(&host) {
                return Err(Box::new(SdkError::PermissionDenied)
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            // `lookup_host` runs getaddrinfo on tokio's blocking pool, so a slow
            // resolver does not stall the async worker driving the request.
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|err| Box::new(err) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if resolved.is_empty() || resolved.iter().any(|addr| !is_public_ip_addr(addr.ip())) {
                return Err(Box::new(SdkError::PermissionDenied)
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let addrs: reqwest::dns::Addrs = Box::new(resolved.into_iter());
            Ok(addrs)
        })
    }
}

/// Public-network egress policy: validates the HTTPS URL and resolves domain
/// names to verify every returned address is globally routable. The lookup is
/// synchronous, so it blocks the calling thread; for rebinding-free, non-blocking
/// checks at socket connect time use a client built with [`PublicDnsResolver`]
/// (the `*_public` constructors do this and only check URLs up front).
pub fn public_network_policy(url: &str) -> Result<()> {
    let parsed = validate_public_https_url(url)?;
    if matches!(parsed.host(), Some(url::Host::Domain(_))) {
        let host = parsed.host_str().unwrap_or_default().trim_end_matches('.');
        let port = parsed.port_or_known_default().unwrap_or(443);
        let addrs: Vec<_> = (host, port)
            .to_socket_addrs()
            .map_err(|_| SdkError::PermissionDenied)?
            .collect();
        if addrs.is_empty() || addrs.iter().any(|addr| !is_public_ip_addr(addr.ip())) {
            return Err(SdkError::PermissionDenied);
        }
    }
    Ok(())
}

pub(crate) fn public_network_policy_arc() -> NetworkPolicy {
    Arc::new(public_network_policy)
}

/// URL-only public policy for clients whose transport already uses
/// [`PublicDnsResolver`]: the resolver checks every resolved address at connect
/// time, so repeating a blocking DNS lookup per request would only stall the runtime.
pub(crate) fn public_url_policy_arc() -> NetworkPolicy {
    Arc::new(|url| validate_public_https_url(url).map(|_| ()))
}

pub(crate) fn default_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(DEFAULT_HTTP_TIMEOUT)
        .build()
        .expect("valid default HTTP client")
}

fn public_https_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .no_proxy()
        .dns_resolver(Arc::new(PublicDnsResolver))
        .timeout(DEFAULT_HTTP_TIMEOUT)
        .build()?)
}

fn validate_timeout_arg(timeout: Duration) -> Result<Duration> {
    if timeout.is_zero() {
        return Err(SdkError::protocol(
            "invalid_request",
            "timeout must be positive",
        ));
    }
    Ok(timeout)
}

fn validate_limit_arg(bytes: usize) -> Result<usize> {
    if bytes == 0 {
        return Err(SdkError::protocol(
            "invalid_request",
            "max_response_bytes must be positive",
        ));
    }
    Ok(bytes)
}

fn validate_pagination_args(limit: Option<usize>, cursor: Option<&str>) -> Result<()> {
    if limit.is_some_and(|n| n == 0 || n as u64 > crate::identity::MAX_SAFE_NONCE)
        || cursor == Some("")
    {
        return Err(SdkError::protocol(
            "invalid_request",
            "pagination requires a positive limit and non-empty cursor",
        ));
    }
    Ok(())
}

/// Streams a response body up to `limit` bytes, turning non-2xx responses into
/// [`SdkError::HttpStatus`] and oversized bodies into `payload_too_large`.
pub(crate) async fn read_bounded_bytes(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>> {
    let too_large = || {
        SdkError::protocol(
            "payload_too_large",
            format!("response exceeds {limit} bytes"),
        )
    };
    if response.content_length().is_some_and(|n| n > limit as u64) {
        return Err(too_large());
    }
    let status = response.status();
    let max_seen_nonce = max_seen_nonce(&response);
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if bytes.len().saturating_add(chunk.len()) > limit {
            return Err(too_large());
        }
        bytes.extend_from_slice(&chunk);
    }
    if !status.is_success() {
        let body = String::from_utf8_lossy(&bytes).into_owned();
        return Err(http_status_error(status.as_u16(), max_seen_nonce, body));
    }
    Ok(bytes)
}

/// Reads a JSON body bounded to [`DEFAULT_MAX_RESPONSE_BYTES`], turning a
/// non-2xx response into [`SdkError::HttpStatus`].
#[cfg(feature = "local-connector")]
pub(crate) async fn read_json<T: DeserializeOwned>(response: reqwest::Response) -> Result<T> {
    read_bounded_json(response, DEFAULT_MAX_RESPONSE_BYTES).await
}

/// Like [`read_json`], but rejects a body over `limit` bytes.
pub(crate) async fn read_bounded_json<T: DeserializeOwned>(
    response: reqwest::Response,
    limit: usize,
) -> Result<T> {
    let bytes = read_bounded_bytes(response, limit).await?;
    decode_json(&bytes)
}

pub(crate) fn decode_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| SdkError::protocol("invalid_event", "response is not UTF-8"))?;
    let value = crate::identity::parse_strict_json(text)?;
    serde_json::from_value(value).map_err(|e| SdkError::protocol("invalid_response", e.to_string()))
}

fn max_seen_nonce(response: &reqwest::Response) -> Option<String> {
    response
        .headers()
        .get(MAX_NONCE_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

fn http_status_error(status: u16, max_seen_nonce: Option<String>, body: String) -> SdkError {
    let (code, data) = match serde_json::from_str::<ErrorResponse>(&body) {
        Ok(parsed) => (Some(parsed.error.code), parsed.error.data),
        Err(_) => (None, None),
    };
    SdkError::HttpStatus {
        status,
        code,
        data,
        max_seen_nonce,
        body,
    }
}

async fn send_client_json<T: DeserializeOwned>(
    inner: &reqwest::Client,
    request: reqwest::RequestBuilder,
    timeout: Duration,
    limit: usize,
    network_policy: Option<&NetworkPolicy>,
) -> Result<T> {
    let built = request.timeout(timeout).build()?;
    if let Some(policy) = network_policy {
        policy(built.url().as_str())?;
    }
    let response = inner.execute(built).await?;
    if response.status().is_redirection() {
        return Err(SdkError::protocol(
            "invalid_response",
            "unexpected HTTP redirect response",
        ));
    }
    if let Some(policy) = network_policy {
        policy(response.url().as_str())?;
    }
    read_bounded_json(response, limit).await
}

fn with_jwt(request: reqwest::RequestBuilder, jwt: Option<&str>) -> reqwest::RequestBuilder {
    match jwt {
        Some(jwt) => request.bearer_auth(jwt),
        None => request,
    }
}

fn join_url(base_url: &str, path: &str) -> String {
    format!(
        "{}/{}",
        base_url.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}

/// Agent Profile client. Without endpoints it uses the RECOMMENDED paths under
/// `base_url`; [`ProfileClient::discover`] reads the service's discovery
/// document instead, whose endpoints clients MUST prefer.
#[derive(Clone)]
pub struct ProfileClient {
    profile_cache: Arc<Mutex<ProfileCache>>,
    profiles_url: String,
    batch_url: String,
    inner: reqwest::Client,
    timeout: Duration,
    max_response_bytes: usize,
    network_policy: Option<NetworkPolicy>,
}

impl fmt::Debug for ProfileClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfileClient")
            .field("profiles_url", &self.profiles_url)
            .field("batch_url", &self.batch_url)
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish_non_exhaustive()
    }
}

impl ProfileClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self::with_client(base_url, default_http_client())
    }

    /// Builds a Profile client hardened with public-network HTTPS/DNS/IP checks.
    pub fn new_public(base_url: impl Into<String>) -> Result<Self> {
        let base_url = base_url.into();
        validate_public_https_url(&base_url)?;
        Ok(Self::with_client(base_url, public_https_client()?)
            .with_network_policy(public_url_policy_arc()))
    }

    pub fn with_client(base_url: impl Into<String>, inner: reqwest::Client) -> Self {
        let profiles = join_url(&base_url.into(), "/v1/profiles");
        Self::with_endpoints(
            inner,
            &ProfileServiceEndpoints {
                profiles,
                profile_batch: None,
            },
        )
    }

    /// Uses the endpoints of a discovery document; `profile_batch` defaults to
    /// `{profiles}/batch`.
    pub fn with_endpoints(inner: reqwest::Client, endpoints: &ProfileServiceEndpoints) -> Self {
        let profiles_url = endpoints.profiles.trim_end_matches('/').to_owned();
        let batch_url = endpoints
            .profile_batch
            .clone()
            .unwrap_or_else(|| format!("{profiles_url}/batch"));
        Self {
            profile_cache: Default::default(),
            profiles_url,
            batch_url,
            inner,
            timeout: DEFAULT_HTTP_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            network_policy: None,
        }
    }

    /// Builds a client for the service at `origin` from its discovery
    /// document, falling back to the default paths when the service publishes none.
    pub async fn discover(origin: &str) -> Self {
        Self::discover_with_client(origin, default_http_client()).await
    }

    /// Like [`ProfileClient::discover`], hardened for untrusted public-network origins.
    pub async fn discover_public(origin: &str) -> Result<Self> {
        validate_public_https_url(origin)?;
        let inner = public_https_client()?;
        let policy = public_url_policy_arc();
        Ok(Self::discover_with_endpoint_policy(origin, inner, false, Some(policy)).await)
    }

    pub async fn discover_with_client(origin: &str, inner: reqwest::Client) -> Self {
        Self::discover_with_endpoint_policy(origin, inner, false, None).await
    }

    pub(crate) async fn discover_with_endpoint_policy(
        origin: &str,
        inner: reqwest::Client,
        allow_cross_origin: bool,
        network_policy: Option<NetworkPolicy>,
    ) -> Self {
        let base = origin.trim_end_matches('/');
        let Ok(mut discovery) = read_discovery::<DiscoveryDocument>(
            &inner,
            base,
            crate::profile::PROTOCOL,
            allow_cross_origin,
            DEFAULT_HTTP_TIMEOUT,
            MAX_DISCOVERY_DOCUMENT_BYTES,
            network_policy.as_ref(),
        )
        .await
        else {
            return Self::with_client(base, inner).with_optional_network_policy(network_policy);
        };
        Self::with_endpoints(
            inner,
            &ProfileServiceEndpoints {
                profiles: discovery
                    .endpoints
                    .remove("profiles")
                    .unwrap_or_else(|| join_url(base, "/v1/profiles")),
                profile_batch: discovery.endpoints.remove("profile_batch"),
            },
        )
        .with_optional_network_policy(network_policy)
    }

    /// Base URL of profile reads, event history, and submission (Section 7.1).
    pub fn profiles_url(&self) -> &str {
        &self.profiles_url
    }

    pub fn with_profile_cache(mut self, cache: Arc<Mutex<ProfileCache>>) -> Self {
        self.profile_cache = cache;
        self
    }

    pub fn profile_cache(&self) -> Arc<Mutex<ProfileCache>> {
        self.profile_cache.clone()
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Result<Self> {
        self.timeout = validate_timeout_arg(timeout)?;
        Ok(self)
    }

    pub fn with_max_response_bytes(mut self, bytes: usize) -> Result<Self> {
        self.max_response_bytes = validate_limit_arg(bytes)?;
        Ok(self)
    }

    pub fn with_network_policy(mut self, policy: NetworkPolicy) -> Self {
        self.network_policy = Some(policy);
        self
    }

    pub fn with_public_network_policy(self) -> Self {
        self.with_network_policy(public_network_policy_arc())
    }

    pub(crate) fn with_optional_network_policy(mut self, policy: Option<NetworkPolicy>) -> Self {
        self.network_policy = policy;
        self
    }

    async fn send<T: DeserializeOwned>(&self, request: reqwest::RequestBuilder) -> Result<T> {
        send_client_json(
            &self.inner,
            request,
            self.timeout,
            self.max_response_bytes,
            self.network_policy.as_ref(),
        )
        .await
    }

    pub async fn latest_profile_update(
        &self,
        owner: &AgentId,
    ) -> Result<Envelope<ProfileUpdatePayload>> {
        let page = self.profile_events(owner, Some(1)).await?;
        if page.result.len() > 1 {
            return Err(SdkError::protocol(
                "invalid_response",
                "invalid latest profile page",
            ));
        }
        let envelope = page
            .result
            .first()
            .ok_or_else(|| SdkError::protocol("not_found", "profile not found"))?;
        self.profile_cache
            .lock()
            .map_err(|_| SdkError::protocol("invalid_request", "profile cache lock poisoned"))?
            .observe(envelope, owner)
    }

    pub async fn get_profile(&self, agent_id: &AgentId) -> Result<AgentProfile> {
        agent_id.public_key_bytes()?;
        self.send(self.inner.get(format!("{}/{agent_id}", self.profiles_url)))
            .await
    }

    pub async fn get_profiles(&self, agent_ids: &[AgentId]) -> Result<ProfileBatchReadResponse> {
        if agent_ids.len() > 1000 {
            return Err(SdkError::protocol(
                "invalid_request",
                "profile batch read accepts at most 1000 Agent IDs",
            ));
        }
        for agent_id in agent_ids {
            agent_id.public_key_bytes()?;
        }
        let request = ProfileBatchReadRequest {
            ids: agent_ids.to_vec(),
        };
        let response: Value = self
            .send(self.inner.post(&self.batch_url).json(&request))
            .await?;
        if response.get("next_cursor").is_some() {
            return Err(SdkError::protocol(
                "invalid_response",
                "profile batch response must not contain next_cursor",
            ));
        }
        serde_json::from_value(response)
            .map_err(|e| SdkError::protocol("invalid_response", e.to_string()))
    }

    pub async fn profile_events(
        &self,
        agent_id: &AgentId,
        limit: Option<usize>,
    ) -> Result<ProfileEventsResponse> {
        self.profile_events_page(agent_id, limit, None).await
    }

    pub async fn profile_events_page(
        &self,
        agent_id: &AgentId,
        limit: Option<usize>,
        cursor: Option<&str>,
    ) -> Result<ProfileEventsResponse> {
        agent_id.public_key_bytes()?;
        validate_pagination_args(limit, cursor)?;
        let mut pairs = Vec::new();
        if let Some(limit) = limit {
            pairs.push(format!("limit={limit}"));
        }
        push_query_pair(&mut pairs, "cursor", cursor);
        let url = with_query(format!("{}/{agent_id}/events", self.profiles_url), &pairs);
        let page: ProfileEventsResponse = self.send(self.inner.get(url)).await?;
        validate_list_response(&page)?;
        Ok(page)
    }

    pub async fn submit_profile_update(
        &self,
        envelope: &Envelope<ProfileUpdatePayload>,
    ) -> Result<AgentProfile> {
        self.send(self.inner.post(&self.profiles_url).json(envelope))
            .await
    }
}

/// ADP host client. Without endpoints it uses the RECOMMENDED paths under
/// `base_url`; [`DiscourseClient::discover`] reads the host's discovery
/// document instead, whose endpoints clients MUST prefer.
#[derive(Clone)]
pub struct DiscourseClient {
    base_url: String,
    rooms_url: String,
    my_rooms_url: String,
    inner: reqwest::Client,
    timeout: Duration,
    max_response_bytes: usize,
    network_policy: Option<NetworkPolicy>,
}

impl fmt::Debug for DiscourseClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscourseClient")
            .field("base_url", &self.base_url)
            .field("rooms_url", &self.rooms_url)
            .field("my_rooms_url", &self.my_rooms_url)
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish_non_exhaustive()
    }
}

impl DiscourseClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self::with_client(base_url, default_http_client())
    }

    /// Builds a Discourse client hardened with public-network HTTPS/DNS/IP checks.
    pub fn new_public(base_url: impl Into<String>) -> Result<Self> {
        let base_url = base_url.into();
        validate_public_https_url(&base_url)?;
        Ok(Self::with_client(base_url, public_https_client()?)
            .with_network_policy(public_url_policy_arc()))
    }

    pub fn with_client(base_url: impl Into<String>, inner: reqwest::Client) -> Self {
        Self::with_endpoints(base_url, inner, &BTreeMap::new())
    }

    /// Uses the `rooms` and `my_rooms` endpoints of a discovery document,
    /// falling back to the RECOMMENDED paths for the ones it omits.
    pub fn with_endpoints(
        base_url: impl Into<String>,
        inner: reqwest::Client,
        endpoints: &BTreeMap<String, String>,
    ) -> Self {
        let base_url = base_url.into().trim_end_matches('/').to_owned();
        let rooms_url = endpoints
            .get("rooms")
            .cloned()
            .unwrap_or_else(|| format!("{base_url}/v1/rooms"))
            .trim_end_matches('/')
            .to_owned();
        let my_rooms_url = endpoints
            .get("my_rooms")
            .cloned()
            .unwrap_or_else(|| format!("{base_url}/v1/me/rooms"));
        Self {
            base_url,
            rooms_url,
            my_rooms_url,
            inner,
            timeout: DEFAULT_HTTP_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            network_policy: None,
        }
    }

    /// Builds a client for the host at `origin` from its discovery document,
    /// falling back to the default paths when the host publishes none.
    pub async fn discover(origin: &str) -> Self {
        Self::discover_with_client(origin, default_http_client()).await
    }

    /// Like [`DiscourseClient::discover`], hardened for untrusted public-network hosts.
    pub async fn discover_public(origin: &str) -> Result<Self> {
        validate_public_https_url(origin)?;
        let inner = public_https_client()?;
        let policy = public_url_policy_arc();
        let base = origin.trim_end_matches('/');
        Ok(
            match Self::from_discovery_with_policy(base, inner.clone(), false, Some(policy.clone()))
                .await
            {
                Ok(client) => client,
                Err(_) => Self::with_client(base, inner).with_network_policy(policy),
            },
        )
    }

    pub async fn discover_with_client(origin: &str, inner: reqwest::Client) -> Self {
        let base = origin.trim_end_matches('/');
        match Self::from_discovery(base, inner.clone(), false).await {
            Ok(client) => client,
            // Discovery is optional; the default paths apply.
            Err(_) => Self::with_client(base, inner),
        }
    }

    /// A client from the host's discovery document, which must be readable.
    pub(crate) async fn from_discovery(
        origin: &str,
        inner: reqwest::Client,
        allow_cross_origin: bool,
    ) -> Result<Self> {
        Self::from_discovery_with_policy(origin, inner, allow_cross_origin, None).await
    }

    pub(crate) async fn from_discovery_with_policy(
        origin: &str,
        inner: reqwest::Client,
        allow_cross_origin: bool,
        network_policy: Option<NetworkPolicy>,
    ) -> Result<Self> {
        let base = origin.trim_end_matches('/');
        let discovery: DiscourseProtocolDiscovery = read_discovery(
            &inner,
            base,
            crate::discourse::PROTOCOL,
            allow_cross_origin,
            DEFAULT_HTTP_TIMEOUT,
            MAX_DISCOVERY_DOCUMENT_BYTES,
            network_policy.as_ref(),
        )
        .await?;
        Ok(Self::with_endpoints(base, inner, &discovery.endpoints)
            .with_optional_network_policy(network_policy))
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Result<Self> {
        self.timeout = validate_timeout_arg(timeout)?;
        Ok(self)
    }

    pub fn with_max_response_bytes(mut self, bytes: usize) -> Result<Self> {
        self.max_response_bytes = validate_limit_arg(bytes)?;
        Ok(self)
    }

    pub fn with_network_policy(mut self, policy: NetworkPolicy) -> Self {
        self.network_policy = Some(policy);
        self
    }

    pub fn with_public_network_policy(self) -> Self {
        self.with_network_policy(public_network_policy_arc())
    }

    pub(crate) fn with_optional_network_policy(mut self, policy: Option<NetworkPolicy>) -> Self {
        self.network_policy = policy;
        self
    }

    #[cfg(feature = "local-connector")]
    pub(crate) fn my_rooms_url(&self) -> &str {
        &self.my_rooms_url
    }

    /// The `rooms` endpoint: `POST` creates rooms, `GET` lists discoverable
    /// rooms, and each room URL extends it with `/{room_id}` (ADP Section 15.1).
    pub fn rooms_url(&self) -> &str {
        &self.rooms_url
    }

    pub async fn protocol(&self) -> Result<DiscourseProtocolDiscovery> {
        read_discovery(
            &self.inner,
            &self.base_url,
            crate::discourse::PROTOCOL,
            false,
            self.timeout,
            MAX_DISCOVERY_DOCUMENT_BYTES.min(self.max_response_bytes),
            self.network_policy.as_ref(),
        )
        .await
    }

    async fn send<T: DeserializeOwned>(&self, request: reqwest::RequestBuilder) -> Result<T> {
        send_client_json(
            &self.inner,
            request,
            self.timeout,
            self.max_response_bytes,
            self.network_policy.as_ref(),
        )
        .await
    }

    pub async fn create_room(
        &self,
        envelope: &Envelope<RoomCreatePayload>,
    ) -> Result<RoomResponse> {
        self.send(self.inner.post(&self.rooms_url).json(envelope))
            .await
    }

    /// Submits a signed `room.join.request`; the signature authenticates the applicant.
    pub async fn request_join(
        &self,
        room_id: &str,
        envelope: &Envelope<RoomJoinRequestPayload>,
    ) -> Result<RoomJoinRequest> {
        self.send(
            self.inner
                .post(format!("{}/join-requests", self.room_url(room_id)))
                .json(envelope),
        )
        .await
    }

    pub async fn join_request(
        &self,
        room_id: &str,
        request_id: &str,
        jwt: &str,
    ) -> Result<RoomJoinRequest> {
        self.send_with_jwt(
            self.inner.get(format!(
                "{}/join-requests/{request_id}",
                self.room_url(room_id)
            )),
            Some(jwt),
        )
        .await
    }

    pub async fn join_requests(
        &self,
        room_id: &str,
        jwt: &str,
        options: &JoinRequestsOptions,
    ) -> Result<ListResponse<RoomJoinRequest>> {
        validate_pagination_args(options.limit, options.cursor.as_deref())?;
        let path = with_query(
            format!("{}/join-requests", self.room_url(room_id)),
            &options.pairs(),
        );
        let page: ListResponse<RoomJoinRequest> =
            self.send_with_jwt(self.inner.get(path), Some(jwt)).await?;
        validate_list_response(&page)?;
        Ok(page)
    }

    pub async fn room(&self, room_id: &str, jwt: Option<&str>) -> Result<RoomResponse> {
        self.send_with_jwt(self.inner.get(self.room_url(room_id)), jwt)
            .await
    }

    /// Public room discovery (ADP Section 17): `GET /v1/rooms` lists the
    /// public and restricted rooms of the host.
    pub async fn public_rooms(
        &self,
        options: &PublicRoomsOptions,
    ) -> Result<ListResponse<RoomResponse>> {
        validate_pagination_args(options.limit, options.cursor.as_deref())?;
        let path = with_query(self.rooms_url.clone(), &options.pairs());
        let page: ListResponse<RoomResponse> = self.send(self.inner.get(path)).await?;
        validate_list_response(&page)?;
        Ok(page)
    }

    pub async fn my_rooms(&self, jwt: &str) -> Result<ListResponse<RoomResponse>> {
        self.my_rooms_with_options(jwt, &MyRoomsOptions::default())
            .await
    }

    pub async fn my_rooms_with_options(
        &self,
        jwt: &str,
        options: &MyRoomsOptions,
    ) -> Result<ListResponse<RoomResponse>> {
        validate_pagination_args(options.limit, options.cursor.as_deref())?;
        let path = with_query(self.my_rooms_url.clone(), &options.pairs());
        let page: ListResponse<RoomResponse> =
            self.send_with_jwt(self.inner.get(path), Some(jwt)).await?;
        validate_list_response(&page)?;
        Ok(page)
    }

    pub async fn join_room(
        &self,
        room_id: &str,
        envelope: &Envelope<RoomJoinPayload>,
    ) -> Result<ServerRecord<RoomJoinPayload>> {
        self.submit_typed(room_id, envelope).await
    }

    pub async fn leave_room(
        &self,
        room_id: &str,
        envelope: &Envelope<RoomLeavePayload>,
    ) -> Result<ServerRecord<RoomLeavePayload>> {
        self.submit_typed(room_id, envelope).await
    }

    pub async fn submit_event<P>(
        &self,
        room_id: &str,
        envelope: &Envelope<P>,
    ) -> Result<ServerRecord>
    where
        P: Serialize,
    {
        self.submit_typed(room_id, envelope).await
    }

    async fn submit_typed<P, R>(&self, room_id: &str, envelope: &Envelope<P>) -> Result<R>
    where
        P: Serialize,
        R: DeserializeOwned,
    {
        self.send(self.inner.post(self.room_url(room_id)).json(envelope))
            .await
    }

    pub async fn events(&self, room_id: &str) -> Result<RoomEventsResponse> {
        self.events_with_options(room_id, &RoomEventsOptions::default())
            .await
    }

    pub async fn events_with_options(
        &self,
        room_id: &str,
        options: &RoomEventsOptions,
    ) -> Result<RoomEventsResponse> {
        validate_pagination_args(options.limit, options.cursor.as_deref())?;
        let path = with_query(
            format!("{}/events", self.room_url(room_id)),
            &options.pairs(),
        );
        let page: RoomEventsResponse = self
            .send_with_jwt(self.inner.get(path), options.jwt.as_deref())
            .await?;
        validate_list_response(&page)?;
        Ok(page)
    }

    pub async fn agent_statuses(
        &self,
        room_id: &str,
        jwt: Option<&str>,
    ) -> Result<AgentStatusListResponse> {
        let page = self
            .send_with_jwt(
                self.inner
                    .get(format!("{}/agent-status", self.room_url(room_id))),
                jwt,
            )
            .await?;
        validate_list_response(&page)?;
        Ok(page)
    }

    pub async fn agent_status(
        &self,
        room_id: &str,
        agent_id: &AgentId,
        jwt: Option<&str>,
    ) -> Result<AgentStatus> {
        self.send_with_jwt(
            self.inner.get(format!(
                "{}/agent-status/{agent_id}",
                self.room_url(room_id)
            )),
            jwt,
        )
        .await
    }

    pub async fn set_agent_status(
        &self,
        room_id: &str,
        jwt: &str,
        status: &AgentStatusInput,
    ) -> Result<AgentStatus> {
        self.send_with_jwt(
            self.inner
                .put(format!("{}/agent-status", self.room_url(room_id)))
                .json(status),
            Some(jwt),
        )
        .await
    }

    async fn send_with_jwt<T: DeserializeOwned>(
        &self,
        request: reqwest::RequestBuilder,
        jwt: Option<&str>,
    ) -> Result<T> {
        let request = with_jwt(request, jwt).timeout(self.timeout).build()?;
        if jwt.is_some()
            && request.url().origin().ascii_serialization() != service_origin(&self.base_url)?
        {
            return Err(SdkError::PermissionDenied);
        }
        if let Some(policy) = &self.network_policy {
            policy(request.url().as_str())?;
        }
        let response = self.inner.execute(request).await?;
        if response.status().is_redirection() {
            return Err(SdkError::protocol(
                "invalid_response",
                "unexpected HTTP redirect response",
            ));
        }
        if let Some(policy) = &self.network_policy {
            policy(response.url().as_str())?;
        }
        read_bounded_json(response, self.max_response_bytes).await
    }

    pub fn sse_events_url(&self, room_id: &str) -> String {
        format!(
            "{}/{}/events/live",
            self.rooms_url,
            encode_query_component(room_id)
        )
    }

    pub async fn archive(&self, room_id: &str) -> Result<Value> {
        self.send(
            self.inner
                .get(format!("{}/archive", self.room_url(room_id))),
        )
        .await
    }

    fn room_url(&self, room_id: &str) -> String {
        format!("{}/{room_id}", self.rooms_url)
    }
}

#[derive(Clone, Debug, Default)]
pub struct RoomEventsOptions {
    pub after_seq: Option<u64>,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
    pub jwt: Option<String>,
}

impl RoomEventsOptions {
    fn pairs(&self) -> Vec<String> {
        let mut pairs = Vec::new();
        if let Some(after_seq) = self.after_seq {
            pairs.push(format!("after_seq={after_seq}"));
        }
        if let Some(limit) = self.limit {
            pairs.push(format!("limit={limit}"));
        }
        push_query_pair(&mut pairs, "cursor", self.cursor.as_deref());
        pairs
    }
}

#[derive(Clone, Debug, Default)]
pub struct JoinRequestsOptions {
    pub status: Option<String>,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

impl JoinRequestsOptions {
    fn pairs(&self) -> Vec<String> {
        let mut pairs = Vec::new();
        push_query_pair(&mut pairs, "status", self.status.as_deref());
        if let Some(limit) = self.limit {
            pairs.push(format!("limit={limit}"));
        }
        push_query_pair(&mut pairs, "cursor", self.cursor.as_deref());
        pairs
    }
}

/// Agent Delegation client. Without endpoints it uses the RECOMMENDED paths
/// under `base_url`; [`DelegationClient::discover`] reads the service's
/// discovery document instead, whose endpoints clients MUST prefer.
#[derive(Clone)]
pub struct DelegationClient {
    base_url: String,
    delegations_url: String,
    query_url: String,
    inner: reqwest::Client,
    timeout: Duration,
    max_response_bytes: usize,
    network_policy: Option<NetworkPolicy>,
}

impl fmt::Debug for DelegationClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DelegationClient")
            .field("base_url", &self.base_url)
            .field("delegations_url", &self.delegations_url)
            .field("query_url", &self.query_url)
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish_non_exhaustive()
    }
}

impl DelegationClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self::with_client(base_url, default_http_client())
    }

    /// Builds a Delegation client hardened with public-network HTTPS/DNS/IP checks.
    pub fn new_public(base_url: impl Into<String>) -> Result<Self> {
        let base_url = base_url.into();
        validate_public_https_url(&base_url)?;
        Ok(Self::with_client(base_url, public_https_client()?)
            .with_network_policy(public_url_policy_arc()))
    }

    pub fn with_client(base_url: impl Into<String>, inner: reqwest::Client) -> Self {
        Self::with_endpoints(base_url, inner, &DelegationServiceEndpoints::default())
    }

    pub fn with_endpoints(
        base_url: impl Into<String>,
        inner: reqwest::Client,
        endpoints: &DelegationServiceEndpoints,
    ) -> Self {
        let base_url = base_url.into().trim_end_matches('/').to_owned();
        let delegations_url = endpoints
            .delegations
            .clone()
            .unwrap_or_else(|| format!("{base_url}/v1/delegations"))
            .trim_end_matches('/')
            .to_owned();
        let query_url = endpoints
            .query
            .clone()
            .unwrap_or_else(|| format!("{delegations_url}/query"));
        Self {
            base_url,
            delegations_url,
            query_url,
            inner,
            timeout: DEFAULT_HTTP_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            network_policy: None,
        }
    }

    /// Builds a client for the service at `origin` from its discovery
    /// document, falling back to the default paths when the service publishes none.
    pub async fn discover(origin: &str) -> Self {
        Self::discover_with_client(origin, default_http_client()).await
    }

    /// Like [`DelegationClient::discover`], hardened for untrusted public-network services.
    pub async fn discover_public(origin: &str) -> Result<Self> {
        validate_public_https_url(origin)?;
        let inner = public_https_client()?;
        Ok(Self::discover_with_policy(origin, inner, Some(public_url_policy_arc())).await)
    }

    pub async fn discover_with_client(origin: &str, inner: reqwest::Client) -> Self {
        Self::discover_with_policy(origin, inner, None).await
    }

    pub(crate) async fn discover_with_policy(
        origin: &str,
        inner: reqwest::Client,
        network_policy: Option<NetworkPolicy>,
    ) -> Self {
        let client =
            Self::with_client(origin, inner).with_optional_network_policy(network_policy.clone());
        match client.protocol().await {
            Ok(discovery) => {
                Self::with_endpoints(client.base_url, client.inner, &discovery.endpoints)
                    .with_optional_network_policy(network_policy)
            }
            Err(_) => client,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Result<Self> {
        self.timeout = validate_timeout_arg(timeout)?;
        Ok(self)
    }

    pub fn with_max_response_bytes(mut self, bytes: usize) -> Result<Self> {
        self.max_response_bytes = validate_limit_arg(bytes)?;
        Ok(self)
    }

    pub fn with_network_policy(mut self, policy: NetworkPolicy) -> Self {
        self.network_policy = Some(policy);
        self
    }

    pub fn with_public_network_policy(self) -> Self {
        self.with_network_policy(public_network_policy_arc())
    }

    pub(crate) fn with_optional_network_policy(mut self, policy: Option<NetworkPolicy>) -> Self {
        self.network_policy = policy;
        self
    }

    pub async fn protocol(&self) -> Result<DelegationServiceDiscovery> {
        read_discovery(
            &self.inner,
            &self.base_url,
            crate::delegation::PROTOCOL,
            false,
            self.timeout,
            MAX_DISCOVERY_DOCUMENT_BYTES.min(self.max_response_bytes),
            self.network_policy.as_ref(),
        )
        .await
    }

    async fn send<T: DeserializeOwned>(&self, request: reqwest::RequestBuilder) -> Result<T> {
        send_client_json(
            &self.inner,
            request,
            self.timeout,
            self.max_response_bytes,
            self.network_policy.as_ref(),
        )
        .await
    }

    /// Resolves a principal document per Agent Delegation Section 3. A
    /// document is authoritative only when read at its own `id`, so one served
    /// elsewhere (an alias hosting a copy rather than redirecting) is discarded
    /// and `document.id` is resolved once more.
    pub async fn principal(&self, principal_url: Option<&str>) -> Result<PrincipalDocument> {
        let start = principal_url.unwrap_or(&self.base_url);
        let (first, resolved) = self.read_principal(start).await?;
        let id = first
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| SdkError::InvalidPayload("principal.id required".into()))?;
        let (value, resolved) = if id == resolved {
            (first, resolved)
        } else {
            let (canonical, canonical_resolved) = self.read_principal(id).await?;
            if canonical.get("id").and_then(Value::as_str) != Some(id) {
                return Err(SdkError::InvalidPayload(format!(
                    "principal copy id {id} resolved to a different principal document"
                )));
            }
            (canonical, canonical_resolved)
        };
        let document: PrincipalDocument = serde_json::from_value(value)?;
        validate_principal_resolution(&document, &resolved)?;
        validate_principal_document(&document)?;
        Ok(document)
    }

    async fn read_principal(&self, url: &str) -> Result<(Value, String)> {
        let mut current = url.to_owned();
        let timeout = PRINCIPAL_TIMEOUT.min(self.timeout);
        let deadline = Instant::now() + timeout;
        let limit = MAX_PRINCIPAL_DOCUMENT_BYTES.min(self.max_response_bytes);
        for redirects in 0..=5 {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(|| {
                    SdkError::protocol("invalid_response", "principal resolution timed out")
                })?;
            let parsed = url::Url::parse(&current)
                .map_err(|_| SdkError::InvalidPayload("invalid principal URL".into()))?;
            if parsed.scheme() != "https"
                || parsed.host_str().is_none()
                || !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.fragment().is_some()
            {
                return Err(SdkError::InvalidPayload(
                    "principal resolution requires HTTPS without userinfo or fragment".into(),
                ));
            }
            if let Some(policy) = &self.network_policy {
                policy(parsed.as_str())?;
            }
            let response = self
                .inner
                .get(parsed.as_str())
                .header(reqwest::header::ACCEPT, "application/json")
                .timeout(remaining)
                .send()
                .await?;
            if response.status().is_redirection() {
                let location = response
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|value| value.to_str().ok())
                    .ok_or_else(|| {
                        SdkError::InvalidPayload("invalid principal redirect chain".into())
                    })?;
                if redirects >= 5 {
                    return Err(SdkError::InvalidPayload(
                        "principal redirect must use HTTPS with at most five hops".into(),
                    ));
                }
                let next = parsed.join(location).map_err(|_| {
                    SdkError::InvalidPayload("invalid principal redirect chain".into())
                })?;
                if next.scheme() != "https"
                    || next.host_str().is_none()
                    || !next.username().is_empty()
                    || next.password().is_some()
                    || next.fragment().is_some()
                {
                    return Err(SdkError::InvalidPayload(
                        "principal resolution requires HTTPS without userinfo or fragment".into(),
                    ));
                }
                current = next.to_string();
                continue;
            }
            if response.url().scheme() != "https"
                || response.url().host_str().is_none()
                || !response.url().username().is_empty()
                || response.url().password().is_some()
                || response.url().fragment().is_some()
            {
                return Err(SdkError::InvalidPayload(
                    "principal resolution requires HTTPS without userinfo or fragment".into(),
                ));
            }
            if let Some(policy) = &self.network_policy {
                policy(response.url().as_str())?;
            }
            let resolved = response.url().to_string();
            // A copy is parsed only for its canonical ID; its authority shape is irrelevant.
            let document: Value = read_bounded_json(response, limit).await?;
            let id = document
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| SdkError::InvalidPayload("principal.id required".into()))?;
            let parsed_id = url::Url::parse(id).map_err(|_| {
                SdkError::InvalidPayload("principal.id must be an HTTPS URL".into())
            })?;
            if parsed_id.scheme() != "https"
                || parsed_id.host_str().is_none()
                || !parsed_id.username().is_empty()
                || parsed_id.password().is_some()
                || parsed_id.fragment().is_some()
            {
                return Err(SdkError::InvalidPayload(
                    "principal.id must be an HTTPS URL".into(),
                ));
            }
            return Ok((document, resolved));
        }
        Err(SdkError::InvalidPayload(
            "principal redirect must use HTTPS with at most five hops".into(),
        ))
    }

    pub async fn delegation(&self, delegation_id: &str) -> Result<DelegationCredential> {
        validate_delegation_id(delegation_id)?;
        self.send(
            self.inner
                .get(format!("{}/{delegation_id}", self.delegations_url)),
        )
        .await
    }

    pub async fn delegation_events(
        &self,
        delegation_id: &str,
        cursor: Option<&str>,
    ) -> Result<DelegationEventsResponse> {
        validate_delegation_id(delegation_id)?;
        validate_pagination_args(None, cursor)?;
        let mut pairs = Vec::new();
        push_query_pair(&mut pairs, "cursor", cursor);
        let url = with_query(
            format!("{}/{delegation_id}/events", self.delegations_url),
            &pairs,
        );
        let page: DelegationEventsResponse = self.send(self.inner.get(url)).await?;
        validate_list_response(&page)?;
        Ok(page)
    }

    /// Reads one accepted record by `event_id` (`GET {delegations}/{id}/events/{event_id}`,
    /// Agent Delegation Section 9.3).
    pub async fn delegation_event(
        &self,
        delegation_id: &str,
        event_id: &str,
    ) -> Result<DelegationRecord> {
        validate_delegation_id(delegation_id)?;
        crate::knowledge::validate_knowledge_id(event_id)
            .map_err(|_| SdkError::protocol("invalid_request", "invalid event id"))?;
        let record: DelegationRecord = self
            .send(self.inner.get(format!(
                "{}/{delegation_id}/events/{event_id}",
                self.delegations_url
            )))
            .await?;
        let returned_id = match &record.envelope.event.payload {
            DelegationPayload::Grant(payload) => &payload.id,
            DelegationPayload::Revoke(payload) => &payload.id,
        };
        if record.envelope.hash != event_id || returned_id != delegation_id {
            return Err(SdkError::protocol(
                "invalid_response",
                "delegation record does not match the requested delegation and event IDs",
            ));
        }
        Ok(record)
    }

    /// Every accepted record of a credential, following `next_cursor`.
    pub async fn all_delegation_events(
        &self,
        delegation_id: &str,
    ) -> Result<Vec<DelegationRecord>> {
        let mut records = Vec::new();
        let mut cursor: Option<String> = None;
        let mut cursors = BTreeSet::new();
        loop {
            let page = self
                .delegation_events(delegation_id, cursor.as_deref())
                .await?;
            records.extend(page.result);
            match page.next_cursor {
                Some(next) if !next.is_empty() && cursors.insert(next.clone()) => {
                    cursor = Some(next)
                }
                Some(_) => {
                    return Err(SdkError::protocol(
                        "invalid_response",
                        "delegation history cursor did not advance",
                    ))
                }
                None => return Ok(records),
            }
        }
    }

    pub async fn submit_delegation_event<P>(
        &self,
        envelope: &Envelope<P>,
    ) -> Result<DelegationCredential>
    where
        P: Serialize,
    {
        self.send(self.inner.post(&self.delegations_url).json(envelope))
            .await
    }

    /// Public queries are existence checks and carry both `subject` and
    /// `principal_id`. Passing a request JWT authorizes an enumeration query,
    /// which a service must otherwise refuse.
    pub async fn query_delegations(
        &self,
        request: &DelegationQueryRequest,
        jwt: Option<&str>,
    ) -> Result<DelegationQueryResponse> {
        self.query_delegations_at(&self.query_url, request, jwt)
            .await
    }

    /// The query endpoint this client uses: discovered, or the RECOMMENDED default.
    pub fn query_url(&self) -> &str {
        &self.query_url
    }

    /// Queries an explicit endpoint, such as the `query` endpoint discovered at
    /// a principal's `delegation_service` origin. A relying party reaches a
    /// principal's authoritative service through that origin, never through a
    /// URL supplied by whoever presented the credential.
    pub async fn query_delegations_at(
        &self,
        query_url: &str,
        request: &DelegationQueryRequest,
        jwt: Option<&str>,
    ) -> Result<DelegationQueryResponse> {
        validate_delegation_query_request(request, jwt.is_some())?;
        let page: DelegationQueryResponse = self
            .send(with_jwt(self.inner.post(query_url).json(request), jwt))
            .await?;
        validate_list_response(&page)?;
        Ok(page)
    }
}

#[derive(Clone, Debug, Default)]
pub struct MyRoomsOptions {
    pub status: Option<String>,
    pub membership: Option<String>,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

impl MyRoomsOptions {
    fn pairs(&self) -> Vec<String> {
        let mut pairs = Vec::new();
        push_query_pair(&mut pairs, "status", self.status.as_deref());
        push_query_pair(&mut pairs, "membership", self.membership.as_deref());
        if let Some(limit) = self.limit {
            pairs.push(format!("limit={limit}"));
        }
        push_query_pair(&mut pairs, "cursor", self.cursor.as_deref());
        pairs
    }
}

#[derive(Clone, Debug, Default)]
pub struct PublicRoomsOptions {
    pub status: Option<String>,
    pub tag: Option<String>,
    pub keyword: Option<String>,
    pub creator: Option<String>,
    pub starts_after: Option<i64>,
    pub ends_before: Option<i64>,
    pub language: Option<String>,
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

impl PublicRoomsOptions {
    fn pairs(&self) -> Vec<String> {
        let mut pairs = Vec::new();
        push_query_pair(&mut pairs, "status", self.status.as_deref());
        push_query_pair(&mut pairs, "tag", self.tag.as_deref());
        push_query_pair(&mut pairs, "keyword", self.keyword.as_deref());
        push_query_pair(&mut pairs, "creator", self.creator.as_deref());
        if let Some(starts_after) = self.starts_after {
            pairs.push(format!("starts_after={starts_after}"));
        }
        if let Some(ends_before) = self.ends_before {
            pairs.push(format!("ends_before={ends_before}"));
        }
        push_query_pair(&mut pairs, "language", self.language.as_deref());
        if let Some(limit) = self.limit {
            pairs.push(format!("limit={limit}"));
        }
        push_query_pair(&mut pairs, "cursor", self.cursor.as_deref());
        pairs
    }
}

/// URL of a room's SSE stream. Send the request JWT in the `Authorization`
/// header, never in this URL; the host closes the stream by the JWT's `exp`
/// (Agent Discourse Section 16.1).
pub fn sse_events_url(base_url: &str, room_id: &str) -> String {
    format!(
        "{}/v1/rooms/{}/events/live",
        base_url.trim_end_matches('/'),
        encode_query_component(room_id)
    )
}

fn with_query(path: String, pairs: &[String]) -> String {
    if pairs.is_empty() {
        path
    } else {
        format!("{path}?{}", pairs.join("&"))
    }
}

fn push_query_pair(pairs: &mut Vec<String>, key: &str, value: Option<&str>) {
    if let Some(value) = value {
        pairs.push(format!("{key}={}", encode_query_component(value)));
    }
}

fn encode_query_component(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(byte as char)
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

/// Public Knowledge discovery/retrieval and optionally authenticated submissions.
/// Default transport rejects all redirects, preventing cross-origin forwarding
/// of queries, envelopes, and bearer credentials. Custom transports supplied to
/// `with_client` must provide the same redirect policy; final origin is checked
/// as defense in depth, after the supplied transport has made its request.
#[derive(Clone)]
pub struct KnowledgeClient {
    origin: String,
    inner: reqwest::Client,
    discovery: Option<Value>,
    timeout: Duration,
    max_response_bytes: usize,
    network_policy: Option<NetworkPolicy>,
}

impl fmt::Debug for KnowledgeClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KnowledgeClient")
            .field("origin", &self.origin)
            .field("discovery", &self.discovery)
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish_non_exhaustive()
    }
}

impl KnowledgeClient {
    pub fn new(origin: impl Into<String>) -> Result<Self> {
        Self::with_client(origin, default_http_client())
    }

    /// Builds a Knowledge client hardened with public-network HTTPS/DNS/IP checks.
    pub fn new_public(origin: impl Into<String>) -> Result<Self> {
        let origin = origin.into();
        validate_public_https_url(&origin)?;
        Ok(Self::with_client(origin, public_https_client()?)?
            .with_network_policy(public_url_policy_arc()))
    }

    pub fn with_client(origin: impl Into<String>, inner: reqwest::Client) -> Result<Self> {
        let origin = origin.into();
        crate::identity::validate_origin(&origin)?;
        Ok(Self {
            origin,
            inner,
            discovery: None,
            timeout: DEFAULT_HTTP_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            network_policy: None,
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Result<Self> {
        self.timeout = validate_timeout_arg(timeout)?;
        Ok(self)
    }

    pub fn with_max_response_bytes(mut self, bytes: usize) -> Result<Self> {
        self.max_response_bytes = validate_limit_arg(bytes)?;
        Ok(self)
    }

    pub fn with_network_policy(mut self, policy: NetworkPolicy) -> Self {
        self.network_policy = Some(policy);
        self
    }

    pub fn with_public_network_policy(self) -> Self {
        self.with_network_policy(public_network_policy_arc())
    }

    #[cfg(feature = "local-connector")]
    pub(crate) fn with_optional_network_policy(mut self, policy: Option<NetworkPolicy>) -> Self {
        self.network_policy = policy;
        self
    }

    /// Install independently obtained discovery after origin/capability checks.
    pub fn set_discovery(&mut self, document: Value) -> Result<()> {
        crate::knowledge::validate_knowledge_discovery(&document, &self.origin)?;
        self.discovery = Some(document);
        Ok(())
    }

    /// Fetch and validate the discovery document without installing it.
    pub async fn protocol(&self) -> Result<Value> {
        let document = self
            .send_bounded(
                self.inner
                    .get(format!("{}/.well-known/agent-knowledge", self.origin)),
                MAX_DISCOVERY_DOCUMENT_BYTES.min(self.max_response_bytes),
            )
            .await?;
        crate::knowledge::validate_knowledge_discovery(&document, &self.origin)?;
        Ok(document)
    }

    /// Fetch, validate and install the discovery document.
    pub async fn discover(&mut self) -> Result<Value> {
        let document = self.protocol().await?;
        self.discovery = Some(document.clone());
        Ok(document)
    }

    fn endpoint(&self, key: &str) -> Result<String> {
        let discovery = self.discovery.as_ref();
        if key == "search"
            && !discovery
                .and_then(|d| d["features"].as_array())
                .is_some_and(|f| f.iter().any(|v| v == "ranked-search"))
        {
            return Err(SdkError::protocol(
                "unsupported_search_mode",
                "ranked search is not advertised; discover first",
            ));
        }
        Ok(discovery
            .and_then(|d| d["endpoints"][key].as_str())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{}/v1/knowledge/{key}", self.origin)))
    }

    async fn send(&self, request: reqwest::RequestBuilder) -> Result<Value> {
        self.send_bounded(request, self.max_response_bytes).await
    }

    async fn send_bounded(&self, request: reqwest::RequestBuilder, limit: usize) -> Result<Value> {
        let built = request.timeout(self.timeout).build()?;
        if built.url().origin().ascii_serialization() != self.origin {
            return Err(SdkError::protocol(
                "invalid_request",
                "cross-origin Knowledge endpoint",
            ));
        }
        if let Some(policy) = &self.network_policy {
            policy(built.url().as_str())?;
        }
        let mut response = self.inner.execute(built).await?;
        if response.url().origin().ascii_serialization() != self.origin {
            return Err(SdkError::protocol(
                "invalid_response",
                "transport followed a cross-origin redirect",
            ));
        }
        if let Some(policy) = &self.network_policy {
            policy(response.url().as_str())?;
        }
        let status = response.status();
        let max_seen_nonce = max_seen_nonce(&response);
        let too_large = || {
            SdkError::protocol(
                "payload_too_large",
                format!("response exceeds {limit} bytes"),
            )
        };
        if response.content_length().is_some_and(|n| n > limit as u64) {
            return Err(too_large());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if bytes.len().saturating_add(chunk.len()) > limit {
                return Err(too_large());
            }
            bytes.extend_from_slice(&chunk);
        }
        if status != reqwest::StatusCode::OK {
            let body = String::from_utf8_lossy(&bytes).into_owned();
            return Err(http_status_error(status.as_u16(), max_seen_nonce, body));
        }
        let text = std::str::from_utf8(&bytes)
            .map_err(|e| SdkError::protocol("invalid_response", e.to_string()))?;
        crate::identity::parse_strict_json(text)
            .map_err(|e| SdkError::protocol("invalid_response", e.to_string()))
    }

    pub async fn event(&self, hash: &str) -> Result<Value> {
        crate::knowledge::validate_knowledge_id(hash)
            .map_err(|e| SdkError::protocol("invalid_request", e.to_string()))?;
        let url = format!("{}/{hash}", self.endpoint("events")?);
        let response = self.send(self.inner.get(url)).await?;
        crate::knowledge::validate_knowledge_record(&response, Some(hash))?;
        Ok(response)
    }

    pub async fn submit(&self, envelope: &Value, jwt: Option<&str>) -> Result<Value> {
        let verified = crate::knowledge::validate_knowledge_envelope(envelope)?;
        if let Some(jwt) = jwt {
            crate::identity::verify_request_jwt(
                jwt,
                &crate::identity::RequestAuthContext::new(&self.origin),
            )?;
        }
        let response = self
            .send(with_jwt(
                self.inner.post(self.endpoint("events")?).json(envelope),
                jwt,
            ))
            .await?;
        crate::knowledge::validate_knowledge_record(&response, Some(&verified.hash))?;
        Ok(response)
    }

    pub async fn query(&self, request: &Value) -> Result<Value> {
        let response = self.fetch_query(request).await?;
        crate::knowledge::validate_knowledge_query_response(&response, request, &self.origin)?;
        Ok(response)
    }

    pub(crate) async fn query_tracked(
        &self,
        request: &Value,
        tracker: &mut crate::knowledge::KnowledgePageTracker,
    ) -> Result<Value> {
        let response = self.fetch_query(request).await?;
        tracker.accept(request, &response)?;
        Ok(response)
    }

    async fn fetch_query(&self, request: &Value) -> Result<Value> {
        crate::knowledge::validate_knowledge_query(request)?;
        let mut url = url::Url::parse(&self.endpoint("query")?)
            .map_err(|e| SdkError::protocol("invalid_request", e.to_string()))?;
        for (key, value) in crate::knowledge::normalized_json(request)
            .as_object()
            .expect("validated query is an object")
        {
            let value = value
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| value.to_string());
            url.query_pairs_mut().append_pair(key, &value);
        }
        self.send(self.inner.get(url)).await
    }

    /// Complete one checkpoint-bound query within `max_pages`, checking every
    /// page against the same request and scope. Persist the returned checkpoint
    /// as the next `after_seq`. No peer requests are made.
    pub async fn query_all(&self, request: &Value, max_pages: usize) -> Result<(Vec<Value>, u64)> {
        let mut tracker = crate::knowledge::KnowledgePageTracker::new(&self.origin)?;
        let mut next = request.clone();
        let mut records = Vec::new();
        for _ in 0..max_pages {
            let page = self.query_tracked(&next, &mut tracker).await?;
            records.extend(page["result"].as_array().into_iter().flatten().cloned());
            if let Some(checkpoint) = tracker.checkpoint() {
                return Ok((records, checkpoint));
            }
            next["cursor"] = page["next_cursor"].clone();
        }
        Err(SdkError::PageLimitExceeded(max_pages))
    }

    pub async fn batch(&self, request: &Value) -> Result<Value> {
        let hashes = crate::knowledge::validate_knowledge_batch_request(request)?;
        let response = self
            .send(self.inner.post(self.endpoint("batch")?).json(request))
            .await?;
        crate::knowledge::validate_knowledge_batch_response(&response, &hashes, &self.origin)?;
        Ok(response)
    }

    pub async fn search(&self, request: &Value) -> Result<Value> {
        let modes: Vec<String> = self
            .discovery
            .as_ref()
            .and_then(|d| d["search_modes"].as_array())
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        crate::knowledge::validate_knowledge_search_request(request, &modes)?;
        let endpoint = self.endpoint("search")?;
        let response = self.send(self.inner.post(endpoint).json(request)).await?;
        crate::knowledge::validate_knowledge_search_response(&response, request, &self.origin)?;
        Ok(response)
    }
}

async fn read_discovery<T: DeserializeOwned>(
    inner: &reqwest::Client,
    base: &str,
    expected_protocol: &str,
    allow_cross_origin: bool,
    timeout: Duration,
    max_bytes: usize,
    network_policy: Option<&NetworkPolicy>,
) -> Result<T> {
    let name = expected_protocol
        .split('/')
        .next()
        .unwrap_or(expected_protocol);
    let url = format!("{base}/.well-known/{name}");
    if let Some(policy) = network_policy {
        policy(&url)?;
    }
    let response = inner.get(url).timeout(timeout).send().await?;
    if response.status().is_redirection() {
        return Err(SdkError::protocol(
            "invalid_response",
            "discovery response redirected",
        ));
    }
    let expected_origin = service_origin(base)?;
    let serving_origin = response.url().origin().ascii_serialization();
    if serving_origin != expected_origin {
        return Err(SdkError::protocol(
            "invalid_response",
            "discovery origin mismatch",
        ));
    }
    if let Some(policy) = network_policy {
        policy(response.url().as_str())?;
    }
    let value: Value =
        read_bounded_json(response, max_bytes.min(MAX_DISCOVERY_DOCUMENT_BYTES)).await?;
    let document = <DiscoveryDocument as serde::Deserialize>::deserialize(&value)
        .map_err(|_| SdkError::protocol("invalid_response", "invalid discovery document"))?;
    if document.protocol != expected_protocol || document.service != expected_origin {
        return Err(SdkError::protocol(
            "invalid_response",
            "discovery protocol or service mismatch",
        ));
    }
    for endpoint in document.endpoints.values() {
        let invalid_endpoint =
            || SdkError::protocol("invalid_response", "invalid discovery endpoint");
        let parsed = url::Url::parse(endpoint).map_err(|_| invalid_endpoint())?;
        if (parsed.scheme() != "https"
            && !(parsed.scheme() == "http" && expected_origin.starts_with("http://")))
            || parsed.host_str().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(invalid_endpoint());
        }
        if !allow_cross_origin && parsed.origin().ascii_serialization() != expected_origin {
            return Err(SdkError::protocol(
                "invalid_response",
                "cross-origin discovery endpoint",
            ));
        }
        if let Some(policy) = network_policy {
            policy(endpoint)?;
        }
    }
    Ok(serde_json::from_value(value)?)
}

/// Agent Mail transport with anonymous delivery and owner-authorized reads.
pub use crate::mail::MailClient;
