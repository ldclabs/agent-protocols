use super::*;
use crate::identity::{AcceptedRecord, ErrorResponse, ListResponse, MAX_NONCE_HEADER};
use std::{
    fmt,
    sync::{Arc, Mutex},
    time::Duration,
};

/// Mail-only HTTPS transport for one relay origin (a card route); paths are
/// fixed at `/v1/mailboxes`. It constructs its own credential-free client;
/// callers cannot inject default headers, cookie jars, or redirect policies.
/// Network allowlists (including private-network/DNS policy) remain the
/// application's responsibility.
#[derive(Clone)]
pub struct MailClient {
    origin: String,
    base: String,
    inner: reqwest::Client,
    timeout: Duration,
    max_response_bytes: usize,
    network_policy: Option<crate::http_client::NetworkPolicy>,
    cards: Arc<Mutex<MailCardCache>>,
}
impl fmt::Debug for MailClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailClient")
            .field("origin", &self.origin)
            .field("base", &self.base)
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish_non_exhaustive()
    }
}
impl MailClient {
    pub fn new(origin: impl Into<String>) -> Result<Self> {
        Self::build(origin.into(), reqwest::Client::builder().no_proxy())
    }
    /// Builds a Mail client hardened with connection-level public-network DNS/IP egress checks.
    pub fn new_public(origin: impl Into<String>) -> Result<Self> {
        let origin = origin.into();
        crate::http_client::validate_public_https_url(&origin)?;
        Ok(Self::build(
            origin,
            reqwest::Client::builder()
                .no_proxy()
                .dns_resolver(Arc::new(crate::http_client::PublicDnsResolver)),
        )?
        .with_network_policy(crate::http_client::public_url_policy_arc()))
    }
    /// An isolated TLS trust store, useful for private relays and HTTPS tests.
    /// This deliberately accepts certificates rather than a preconfigured HTTP
    /// client/builder, which might contain cookies or identity credentials.
    pub fn with_tls_roots(
        origin: impl Into<String>,
        roots: Vec<reqwest::Certificate>,
    ) -> Result<Self> {
        Self::build(
            origin.into(),
            reqwest::Client::builder().tls_certs_only(roots).no_proxy(),
        )
    }
    /// The local connector's transport: the client it uses for every service,
    /// which must not follow redirects (Section 8.1). Crate-private, so ordinary
    /// callers still cannot inject credentials or redirect policies; the
    /// response origin check applies.
    #[cfg(feature = "local-connector")]
    pub(crate) fn with_client(origin: impl Into<String>, inner: reqwest::Client) -> Result<Self> {
        let origin = origin.into();
        identity::validate_origin(&origin)?;
        Ok(Self {
            base: format!("{origin}/v1/mailboxes"),
            origin,
            inner,
            timeout: crate::http_client::DEFAULT_HTTP_TIMEOUT,
            max_response_bytes: 128 * MAX_PACKET_BYTES,
            network_policy: None,
            cards: Arc::new(Mutex::new(MailCardCache::new())),
        })
    }
    fn build(origin: String, builder: reqwest::ClientBuilder) -> Result<Self> {
        identity::validate_origin(&origin)?;
        let inner = builder
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .timeout(crate::http_client::DEFAULT_HTTP_TIMEOUT)
            .build()?;
        Ok(Self {
            base: format!("{origin}/v1/mailboxes"),
            origin,
            inner,
            timeout: crate::http_client::DEFAULT_HTTP_TIMEOUT,
            max_response_bytes: 128 * MAX_PACKET_BYTES,
            network_policy: None,
            cards: Arc::new(Mutex::new(MailCardCache::new())),
        })
    }
    /// Share persistent pins across independently constructed clients/origins.
    /// Install a restored cache before the first read; replacing an established
    /// cache with an older snapshot would explicitly lose rollback protection.
    /// Cloning a MailClient automatically shares this cache.
    pub fn with_card_cache(mut self, cards: Arc<Mutex<MailCardCache>>) -> Self {
        self.cards = cards;
        self
    }
    pub fn card_cache(&self) -> Arc<Mutex<MailCardCache>> {
        Arc::clone(&self.cards)
    }
    /// Persist after card reads, including ones that return an error. This contains
    /// contact metadata but no decryption keys. Restore with
    /// MailCardCache::from_snapshot and with_card_cache before subsequent reads.
    pub fn card_cache_snapshot(&self) -> Result<Value> {
        self.cards
            .lock()
            .map_err(|_| fail("invalid_request", "card cache lock poisoned"))?
            .snapshot()
    }
    pub fn with_timeout(mut self, timeout: Duration) -> Result<Self> {
        if timeout.is_zero() {
            return Err(fail("invalid_request", "timeout must be positive"));
        }
        self.timeout = timeout;
        Ok(self)
    }
    pub fn with_response_limit(mut self, bytes: usize) -> Result<Self> {
        if bytes < 4096 {
            return Err(fail("invalid_request", "response limit too small"));
        }
        self.max_response_bytes = bytes;
        Ok(self)
    }
    pub fn with_network_policy(mut self, policy: crate::http_client::NetworkPolicy) -> Self {
        self.network_policy = Some(policy);
        self
    }
    #[cfg(feature = "local-connector")]
    pub(crate) fn with_optional_network_policy(
        mut self,
        policy: Option<crate::http_client::NetworkPolicy>,
    ) -> Self {
        self.network_policy = policy;
        self
    }
    pub fn with_public_network_policy(self) -> Self {
        self.with_network_policy(Arc::new(crate::http_client::public_network_policy))
    }
    /// Informational discovery document; it never changes delivery paths.
    pub async fn protocol(&self) -> Result<Value> {
        let limit = self
            .max_response_bytes
            .min(crate::http_client::MAX_DISCOVERY_DOCUMENT_BYTES);
        let value = self
            .send_bounded(
                self.inner
                    .get(format!("{}/.well-known/agent-mail", self.origin)),
                200,
                limit,
            )
            .await?;
        validate_discovery(&value, &self.origin)?;
        Ok(value)
    }
    async fn send(&self, request: reqwest::RequestBuilder, expected: u16) -> Result<Value> {
        self.send_bounded(request, expected, self.max_response_bytes)
            .await
    }
    async fn send_bounded(
        &self,
        request: reqwest::RequestBuilder,
        expected: u16,
        max_bytes: usize,
    ) -> Result<Value> {
        let built = request.timeout(self.timeout).build()?;
        if let Some(policy) = &self.network_policy {
            policy(built.url().as_str())?;
        }
        let mut response = self.inner.execute(built).await?;
        if response.url().origin().ascii_serialization() != self.origin {
            return Err(fail("invalid_response", "unexpected response origin"));
        }
        let status = response.status().as_u16();
        if status == expected
            && expected != 204
            && !response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|h| h.to_str().ok())
                .is_some_and(|s| {
                    s.split(';')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .eq_ignore_ascii_case("application/json")
                })
        {
            return Err(fail(
                "invalid_response",
                "expected application/json response",
            ));
        }
        let max_seen_nonce = response
            .headers()
            .get(MAX_NONCE_HEADER)
            .and_then(|h| h.to_str().ok())
            .map(str::to_owned);
        if response
            .content_length()
            .is_some_and(|n| n > max_bytes as u64)
        {
            return Err(fail(
                "payload_too_large",
                "Mail response exceeds configured limit",
            ));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if bytes.len().saturating_add(chunk.len()) > max_bytes {
                return Err(fail(
                    "payload_too_large",
                    "Mail response exceeds configured limit",
                ));
            }
            bytes.extend_from_slice(&chunk);
        }
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| fail("invalid_response", "non-UTF-8 response"))?;
        if status != expected {
            let parsed = identity::parse_strict_json(text)
                .ok()
                .and_then(|v| serde_json::from_value::<ErrorResponse>(v).ok());
            return Err(SdkError::HttpStatus {
                status,
                code: parsed.as_ref().map(|p| p.error.code.clone()),
                data: parsed.and_then(|p| p.error.data),
                max_seen_nonce,
                body: text.into(),
            });
        }
        if expected == 204 {
            if !bytes.is_empty() {
                return Err(fail("invalid_response", "DELETE response must be empty"));
            }
            return Ok(Value::Null);
        }
        identity::parse_strict_json(text).map_err(|e| fail("invalid_response", e.to_string()))
    }
    /// Read and pin the current card before returning, even a closed or
    /// expired one. An older or conflicting card fails with `stale_card`
    /// across client clones.
    pub async fn card(
        &self,
        mailbox: &str,
        owner: &AgentId,
    ) -> Result<AcceptedRecord<MailboxCardPayload>> {
        self.card_at(mailbox, owner, identity::unix_ms()).await
    }
    /// Same as `card`, using an explicit verification clock for deterministic
    /// callers. This never applies Identity's live-write lower time bound.
    pub async fn card_at(
        &self,
        mailbox: &str,
        owner: &AgentId,
        now: i64,
    ) -> Result<AcceptedRecord<MailboxCardPayload>> {
        clock(now)?;
        fixed_bytes(mailbox, 16)?;
        let value = self
            .send(self.inner.get(format!("{}/{mailbox}/card", self.base)), 200)
            .await?;
        validate_mail_schema(&value, "cardAcceptedRecord")?;
        let card = validate_card(&value["envelope"])?;
        if &card.event.actor != owner || card.event.payload.mailbox_id != mailbox {
            return Err(fail(
                "invalid_response",
                "card response owner/mailbox mismatch",
            ));
        }
        self.cards
            .lock()
            .map_err(|_| fail("invalid_request", "card cache lock poisoned"))?
            .observe_historical(&value["envelope"], owner, now)?;
        Ok(serde_json::from_value(normalized(&value))?)
    }
    pub async fn publish(&self, card: &MailboxCard) -> Result<AcceptedRecord<MailboxCardPayload>> {
        validate_card(&serde_json::to_value(card)?)?;
        let value = self
            .send(self.inner.post(&self.base).json(card), 200)
            .await?;
        validate_mail_schema(&value, "cardAcceptedRecord")?;
        let result = validate_card(&value["envelope"])?;
        if result.hash != card.hash {
            return Err(fail(
                "invalid_response",
                "publication acknowledgement mismatch",
            ));
        }
        Ok(serde_json::from_value(normalized(&value))?)
    }
    /// Sender-signed delivery or exact retransmission of a completed packet.
    /// No JWT/cookie argument exists.
    pub async fn deliver(&self, packet: &Packet) -> Result<DeliveryResult> {
        let packet = validate_packet(&serde_json::to_value(packet)?)?;
        let value = self
            .send(
                self.inner
                    .post(format!(
                        "{}/{}/packets",
                        self.base, packet.event.payload.header.mailbox_id
                    ))
                    .json(&packet),
                202,
            )
            .await?;
        validate_mail_schema(&value, "deliveryResult")?;
        let result: DeliveryResult = serde_json::from_value(normalized(&value))?;
        if result.packet_id != packet_id(&packet)?
            || result.accepted_at >= packet.event.payload.header.expires_at
        {
            return Err(fail("invalid_response", "delivery result mismatch"));
        }
        Ok(result)
    }
    pub async fn mailboxes(
        &self,
        owner: &AgentId,
        jwt: &str,
        now: i64,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<ListResponse<AcceptedRecord<MailboxCardPayload>>> {
        verify_owner_jwt(jwt, owner, &self.origin, now)?;
        if !(1..=1000).contains(&limit) || cursor == Some("") {
            return Err(fail("invalid_request", "invalid pagination"));
        }
        let mut url = url::Url::parse(&format!("{}/v1/me/mailboxes", self.origin))
            .map_err(|_| fail("invalid_request", "invalid URL"))?;
        url.query_pairs_mut()
            .append_pair("limit", &limit.to_string());
        if let Some(cursor) = cursor {
            url.query_pairs_mut().append_pair("cursor", cursor);
        }
        let value = self.send(self.inner.get(url).bearer_auth(jwt), 200).await?;
        validate_mail_schema(&value, "mailboxList")
            .map_err(|_| fail("invalid_response", "invalid mailbox list shape"))?;
        let page: ListResponse<AcceptedRecord<MailboxCardPayload>> =
            serde_json::from_value(normalized(&value))?;
        if page.result.len() > limit || (page.result.is_empty() && page.next_cursor.is_some()) {
            return Err(fail("invalid_response", "invalid page size"));
        }
        let mut previous = "";
        for record in &page.result {
            validate_card(&serde_json::to_value(&record.envelope)?)?;
            let id = record.envelope.event.payload.mailbox_id.as_str();
            if &record.envelope.event.actor != owner {
                return Err(fail("invalid_actor", "card owner mismatch"));
            }
            if id <= previous {
                return Err(fail("invalid_response", "unordered or repeated mailboxes"));
            }
            previous = id;
        }
        let mut pins = self
            .cards
            .lock()
            .map_err(|_| fail("invalid_request", "card cache lock poisoned"))?;
        for record in &page.result {
            pins.observe_historical(&serde_json::to_value(&record.envelope)?, owner, now)?;
        }
        Ok(page)
    }
    pub async fn list(
        &self,
        mailbox: &str,
        owner: &AgentId,
        jwt: &str,
        now: i64,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<ListResponse<PacketRecord>> {
        fixed_bytes(mailbox, 16)?;
        verify_owner_jwt(jwt, owner, &self.origin, now)?;
        if !(1..=1000).contains(&limit) || cursor == Some("") {
            return Err(fail("invalid_request", "invalid list pagination"));
        }
        let mut url = url::Url::parse(&format!("{}/{mailbox}/packets", self.base))
            .map_err(|_| fail("invalid_request", "invalid list URL"))?;
        url.query_pairs_mut()
            .append_pair("limit", &limit.to_string());
        if let Some(cursor) = cursor {
            url.query_pairs_mut().append_pair("cursor", cursor);
        }
        let value = self.send(self.inner.get(url).bearer_auth(jwt), 200).await?;
        validate_mail_schema(&value, "packetList")?;
        let response: ListResponse<PacketRecord> = serde_json::from_value(normalized(&value))?;
        if response.result.len() > limit {
            return Err(fail("invalid_response", "page exceeds requested limit"));
        }
        if response.result.is_empty() && response.next_cursor.is_some() {
            return Err(fail("invalid_response", "empty page with continuation"));
        }
        let mut previous = 0;
        for record in &response.result {
            validate_packet(&serde_json::to_value(&record.packet)?)?;
            if record.packet.event.payload.header.mailbox_id != mailbox
                || packet_id(&record.packet)? != record.packet_id
                || record.seq <= previous
                || record.accepted_at >= record.packet.event.payload.header.expires_at
            {
                return Err(fail(
                    "invalid_response",
                    "invalid packet list binding/order",
                ));
            }
            previous = record.seq;
        }
        Ok(response)
    }
    pub async fn delete(
        &self,
        mailbox: &str,
        packet_id: &str,
        owner: &AgentId,
        jwt: &str,
        now: i64,
    ) -> Result<()> {
        fixed_bytes(mailbox, 16)?;
        fixed_bytes(packet_id, 32)?;
        verify_owner_jwt(jwt, owner, &self.origin, now)?;
        self.send(
            self.inner
                .delete(format!("{}/{mailbox}/packets/{packet_id}", self.base))
                .bearer_auth(jwt),
            204,
        )
        .await?;
        Ok(())
    }
}
