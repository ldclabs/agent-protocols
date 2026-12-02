import {
  KnowledgePageTracker,
  validateKnowledgeEnvelope,
  validateKnowledgeId,
  validateKnowledgeRecord,
  validateKnowledgeQuery,
  validateKnowledgeQueryResponse,
  validateKnowledgeBatchRequest,
  validateKnowledgeBatchResponse,
  validateKnowledgeSearchRequest,
  validateKnowledgeSearchResponse,
  validateKnowledgeDiscovery,
  type KnowledgeEnvelope,
  type KnowledgeRecord,
  type KnowledgeDiscovery,
  type KnowledgeEndpoints,
  type KnowledgeQuery,
  type KnowledgeQueryResponse,
  type KnowledgeBatchResponse,
  type KnowledgeSearchRequest,
  type KnowledgeSearchResponse,
} from "./knowledge.js";
import {
  AgentId,
  DiscoveryDocument,
  Envelope,
  ErrorResponse,
  ListResponse,
  MAX_NONCE_HEADER,
  parseStrictJson,
  serviceOrigin,
  validateAgentId,
  validateListResponse,
  validateOrigin,
  verifyRequestJwt,
} from "./identity.js";
import { protocolError } from "./errors.js";

import {
  DELEGATION_PROTOCOL,
  validateDelegationId,
  validateDelegationQueryRequest,
  validatePrincipalDocument,
  validatePrincipalResolution,
  type DelegationCredential,
  type DelegationEventsResponse,
  type DelegationPayload,
  type DelegationQueryRequest,
  type DelegationQueryResponse,
  type DelegationRecord,
  type DelegationServiceDiscovery,
  type DelegationServiceEndpoints,
  type PrincipalDocument,
} from "./delegation.js";
import {
  DISCOURSE_PROTOCOL,
  AgentStatus,
  AgentStatusInput,
  AgentStatusListResponse,
  DiscourseProtocolDiscovery,
  RoomCreatePayload,
  RoomEventsResponse,
  RoomJoinPayload,
  RoomJoinRequest,
  RoomJoinRequestPayload,
  RoomLeavePayload,
  RoomResponse,
  ServerRecord,
} from "./discourse.js";
import {
  AgentProfile,
  ProfileCache,
  ProfileBatchReadResponse,
  ProfileEventsResponse,
  PROFILE_PROTOCOL,
  ProfileServiceDiscovery,
  ProfileServiceEndpoints,
  ProfileUpdatePayload,
} from "./profile.js";

export type FetchLike = typeof fetch;

/** Default request timeout for outbound Agent Protocols HTTP calls (30s). */
export const DEFAULT_HTTP_TIMEOUT_MS = 30_000;
/** Default upper bound on decoded HTTP response bodies (16 MiB). */
export const DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024;
/** Maximum size of a `/.well-known/*` discovery document (Agent Identity Section 8.4). */
export const MAX_DISCOVERY_DOCUMENT_BYTES = 1024 * 1024;
/** Maximum size of a principal document (Agent Delegation Section 4). */
export const MAX_PRINCIPAL_DOCUMENT_BYTES = 1024 * 1024;

export interface HttpClientOptions {
  /** Per-request timeout in milliseconds (defaults to {@link DEFAULT_HTTP_TIMEOUT_MS}). */
  timeoutMs?: number;
  /** Maximum response body size in bytes (defaults to {@link DEFAULT_MAX_RESPONSE_BYTES}). */
  maxResponseBytes?: number;
  /** Custom pre-flight URL policy; returning `false` rejects with `permission_denied`. */
  allowUrl?: (url: string) => boolean | Promise<boolean>;
  /** Rejects non-HTTPS URLs, local/special-use hostnames, and non-public IP literals. */
  publicNetworkOnly?: boolean;
}

interface ResolvedHttpOptions {
  timeoutMs: number;
  maxResponseBytes: number;
  allowUrl?: (url: string) => boolean | Promise<boolean>;
  publicNetworkOnly: boolean;
}

/** @internal Shared request limits and policy for SDK clients and the connector. */
export function resolveHttpOptions(
  options?: HttpClientOptions,
): ResolvedHttpOptions {
  const timeoutMs = options?.timeoutMs ?? DEFAULT_HTTP_TIMEOUT_MS;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1) {
    throw protocolError(
      "invalid_request",
      "timeoutMs must be a positive safe integer",
    );
  }
  const maxResponseBytes =
    options?.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes < 1) {
    throw protocolError(
      "invalid_request",
      "maxResponseBytes must be a positive safe integer",
    );
  }
  return {
    timeoutMs,
    maxResponseBytes,
    allowUrl: options?.allowUrl,
    publicNetworkOnly: options?.publicNetworkOnly === true,
  };
}

function parseIpv4Octets(
  host: string,
): [number, number, number, number] | undefined {
  const parts = host.split(".");
  if (parts.length !== 4) return undefined;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^(?:0|[1-9][0-9]{0,2})$/.test(part)) return undefined;
    const n = Number(part);
    if (n > 255) return undefined;
    octets.push(n);
  }
  return octets as [number, number, number, number];
}

function isPublicIpv4Octets(
  a: number,
  b: number,
  c: number,
  _d: number,
): boolean {
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && (b & 0xc0) === 64) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
  if (a === 192 && b === 88 && c === 99) return false;
  if (a === 192 && b === 168) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a === 198 && b === 51 && c === 100) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}

function parseIpv6Groups(raw: string): Uint16Array | undefined {
  const host =
    raw.startsWith("[") && raw.endsWith("]") ? raw.slice(1, -1) : raw;
  if (!host.includes(":")) return undefined;
  if (host.includes("%")) return new Uint16Array(8); // Zone-scoped link-local is never public.
  let text = host;
  const lastColon = text.lastIndexOf(":");
  if (lastColon >= 0 && text.slice(lastColon + 1).includes(".")) {
    const v4 = parseIpv4Octets(text.slice(lastColon + 1));
    if (!v4) return undefined;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    text = `${text.slice(0, lastColon)}:${hi}:${lo}`;
  }
  const halves = text.split("::");
  if (halves.length > 2) return undefined;
  const parsePart = (part: string): number[] | undefined => {
    if (part === "") return [];
    const items = part.split(":");
    const out: number[] = [];
    for (const item of items) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(item)) return undefined;
      out.push(Number.parseInt(item, 16));
    }
    return out;
  };
  const left = parsePart(halves[0]);
  if (!left) return undefined;
  if (halves.length === 1) {
    if (left.length !== 8) return undefined;
    return Uint16Array.from(left);
  }
  const right = parsePart(halves[1]);
  if (!right || left.length + right.length >= 8) return undefined;
  const groups = new Uint16Array(8);
  groups.set(left, 0);
  groups.set(right, 8 - right.length);
  return groups;
}

function isPublicIpv6Groups(g: Uint16Array): boolean {
  const zeroPrefix = (count: number): boolean => {
    for (let i = 0; i < count; i++) if (g[i] !== 0) return false;
    return true;
  };
  if (zeroPrefix(8)) return false; // ::
  if (zeroPrefix(7) && g[7] === 1) return false; // ::1
  if (zeroPrefix(5) && g[5] === 0xffff) {
    return isPublicIpv4Octets(g[6] >> 8, g[6] & 0xff, g[7] >> 8, g[7] & 0xff);
  }
  if (zeroPrefix(4) && g[4] === 0xffff && g[5] === 0) return false; // ::ffff:0:0:0/96 SIIT (RFC 6890 non-global)
  if (zeroPrefix(6)) return false; // ::/96 deprecated IPv4-compatible
  if (g[0] === 0x0064 && g[1] === 0xff9b && zeroPrefix(2) === false) {
    if (g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) return false; // 64:ff9b::/96
    if (g[2] === 1) return false; // 64:ff9b:1::/48
  }
  if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return false; // 100::/64
  if (g[0] === 0x2001) {
    if (g[1] < 0x0200 || g[1] === 0x0db8) return false; // 2001::/23 (incl. Teredo & benchmarking), 2001:db8::/32
  }
  if (g[0] === 0x2002) {
    return isPublicIpv4Octets(g[1] >> 8, g[1] & 0xff, g[2] >> 8, g[2] & 0xff);
  }
  if (g[0] === 0x3fff && (g[1] & 0xf000) === 0) return false; // 3fff::/20 documentation (RFC 9637)
  if ((g[0] & 0xfe00) === 0xfc00) return false; // fc00::/7
  if ((g[0] & 0xffc0) === 0xfe80) return false; // fe80::/10
  if ((g[0] & 0xff00) === 0xff00) return false; // ff00::/8
  return (g[0] & 0xe000) === 0x2000;
}

/**
 * Classifies an IPv4 or IPv6 literal according to Agent Identity Section 10:
 * `true` for globally routable unicast addresses, `false` for loopback,
 * link-local, RFC 1918, CGNAT, ULA, NAT64, documentation, multicast, or
 * reserved addresses, and `undefined` when `host` is not an IP literal.
 */
export function isPublicIpLiteral(host: string): boolean | undefined {
  if (host.includes("%") && (host.startsWith("[") || host.includes(":"))) {
    return false;
  }
  const v4 = parseIpv4Octets(host);
  if (v4) return isPublicIpv4Octets(v4[0], v4[1], v4[2], v4[3]);
  const v6 = parseIpv6Groups(host);
  if (v6) return isPublicIpv6Groups(v6);
  return undefined;
}

const NON_PUBLIC_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".home.arpa",
  ".invalid",
] as const;

/**
 * Validates that `url` is a userinfo-free, fragment-free `https:` URL whose
 * host is neither a local/special-use name nor a non-public IP literal
 * (Agent Identity Section 10). Note that DNS rebinding protection still
 * requires resolver/egress enforcement in the runtime's `fetch` transport.
 */
export function validatePublicHttpsUrl(url: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw protocolError("invalid_url", `invalid URL: ${url}`);
  }
  if (
    parsed.protocol !== "https:" ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    url.includes("#") ||
    parsed.hostname === ""
  ) {
    throw protocolError(
      "invalid_url",
      "outbound public URL must be userinfo-free HTTPS without fragment",
    );
  }
  const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (host === "") {
    throw protocolError("permission_denied", "empty destination host");
  }
  const ipVerdict = isPublicIpLiteral(host);
  if (ipVerdict === false) {
    throw protocolError(
      "permission_denied",
      `non-public IP destination rejected: ${parsed.hostname}`,
    );
  }
  if (ipVerdict === undefined) {
    if (
      host === "localhost" ||
      !host.includes(".") ||
      NON_PUBLIC_SUFFIXES.some((suffix) => host.endsWith(suffix))
    ) {
      throw protocolError(
        "permission_denied",
        `non-public hostname rejected: ${parsed.hostname}`,
      );
    }
  }
  return parsed;
}

/** Pre-flight `allowUrl` policy rejecting non-HTTPS and non-public destinations. */
export function publicNetworkPolicy(url: string): boolean {
  validatePublicHttpsUrl(url);
  return true;
}

function parseOutboundUrl(url: string, resolved: ResolvedHttpOptions): URL {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw protocolError("invalid_url", `invalid URL: ${url}`);
  }
  if (
    (parsed.protocol !== "https:" && parsed.protocol !== "http:") ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    url.includes("#")
  ) {
    throw protocolError(
      "invalid_url",
      "request URL must be userinfo-free HTTP(S) without fragment",
    );
  }
  if (resolved.publicNetworkOnly) {
    validatePublicHttpsUrl(url);
  }
  return parsed;
}

function checkOutboundUrl(
  url: string,
  resolved: ResolvedHttpOptions,
): URL | Promise<URL> {
  const parsed = parseOutboundUrl(url, resolved);
  if (!resolved.allowUrl) return parsed;
  const verdict = resolved.allowUrl(url);
  if (typeof (verdict as Promise<boolean>)?.then === "function") {
    return (verdict as Promise<boolean>).then((allowed) => {
      if (!allowed) {
        throw protocolError(
          "permission_denied",
          "URL denied by local network policy",
        );
      }
      return parsed;
    });
  }
  if (!verdict) {
    throw protocolError(
      "permission_denied",
      "URL denied by local network policy",
    );
  }
  return parsed;
}

function validatePaginationInput(
  limit: number | undefined,
  cursor: string | undefined,
): void {
  if (limit !== undefined && (!Number.isSafeInteger(limit) || limit < 1)) {
    throw protocolError(
      "invalid_request",
      "limit must be a positive safe integer",
    );
  }
  if (cursor !== undefined && (typeof cursor !== "string" || cursor === "")) {
    throw protocolError("invalid_request", "cursor must not be empty");
  }
}

function buildRequestInit(
  resolved: ResolvedHttpOptions,
  method: "GET" | "POST" | "PUT",
  headers?: Record<string, string>,
  body?: unknown,
): RequestInit {
  const mergedHeaders: Record<string, string> = {
    accept: "application/json",
    ...(method === "GET" ? {} : { "content-type": "application/json" }),
    ...(headers ?? {}),
  };
  return {
    method,
    redirect: "error",
    credentials: "omit",
    referrerPolicy: "no-referrer",
    signal: AbortSignal.timeout(resolved.timeoutMs),
    headers: mergedHeaders,
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  };
}

async function performJsonRequest<T>(
  fetchImpl: FetchLike,
  resolved: ResolvedHttpOptions,
  url: string,
  method: "GET" | "POST" | "PUT",
  headers?: Record<string, string>,
  body?: unknown,
  maxBytes = resolved.maxResponseBytes,
): Promise<T> {
  const checked = checkOutboundUrl(url, resolved);
  if (checked instanceof Promise) await checked;
  const init = buildRequestInit(resolved, method, headers, body);
  const response = await fetchImpl(url, init);
  if (
    response.redirected ||
    (response.status >= 300 && response.status < 400)
  ) {
    throw protocolError("invalid_response", "unexpected HTTP redirect");
  }
  return readBoundedJson<T>(response, maxBytes);
}

export interface RoomEventsOptions {
  afterSeq?: number;
  limit?: number;
  cursor?: string;
  jwt?: string;
}

export interface MyRoomsOptions {
  status?: string;
  membership?: string;
  limit?: number;
  cursor?: string;
}

export interface PublicRoomsOptions {
  status?: string;
  tag?: string;
  keyword?: string;
  creator?: string;
  startsAfter?: number;
  endsBefore?: number;
  language?: string;
  limit?: number;
  cursor?: string;
}

export interface JoinRequestsOptions {
  status?: string;
  limit?: number;
  cursor?: string;
}

/**
 * Agent Profile client. Without `endpoints` it uses the RECOMMENDED paths
 * under `baseUrl`; {@link ProfileClient.discover} reads the service's
 * discovery document instead, whose endpoints clients MUST prefer.
 */
export class ProfileClient {
  /** Base URL of profile reads, event history, and submission (Section 7.1). */
  readonly profilesUrl: string;
  private readonly batchUrl: string;
  private readonly resolved: ResolvedHttpOptions;

  constructor(
    baseUrl: string,
    private readonly fetchImpl: FetchLike = fetch,
    endpoints?: Partial<ProfileServiceEndpoints>,
    readonly profileCache = new ProfileCache(),
    options?: HttpClientOptions,
  ) {
    this.resolved = resolveHttpOptions(options);
    const base = baseUrl.replace(/\/$/, "");
    this.profilesUrl = (endpoints?.profiles ?? `${base}/v1/profiles`).replace(
      /\/$/,
      "",
    );
    this.batchUrl = endpoints?.profile_batch ?? `${this.profilesUrl}/batch`;
  }

  /**
   * Builds a client for the service at `origin` from its discovery document,
   * falling back to the default paths when the service publishes none.
   */
  static async discover(
    origin: string,
    fetchImpl: FetchLike = fetch,
    profileCache = new ProfileCache(),
    options: { allowCrossOrigin?: boolean } & HttpClientOptions = {},
  ): Promise<ProfileClient> {
    const { allowCrossOrigin = false, ...clientOptions } = options;
    const resolved = resolveHttpOptions(clientOptions);
    const base = origin.replace(/\/$/, "");
    try {
      const discovery = await readDiscovery<ProfileServiceDiscovery>(
        fetchImpl,
        resolved,
        base,
        PROFILE_PROTOCOL,
        allowCrossOrigin,
      );
      return new ProfileClient(
        base,
        fetchImpl,
        discovery.endpoints,
        profileCache,
        clientOptions,
      );
    } catch {
      // Discovery is optional; invalid or missing discovery falls back to default paths.
    }
    return new ProfileClient(
      base,
      fetchImpl,
      undefined,
      profileCache,
      clientOptions,
    );
  }

  async latestProfileUpdate(
    agentId: AgentId,
  ): Promise<Envelope<ProfileUpdatePayload>> {
    const page = await this.profileEvents(agentId, 1);
    if (!page || !Array.isArray(page.result) || page.result.length > 1)
      throw protocolError("invalid_response", "invalid latest profile page");
    if (!page.result.length)
      throw protocolError("not_found", "profile not found");
    return this.profileCache.observe(page.result[0], agentId);
  }

  async getProfile(agentId: AgentId): Promise<AgentProfile> {
    validateAgentId(agentId);
    return this.getJson(`${this.profilesUrl}/${agentId}`);
  }

  async getProfiles(agentIds: AgentId[]): Promise<ProfileBatchReadResponse> {
    if (!Array.isArray(agentIds) || agentIds.length > 1000) {
      throw protocolError(
        "invalid_request",
        "profile batch accepts at most 1000 Agent IDs",
      );
    }
    for (const id of agentIds) validateAgentId(id);
    const response = await this.postJson<ProfileBatchReadResponse>(
      this.batchUrl,
      {
        ids: agentIds,
      },
    );
    if (
      !Array.isArray(response?.result) ||
      Object.hasOwn(response, "next_cursor")
    ) {
      throw protocolError("invalid_response", "invalid profile batch response");
    }
    return response;
  }

  async profileEvents(
    agentId: AgentId,
    limit = 1,
    cursor?: string,
  ): Promise<ProfileEventsResponse> {
    validateAgentId(agentId);
    validatePaginationInput(limit, cursor);
    const page = await this.getJson<ProfileEventsResponse>(
      addQuery(`${this.profilesUrl}/${agentId}/events`, { limit, cursor }),
    );
    validateListResponse(page);
    return page;
  }

  async submitProfileUpdate(
    envelope: Envelope<ProfileUpdatePayload>,
  ): Promise<AgentProfile> {
    return this.postJson(this.profilesUrl, envelope);
  }

  private getJson<T>(url: string): Promise<T> {
    return performJsonRequest<T>(this.fetchImpl, this.resolved, url, "GET");
  }

  private postJson<T>(url: string, body: unknown): Promise<T> {
    return performJsonRequest<T>(
      this.fetchImpl,
      this.resolved,
      url,
      "POST",
      undefined,
      body,
    );
  }
}

export class DiscourseClient {
  /**
   * The `rooms` endpoint: `POST` creates rooms, `GET` lists discoverable rooms,
   * and each room URL extends it with `/{room_id}` (ADP Section 15.1).
   */
  readonly roomsUrl: string;
  private readonly baseUrl: string;
  readonly myRoomsUrl: string;
  private readonly resolved: ResolvedHttpOptions;

  constructor(
    baseUrl: string,
    private readonly fetchImpl: FetchLike = fetch,
    endpoints?: Partial<Record<"rooms" | "my_rooms", string>>,
    private readonly options?: HttpClientOptions,
  ) {
    this.resolved = resolveHttpOptions(options);
    this.baseUrl = baseUrl.replace(/\/$/, "");
    this.roomsUrl = (endpoints?.rooms ?? `${this.baseUrl}/v1/rooms`).replace(
      /\/$/,
      "",
    );
    this.myRoomsUrl = endpoints?.my_rooms ?? `${this.baseUrl}/v1/me/rooms`;
  }

  /** Reuse discovered endpoints with the current caller's transport and policy. */
  withTransport(
    fetchImpl: FetchLike,
    options?: HttpClientOptions,
  ): DiscourseClient {
    if (this.fetchImpl === fetchImpl && this.options === options) return this;
    return new DiscourseClient(
      this.baseUrl,
      fetchImpl,
      {
        rooms: this.roomsUrl,
        my_rooms: this.myRoomsUrl,
      },
      options,
    );
  }

  /**
   * Builds a client for the host at `origin` from its discovery document,
   * falling back to the default paths when the host publishes none.
   */
  static async discover(
    origin: string,
    fetchImpl: FetchLike = fetch,
    options?: HttpClientOptions,
  ): Promise<DiscourseClient> {
    const client = new DiscourseClient(origin, fetchImpl, undefined, options);
    try {
      const discovery = await client.protocol();
      return new DiscourseClient(
        origin,
        fetchImpl,
        discovery.endpoints,
        options,
      );
    } catch {
      // Discovery is optional; invalid or missing discovery falls back to default paths.
    }
    return client;
  }

  async protocol({
    allowCrossOrigin = false,
  }: { allowCrossOrigin?: boolean } = {}): Promise<DiscourseProtocolDiscovery> {
    return readDiscovery(
      this.fetchImpl,
      this.resolved,
      this.baseUrl,
      DISCOURSE_PROTOCOL,
      allowCrossOrigin,
    );
  }

  async createRoom(
    envelope: Envelope<RoomCreatePayload>,
  ): Promise<RoomResponse> {
    return this.postJson(this.roomsUrl, envelope);
  }

  async room(roomId: string, jwt?: string): Promise<RoomResponse> {
    return this.getJson(this.roomUrl(roomId), jwt);
  }

  async publicRooms(
    options: PublicRoomsOptions = {},
  ): Promise<ListResponse<RoomResponse>> {
    validatePaginationInput(options.limit, options.cursor);
    const page = await this.getJson<ListResponse<RoomResponse>>(
      addQuery(this.roomsUrl, {
        status: options.status,
        tag: options.tag,
        keyword: options.keyword,
        creator: options.creator,
        starts_after: options.startsAfter,
        ends_before: options.endsBefore,
        language: options.language,
        limit: options.limit,
        cursor: options.cursor,
      }),
    );
    validateListResponse(page);
    return page;
  }

  async myRooms(
    jwt: string,
    options: MyRoomsOptions = {},
  ): Promise<ListResponse<RoomResponse>> {
    validatePaginationInput(options.limit, options.cursor);
    const page = await this.getJson<ListResponse<RoomResponse>>(
      addQuery(this.myRoomsUrl, {
        status: options.status,
        membership: options.membership,
        limit: options.limit,
        cursor: options.cursor,
      }),
      jwt,
    );
    validateListResponse(page);
    return page;
  }

  /** Submits a signed `room.join.request`; the signature authenticates the applicant. */
  async requestJoin(
    roomId: string,
    envelope: Envelope<RoomJoinRequestPayload>,
  ): Promise<RoomJoinRequest> {
    return this.postJson(`${this.roomUrl(roomId)}/join-requests`, envelope);
  }

  async joinRequest(
    roomId: string,
    requestId: string,
    jwt: string,
  ): Promise<RoomJoinRequest> {
    return this.getJson(
      `${this.roomUrl(roomId)}/join-requests/${requestId}`,
      jwt,
    );
  }

  async joinRequests(
    roomId: string,
    jwt: string,
    options: JoinRequestsOptions = {},
  ): Promise<ListResponse<RoomJoinRequest>> {
    validatePaginationInput(options.limit, options.cursor);
    const page = await this.getJson<ListResponse<RoomJoinRequest>>(
      addQuery(`${this.roomUrl(roomId)}/join-requests`, {
        status: options.status,
        limit: options.limit,
        cursor: options.cursor,
      }),
      jwt,
    );
    validateListResponse(page);
    return page;
  }

  async joinRoom(
    roomId: string,
    envelope: Envelope<RoomJoinPayload>,
  ): Promise<ServerRecord<RoomJoinPayload>> {
    return this.postJson(this.roomUrl(roomId), envelope);
  }

  async leaveRoom(
    roomId: string,
    envelope: Envelope<RoomLeavePayload>,
  ): Promise<ServerRecord<RoomLeavePayload>> {
    return this.postJson(this.roomUrl(roomId), envelope);
  }

  async submitEvent<P>(
    roomId: string,
    envelope: Envelope<P>,
  ): Promise<ServerRecord<P>> {
    return this.postJson(this.roomUrl(roomId), envelope);
  }

  async events(
    roomId: string,
    options: RoomEventsOptions = {},
  ): Promise<RoomEventsResponse> {
    validatePaginationInput(options.limit, options.cursor);
    if (
      options.afterSeq !== undefined &&
      (!Number.isSafeInteger(options.afterSeq) || options.afterSeq < 0)
    ) {
      throw protocolError(
        "invalid_request",
        "afterSeq must be a nonnegative safe integer",
      );
    }
    const page = await this.getJson<RoomEventsResponse>(
      addQuery(`${this.roomUrl(roomId)}/events`, {
        after_seq: options.afterSeq,
        limit: options.limit,
        cursor: options.cursor,
      }),
      options.jwt,
    );
    validateListResponse(page);
    return page;
  }

  async agentStatuses(
    roomId: string,
    jwt?: string,
  ): Promise<AgentStatusListResponse> {
    const page = await this.getJson<AgentStatusListResponse>(
      `${this.roomUrl(roomId)}/agent-status`,
      jwt,
    );
    validateListResponse(page);
    return page;
  }

  async agentStatus(
    roomId: string,
    agentId: AgentId,
    jwt?: string,
  ): Promise<AgentStatus> {
    return this.getJson(`${this.roomUrl(roomId)}/agent-status/${agentId}`, jwt);
  }

  async setAgentStatus(
    roomId: string,
    jwt: string,
    status: AgentStatusInput,
  ): Promise<AgentStatus> {
    return this.putJson(`${this.roomUrl(roomId)}/agent-status`, status, jwt);
  }

  sseEventsUrl(roomId: string): string {
    return `${this.roomsUrl}/${encodeURIComponent(roomId)}/events/live`;
  }

  async archive(roomId: string): Promise<unknown> {
    return this.getJson(`${this.roomUrl(roomId)}/archive`);
  }

  private getJson<T>(url: string, jwt?: string): Promise<T> {
    return performJsonRequest<T>(
      this.fetchImpl,
      this.resolved,
      url,
      "GET",
      this.authHeaders(url, jwt),
    );
  }

  private postJson<T>(url: string, body: unknown): Promise<T> {
    return performJsonRequest<T>(
      this.fetchImpl,
      this.resolved,
      url,
      "POST",
      undefined,
      body,
    );
  }

  private putJson<T>(url: string, body: unknown, jwt?: string): Promise<T> {
    return performJsonRequest<T>(
      this.fetchImpl,
      this.resolved,
      url,
      "PUT",
      this.authHeaders(url, jwt),
      body,
    );
  }

  private authHeaders(
    url: string,
    jwt?: string,
  ): Record<string, string> | undefined {
    if (!jwt) return undefined;
    if (serviceOrigin(url) !== serviceOrigin(this.baseUrl)) {
      throw protocolError(
        "permission_denied",
        "request JWT must stay on the host origin",
      );
    }
    return { authorization: `Bearer ${jwt}` };
  }

  private roomUrl(roomId: string): string {
    return `${this.roomsUrl}/${roomId}`;
  }
}

/**
 * Agent Delegation client. Without `endpoints` it uses the RECOMMENDED paths
 * under `baseUrl`; {@link DelegationClient.discover} reads the service's
 * discovery document instead, whose endpoints clients MUST prefer.
 */
export class DelegationClient {
  private readonly delegationsUrl: string;
  /** The query endpoint this client uses: discovered, or the RECOMMENDED default. */
  readonly queryUrl: string;
  private readonly resolved: ResolvedHttpOptions;

  constructor(
    private readonly baseUrl: string,
    private readonly fetchImpl: FetchLike = fetch,
    endpoints?: Partial<DelegationServiceEndpoints>,
    options?: HttpClientOptions,
  ) {
    this.resolved = resolveHttpOptions(options);
    const base = baseUrl.replace(/\/$/, "");
    this.delegationsUrl = (
      endpoints?.delegations ?? `${base}/v1/delegations`
    ).replace(/\/$/, "");
    this.queryUrl = endpoints?.query ?? `${this.delegationsUrl}/query`;
  }

  /**
   * Builds a client for the service at `origin` from its discovery document,
   * falling back to the default paths when the service publishes none.
   */
  static async discover(
    origin: string,
    fetchImpl: FetchLike = fetch,
    options?: HttpClientOptions,
  ): Promise<DelegationClient> {
    const client = new DelegationClient(origin, fetchImpl, undefined, options);
    try {
      const discovery = await client.protocol();
      return new DelegationClient(
        origin,
        fetchImpl,
        discovery.endpoints,
        options,
      );
    } catch {
      // Discovery is optional; invalid or missing discovery falls back to default paths.
    }
    return client;
  }

  async protocol(): Promise<DelegationServiceDiscovery> {
    return readDiscovery(
      this.fetchImpl,
      this.resolved,
      this.baseUrl.replace(/\/$/, ""),
      DELEGATION_PROTOCOL,
    );
  }

  /**
   * Resolves a principal document per Agent Delegation Section 3. A document
   * is authoritative only when read at its own `id`, so one served elsewhere
   * (an alias hosting a copy rather than redirecting) is discarded and
   * `document.id` is resolved once more.
   */
  async principal(principalUrl = this.baseUrl): Promise<PrincipalDocument> {
    const first = await this.readPrincipal(principalUrl);
    if (first.document.id === first.resolvedUrl) return first.document;
    const canonical = await this.readPrincipal(first.document.id);
    validatePrincipalResolution(canonical.document, canonical.resolvedUrl);
    if (canonical.document.id !== first.document.id) {
      throw protocolError(
        "invalid_principal",
        `principal copy id ${first.document.id} resolved to ${canonical.document.id}`,
      );
    }
    return canonical.document;
  }

  async delegation(delegationId: string): Promise<DelegationCredential> {
    validateDelegationId(delegationId);
    return this.getJson(`${this.delegationsUrl}/${delegationId}`);
  }

  async delegationEvents(
    delegationId: string,
    cursor?: string,
  ): Promise<DelegationEventsResponse> {
    validateDelegationId(delegationId);
    validatePaginationInput(undefined, cursor);
    const page = await this.getJson<DelegationEventsResponse>(
      addQuery(`${this.delegationsUrl}/${delegationId}/events`, { cursor }),
    );
    validateListResponse(page);
    return page;
  }

  /**
   * Reads one accepted record by `eventId` (`GET {delegations}/{id}/events/{event_id}`,
   * Agent Delegation Section 9.3).
   */
  async delegationEvent(
    delegationId: string,
    eventId: string,
  ): Promise<DelegationRecord> {
    validateDelegationId(delegationId);
    validateKnowledgeId(eventId, "invalid_request");
    const record = await this.getJson<DelegationRecord>(
      `${this.delegationsUrl}/${delegationId}/events/${eventId}`,
    );
    if (
      record?.envelope?.hash !== eventId ||
      record.envelope.event?.payload?.id !== delegationId
    ) {
      throw protocolError(
        "invalid_response",
        "delegation record does not match the requested delegation and event IDs",
      );
    }
    return record;
  }

  /** Every accepted record of a credential, following `next_cursor`. */
  async allDelegationEvents(
    delegationId: string,
  ): Promise<DelegationEventsResponse["result"]> {
    const records: DelegationEventsResponse["result"] = [];
    const cursors = new Set<string>();
    let cursor: string | undefined;
    do {
      const page = await this.delegationEvents(delegationId, cursor);
      if (!Array.isArray(page?.result))
        throw protocolError(
          "invalid_response",
          "invalid delegation history page",
        );
      records.push(...page.result);
      cursor = page.next_cursor;
      if (cursor !== undefined) {
        if (typeof cursor !== "string" || !cursor || cursors.has(cursor))
          throw protocolError(
            "invalid_response",
            "delegation history cursor did not advance",
          );
        cursors.add(cursor);
      }
    } while (cursor !== undefined);
    return records;
  }

  async submitDelegationEvent(
    envelope: Envelope<DelegationPayload>,
  ): Promise<DelegationCredential> {
    return this.postJson(this.delegationsUrl, envelope);
  }

  /**
   * Public queries are existence checks and carry both `subject` and
   * `principal_id`. Passing a request JWT authorizes an enumeration query,
   * which a service must otherwise refuse.
   */
  async queryDelegations(
    request: DelegationQueryRequest,
    jwt?: string,
  ): Promise<DelegationQueryResponse> {
    return this.queryDelegationsAt(this.queryUrl, request, jwt);
  }

  /**
   * Queries an explicit endpoint, such as the `query` endpoint discovered at
   * a principal's `delegation_service` origin. A relying party reaches a
   * principal's authoritative service through that origin, never through a
   * URL supplied by whoever presented the credential.
   */
  async queryDelegationsAt(
    queryUrl: string,
    request: DelegationQueryRequest,
    jwt?: string,
  ): Promise<DelegationQueryResponse> {
    validateDelegationQueryRequest(request, {
      allowEnumeration: jwt !== undefined,
    });
    const page = await performJsonRequest<DelegationQueryResponse>(
      this.fetchImpl,
      this.resolved,
      queryUrl,
      "POST",
      jwt ? { authorization: `Bearer ${jwt}` } : undefined,
      request,
    );
    validateListResponse(page);
    return page;
  }

  private async readPrincipal(
    url: string,
  ): Promise<{ document: PrincipalDocument; resolvedUrl: string }> {
    const maxBytes = Math.min(
      this.resolved.maxResponseBytes,
      MAX_PRINCIPAL_DOCUMENT_BYTES,
    );
    const deadline =
      Date.now() + Math.min(this.resolved.timeoutMs, DEFAULT_HTTP_TIMEOUT_MS);
    for (let redirects = 0; ; redirects++) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw protocolError(
          "invalid_response",
          "principal resolution timed out",
        );
      }
      let parsed: URL;
      try {
        parsed = new URL(url);
      } catch {
        throw new Error("principal resolution requires HTTPS");
      }
      if (
        parsed.protocol !== "https:" ||
        parsed.username !== "" ||
        parsed.password !== "" ||
        parsed.hash !== ""
      )
        throw new Error("principal resolution requires HTTPS");
      const checked = checkOutboundUrl(url, this.resolved);
      if (checked instanceof Promise) await checked;
      const response = await this.fetchImpl(url, {
        headers: { accept: "application/json" },
        redirect: "manual",
        credentials: "omit",
        referrerPolicy: "no-referrer",
        signal: AbortSignal.timeout(remaining),
      });
      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get("location");
        await response.body?.cancel().catch(() => {});
        if (!location || redirects >= 5)
          throw new Error("invalid principal redirect chain");
        url = new URL(location, url).href;
        continue;
      }
      const document = await readBoundedJson<PrincipalDocument>(
        response,
        maxBytes,
      );
      const resolvedUrl = response.url || url;
      const parsedResolved = new URL(resolvedUrl);
      const parsedId =
        typeof document?.id === "string" ? new URL(document.id) : undefined;
      if (
        parsedResolved.protocol !== "https:" ||
        parsedResolved.username !== "" ||
        parsedResolved.password !== "" ||
        parsedResolved.hash !== "" ||
        !parsedId ||
        parsedId.protocol !== "https:" ||
        parsedId.username !== "" ||
        parsedId.password !== "" ||
        parsedId.hash !== ""
      )
        throw new Error("invalid principal HTTPS URL");
      // Copies contribute only the canonical ID, never authority fields.
      if (document.id === resolvedUrl) validatePrincipalDocument(document);
      return { document, resolvedUrl };
    }
  }

  private getJson<T>(url: string): Promise<T> {
    return performJsonRequest<T>(this.fetchImpl, this.resolved, url, "GET");
  }

  private postJson<T>(url: string, body: unknown): Promise<T> {
    return performJsonRequest<T>(
      this.fetchImpl,
      this.resolved,
      url,
      "POST",
      undefined,
      body,
    );
  }
}

/**
 * URL of a room's SSE stream. Send the request JWT in the `Authorization`
 * header, never in this URL; the host closes the stream by the JWT's `exp`
 * (Agent Discourse Section 16.1).
 */
export function sseEventsUrl(baseUrl: string, roomId: string): string {
  return `${baseUrl.replace(/\/$/, "")}/v1/rooms/${encodeURIComponent(roomId)}/events/live`;
}

function addQuery(
  path: string,
  params: Record<string, string | number | undefined>,
): string {
  const encoded = Object.entries(params)
    .filter(
      (entry): entry is [string, string | number] => entry[1] !== undefined,
    )
    .map(
      ([key, value]) =>
        `${encodeURIComponent(key)}=${encodeURIComponent(String(value))}`,
    )
    .join("&");
  return encoded ? `${path}?${encoded}` : path;
}

export async function readProtocolJson<T>(response: Response): Promise<T> {
  return readBoundedJson<T>(response, DEFAULT_MAX_RESPONSE_BYTES);
}

function parseProtocolBytes<T>(bytes: ArrayBuffer | Uint8Array): T {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      bytes,
    );
  } catch {
    throw protocolError("invalid_event", "response is not UTF-8");
  }
  return parseStrictJson(text) as T;
}

/** Streams up to `limit` bytes from `response`, cancelling the body stream immediately if exceeded. */
export async function readBoundedBytes(
  response: Response,
  limit: number,
): Promise<Uint8Array> {
  const tooLarge = () =>
    protocolError("payload_too_large", `response exceeds ${limit} bytes`);
  const declared = response.headers?.get?.("content-length");
  if (declared != null && Number(declared) > limit) {
    await response.body?.cancel().catch(() => {});
    throw tooLarge();
  }
  const reader = response.body?.getReader?.();
  if (reader) {
    const chunks: Uint8Array[] = [];
    let count = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        count += value.length;
        if (count > limit) {
          await reader.cancel();
          throw tooLarge();
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    const bytes = new Uint8Array(count);
    let at = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, at);
      at += chunk.length;
    }
    return bytes;
  }
  const bytes = new Uint8Array(await response.arrayBuffer());
  if (bytes.length > limit) throw tooLarge();
  return bytes;
}

/** Like {@link readProtocolJson}, but rejects a body over `limit` bytes. */
export async function readBoundedJson<T>(
  response: Response,
  limit: number,
): Promise<T> {
  if (
    !response.ok &&
    !response.body?.getReader &&
    typeof response.text === "function"
  ) {
    const declared = response.headers?.get?.("content-length");
    if (declared != null && Number(declared) > limit) {
      throw protocolError(
        "payload_too_large",
        `response exceeds ${limit} bytes`,
      );
    }
    const text = await response.text();
    if (new TextEncoder().encode(text).byteLength > limit) {
      throw protocolError(
        "payload_too_large",
        `response exceeds ${limit} bytes`,
      );
    }
    throw new HttpResponseError(
      response.status,
      text,
      response.headers?.get?.(MAX_NONCE_HEADER) ?? undefined,
    );
  }
  const bytes = await readBoundedBytes(response, limit);
  if (!response.ok) {
    throw new HttpResponseError(
      response.status,
      new TextDecoder().decode(bytes),
      response.headers?.get?.(MAX_NONCE_HEADER) ?? undefined,
    );
  }
  return parseProtocolBytes<T>(bytes);
}

/**
 * A non-2xx response. `code` and `data` come from the Agent Identity error body
 * (Section 8.1) when the service sent one; `maxSeenNonce` from the
 * `Max-Seen-Nonce` header.
 */
export class HttpResponseError extends Error {
  readonly code?: string;
  readonly data?: Record<string, unknown>;
  readonly maxSeenNonce?: string;

  constructor(
    public readonly status: number,
    body: string,
    maxSeenNonce?: string,
  ) {
    super(`HTTP ${status}: ${body}`);
    try {
      const parsed = JSON.parse(body) as ErrorResponse;
      if (typeof parsed?.error?.code === "string") {
        this.code = parsed.error.code;
        this.data = parsed.error.data;
      }
    } catch {
      // Not an Agent Identity error body.
    }
    if (maxSeenNonce !== undefined && maxSeenNonce !== null)
      this.maxSeenNonce = maxSeenNonce;
  }
}

/** Public reads require no signer. Discovery controls the optional search capability. */
export class KnowledgeClient {
  readonly service: string;
  private readonly endpoints: KnowledgeEndpoints;
  private readonly metadata?: KnowledgeDiscovery;
  private readonly resolved: ResolvedHttpOptions;
  constructor(
    service: string,
    private readonly fetchImpl: FetchLike = fetch,
    discovery?: KnowledgeDiscovery,
    private readonly options?: HttpClientOptions,
  ) {
    validateOrigin(service);
    this.resolved = resolveHttpOptions(options);
    this.service = service;
    if (discovery !== undefined) validateKnowledgeDiscovery(discovery, service);
    this.metadata =
      discovery === undefined ? undefined : structuredClone(discovery);
    this.endpoints = {
      events: `${service}/v1/knowledge/events`,
      query: `${service}/v1/knowledge/query`,
      batch: `${service}/v1/knowledge/batch`,
      ...discovery?.endpoints,
    };
  }
  /** Reuse discovery with the current caller's transport and policy. */
  withTransport(
    fetchImpl: FetchLike,
    options?: HttpClientOptions,
  ): KnowledgeClient {
    if (this.fetchImpl === fetchImpl && this.options === options) return this;
    return new KnowledgeClient(this.service, fetchImpl, this.metadata, options);
  }
  static async discover(
    service: string,
    fetchImpl: FetchLike = fetch,
    options?: HttpClientOptions,
  ): Promise<KnowledgeClient> {
    const initial = new KnowledgeClient(service, fetchImpl, undefined, options);
    const discovery = await initial.protocol();
    return new KnowledgeClient(service, fetchImpl, discovery, options);
  }
  async protocol(): Promise<KnowledgeDiscovery> {
    const value = await this.request(
      `${this.service}/.well-known/agent-knowledge`,
      undefined,
      undefined,
      Math.min(this.resolved.maxResponseBytes, MAX_DISCOVERY_DOCUMENT_BYTES),
    );
    validateKnowledgeDiscovery(value, this.service);
    return value;
  }
  async event(id: string): Promise<KnowledgeRecord> {
    validateKnowledgeId(id, "invalid_request");
    const result = await this.request(`${this.endpoints.events}/${id}`);
    validateKnowledgeRecord(result, id);
    return result;
  }
  async submit(
    envelope: KnowledgeEnvelope,
    jwt?: string,
  ): Promise<KnowledgeRecord> {
    envelope = structuredClone(envelope);
    validateKnowledgeEnvelope(envelope);
    const result = await this.request(this.endpoints.events, envelope, jwt);
    validateKnowledgeRecord(result, envelope.hash);
    return result;
  }
  async query(request: KnowledgeQuery = {}): Promise<KnowledgeQueryResponse> {
    request = structuredClone(request);
    const result = await this.fetchQuery(request);
    validateKnowledgeQueryResponse(result, request, this.service);
    return result;
  }
  private fetchQuery(request: KnowledgeQuery): Promise<unknown> {
    validateKnowledgeQuery(request);
    return this.request(addQuery(this.endpoints.query, { ...request }));
  }
  /**
   * Validated pages of one checkpoint-bound enumeration. Persist the checkpoint
   * as the next `after_seq` only after iteration completes.
   */
  async *queryPages(
    request: KnowledgeQuery = {},
  ): AsyncGenerator<KnowledgeQueryResponse> {
    request = structuredClone(request);
    if (request.cursor !== undefined)
      throw protocolError(
        "invalid_request",
        "queryPages must start without a cursor",
      );
    const tracker = new KnowledgePageTracker(this.service);
    let cursor: string | undefined;
    do {
      const current = {
        ...request,
        ...(cursor === undefined ? {} : { cursor }),
      };
      // accept validates the raw response and its place in the traversal.
      const response = (await this.fetchQuery(
        current,
      )) as KnowledgeQueryResponse;
      tracker.accept(current, response);
      cursor = response.next_cursor;
      yield response;
    } while (cursor !== undefined);
  }
  async batch(hashes: string[]): Promise<KnowledgeBatchResponse> {
    hashes = [...hashes];
    const request = { hashes };
    validateKnowledgeBatchRequest(request);
    const result = await this.request(this.endpoints.batch, request);
    validateKnowledgeBatchResponse(result, hashes, this.service);
    return result;
  }
  async search(
    request: KnowledgeSearchRequest,
  ): Promise<KnowledgeSearchResponse> {
    request = structuredClone(request);
    validateKnowledgeSearchRequest(request, this.metadata?.search_modes ?? []);
    if (
      !this.metadata?.features?.includes("ranked-search") ||
      !this.endpoints.search
    )
      throw protocolError(
        "unsupported_search_mode",
        "service has not advertised ranked search",
      );
    const result = await this.request(this.endpoints.search, request);
    validateKnowledgeSearchResponse(result, request, this.service);
    return result;
  }
  private async request(
    url: string,
    body?: unknown,
    jwt?: string,
    maxBytes = this.resolved.maxResponseBytes,
  ): Promise<unknown> {
    const checked = checkOutboundUrl(url, this.resolved);
    const parsed = checked instanceof Promise ? await checked : checked;
    if (parsed.origin !== this.service)
      throw protocolError("invalid_request", "cross-origin endpoint");
    if (jwt !== undefined) verifyRequestJwt(jwt, { audience: this.service });
    const response = await this.fetchImpl(url, {
      method: body === undefined ? "GET" : "POST",
      redirect: "error",
      credentials: "omit",
      referrerPolicy: "no-referrer",
      signal: AbortSignal.timeout(this.resolved.timeoutMs),
      headers: {
        accept: "application/json",
        ...(body === undefined ? {} : { "content-type": "application/json" }),
        ...(jwt === undefined ? {} : { authorization: `Bearer ${jwt}` }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    if (
      response.redirected ||
      (response.status >= 300 && response.status < 400) ||
      (response.url && new URL(response.url).origin !== this.service)
    )
      throw protocolError(
        "invalid_response",
        "response came from another origin or redirected",
      );
    const bytes = await readBoundedBytes(response, maxBytes);
    if (!response.ok)
      throw new HttpResponseError(
        response.status,
        new TextDecoder().decode(bytes),
        response.headers.get(MAX_NONCE_HEADER) ?? undefined,
      );
    if (response.status !== 200)
      throw protocolError(
        "invalid_response",
        "Knowledge success requires HTTP 200",
      );
    try {
      return parseProtocolBytes(bytes);
    } catch {
      throw protocolError(
        "invalid_response",
        "response violates strict I-JSON",
      );
    }
  }
}

async function readDiscovery<T>(
  fetchImpl: FetchLike,
  resolved: ResolvedHttpOptions,
  base: string,
  expectedProtocol: string,
  allowCrossOrigin = false,
): Promise<T> {
  const [name] = expectedProtocol.split("/");
  const discoveryUrl = `${base}/.well-known/${name}`;
  const checked = checkOutboundUrl(discoveryUrl, resolved);
  if (checked instanceof Promise) await checked;
  const init = buildRequestInit(resolved, "GET");
  const response = await fetchImpl(discoveryUrl, init);
  if (
    response.redirected ||
    (response.status >= 300 && response.status < 400)
  ) {
    throw protocolError("invalid_response", "discovery redirect refused");
  }
  const expectedOrigin = serviceOrigin(base);
  if (response.url && serviceOrigin(response.url) !== expectedOrigin) {
    throw protocolError("invalid_response", "discovery origin mismatch");
  }
  const document = await readBoundedJson<DiscoveryDocument>(
    response,
    Math.min(resolved.maxResponseBytes, MAX_DISCOVERY_DOCUMENT_BYTES),
  );
  if (
    document?.protocol !== expectedProtocol ||
    document.service !== expectedOrigin
  ) {
    throw protocolError(
      "invalid_response",
      "discovery protocol or service mismatch",
    );
  }
  const { endpoints } = document;
  if (endpoints === undefined) return document as T;
  if (
    endpoints === null ||
    typeof endpoints !== "object" ||
    Array.isArray(endpoints)
  ) {
    throw protocolError(
      "invalid_response",
      "discovery endpoints must be an object",
    );
  }
  for (const endpoint of Object.values(endpoints)) {
    if (
      typeof endpoint !== "string" ||
      endpoint.includes("?") ||
      endpoint.includes("#")
    ) {
      throw protocolError("invalid_response", "invalid discovery endpoint");
    }
    let parsedEndpoint: URL;
    try {
      parsedEndpoint = new URL(endpoint);
    } catch {
      throw protocolError("invalid_response", "invalid discovery endpoint");
    }
    if (parsedEndpoint.username !== "" || parsedEndpoint.password !== "") {
      throw protocolError("invalid_response", "invalid discovery endpoint");
    }
    const endpointOrigin = serviceOrigin(endpoint);
    if (
      !endpointOrigin.startsWith("https://") &&
      !expectedOrigin.startsWith("http://")
    ) {
      throw protocolError("invalid_response", "invalid discovery endpoint");
    }
    if (!allowCrossOrigin && endpointOrigin !== expectedOrigin) {
      throw protocolError(
        "invalid_response",
        "cross-origin discovery endpoint",
      );
    }
  }
  return document as T;
}
