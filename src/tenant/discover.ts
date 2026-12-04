import { assertFetchableUrl } from '../internal/url';
import { ZuthTenantError } from './errors';

/**
 * Discovery request. Send exactly one of email, workspace slug, or invite token.
 * The contract is documented in docs/DISCOVERY_CONTRACT.md for web, iOS, and Android.
 */
export interface DiscoverInput {
  email?: string;
  slug?: string;
  inviteToken?: string;
}

export interface DiscoverOptions {
  /** Absolute URL of the app discover endpoint. */
  discoverUrl: string;
  fetch?: typeof fetch;
  headers?: Record<string, string>;
  /**
   * When the response omits `matched`, a clientId equal to this value is treated
   * as the generic miss (shared fallback client). An explicit `matched: true`
   * still counts as a hit, so a tenant that is still on the shared client works.
   */
  fallbackClientId?: string;
  timeoutMs?: number;
}

/**
 * Hit and miss share this shape. A miss has `matched: false`, the fallback
 * client id, and no tenant name.
 */
export interface DiscoveryResult {
  clientId: string;
  matched: boolean;
  authorizeUrl?: string;
  tokenUrl?: string;
  issuer?: string;
  methods?: string[];
}

interface RawHints {
  authorizeUrl?: unknown;
  authorize_url?: unknown;
  tokenUrl?: unknown;
  token_url?: unknown;
  issuer?: unknown;
  methods?: unknown;
}

interface RawDiscovery extends RawHints {
  clientId?: unknown;
  client_id?: unknown;
  matched?: unknown;
  fallback?: unknown;
  hints?: RawHints;
}

const MAX_BODY_CHARS = 16_384;
const DEFAULT_TIMEOUT_MS = 8_000;

function readString(value: unknown): string | undefined {
  if (typeof value !== 'string') {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function requestBody(input: DiscoverInput): Record<string, string> {
  const email = input.email?.trim();
  const slug = input.slug?.trim();
  const inviteToken = input.inviteToken?.trim();
  const provided = [
    email ? 'email' : '',
    slug ? 'slug' : '',
    inviteToken ? 'inviteToken' : '',
  ].filter(Boolean);
  if (provided.length !== 1) {
    throw new ZuthTenantError(
      'discovery_invalid_input',
      'Provide exactly one of email, slug, or inviteToken',
    );
  }
  if (email) {
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      throw new ZuthTenantError('discovery_invalid_input', 'Email is not valid');
    }
    return { email };
  }
  if (slug) {
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(slug)) {
      throw new ZuthTenantError('discovery_invalid_input', 'Workspace slug is not valid');
    }
    return { slug };
  }
  if (!inviteToken || inviteToken.length > 2048) {
    throw new ZuthTenantError('discovery_invalid_input', 'Invite token is not valid');
  }
  return { inviteToken };
}

function readMethods(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) {
    return undefined;
  }
  const methods = value.filter((item): item is string => typeof item === 'string' && item.trim().length > 0);
  return methods.length > 0 ? methods : undefined;
}

function isMatched(body: RawDiscovery, clientId: string, fallbackClientId?: string): boolean {
  if (typeof body.matched === 'boolean') {
    return body.matched;
  }
  if (body.fallback === true) {
    return false;
  }
  if (fallbackClientId && clientId === fallbackClientId) {
    return false;
  }
  return true;
}

/**
 * Call an app's discover endpoint.
 * A generic miss is returned, not thrown: same fields, `matched: false`, no tenant name.
 */
export async function discoverTenant(
  input: DiscoverInput,
  options: DiscoverOptions,
): Promise<DiscoveryResult> {
  if (!options?.discoverUrl) {
    throw new ZuthTenantError('discovery_invalid_input', 'discoverUrl is required');
  }
  let discoverUrl: URL;
  try {
    discoverUrl = assertFetchableUrl(options.discoverUrl, 'discoverUrl');
  } catch (error) {
    throw new ZuthTenantError(
      'invalid_url',
      error instanceof Error ? error.message : 'discoverUrl is not allowed',
    );
  }

  const body = requestBody(input);
  const fetchImpl = options.fetch ?? globalThis.fetch;
  if (!fetchImpl) {
    throw new ZuthTenantError('discovery_failed', 'fetch is not available');
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs ?? DEFAULT_TIMEOUT_MS);
  let response: Response;
  try {
    response = await fetchImpl(discoverUrl.toString(), {
      method: 'POST',
      redirect: 'error',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
        ...options.headers,
      },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
  } catch (error) {
    throw new ZuthTenantError(
      'discovery_failed',
      error instanceof Error && error.name === 'AbortError'
        ? 'Discovery request timed out'
        : 'Discovery request failed',
    );
  } finally {
    clearTimeout(timer);
  }

  const text = await response.text();
  if (text.length > MAX_BODY_CHARS) {
    throw new ZuthTenantError('discovery_failed', 'Discovery response is too large');
  }
  if (!response.ok) {
    throw new ZuthTenantError('discovery_failed', `Discovery request failed (${response.status})`);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new ZuthTenantError('discovery_failed', 'Discovery response was not JSON');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new ZuthTenantError('discovery_failed', 'Discovery response was not an object');
  }

  const raw = parsed as RawDiscovery;
  const hints = raw.hints && typeof raw.hints === 'object' ? raw.hints : {};
  const clientId = readString(raw.clientId) ?? readString(raw.client_id);
  if (!clientId) {
    throw new ZuthTenantError('discovery_failed', 'Discovery response did not include clientId');
  }

  // Copy only the public hint fields. Tenant names are never returned.
  return {
    clientId,
    matched: isMatched(raw, clientId, options.fallbackClientId),
    authorizeUrl:
      readString(raw.authorizeUrl) ??
      readString(raw.authorize_url) ??
      readString(hints.authorizeUrl) ??
      readString(hints.authorize_url),
    tokenUrl:
      readString(raw.tokenUrl) ??
      readString(raw.token_url) ??
      readString(hints.tokenUrl) ??
      readString(hints.token_url),
    issuer: readString(raw.issuer) ?? readString(hints.issuer),
    methods: readMethods(raw.methods) ?? readMethods(hints.methods),
  };
}

/** Discovery client bound to one app endpoint. */
export class DiscoveryClient {
  constructor(private readonly options: DiscoverOptions) {
    if (!options?.discoverUrl) {
      throw new ZuthTenantError('discovery_invalid_input', 'discoverUrl is required');
    }
  }

  discover(input: DiscoverInput): Promise<DiscoveryResult> {
    return discoverTenant(input, this.options);
  }
}
