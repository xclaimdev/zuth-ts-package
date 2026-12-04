import { assertFetchableUrl } from '../internal/url';
import { createDiscoveredSignIn, discardSignIn, DiscoveredSignInParams } from './browser';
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
  timeoutMs?: number;
  /**
   * Store a PKCE transaction and send the challenge with this request.
   * The JSON result still carries only a login ticket and a same-origin start URL.
   * Bind the client id later with `bindDiscoveredClient` on the app's start page.
   */
  signIn?: DiscoveredSignInParams;
}

/**
 * Hit and miss share this shape. The body does not include a client id, a
 * matched flag, auth methods, or a tenant name. The app navigates to `startUrl`.
 */
export interface DiscoveryResult {
  /** Opaque. Do not parse it. */
  loginTicket: string;
  /** Same origin as `discoverUrl`. Navigate here. The server redirects to Zuth. */
  startUrl: string;
}

interface RawDiscovery {
  loginTicket?: unknown;
  login_ticket?: unknown;
  startUrl?: unknown;
  start_url?: unknown;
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

/**
 * Call an app's discover endpoint.
 * A hit and a miss are both HTTP 200 with the same fields: an opaque ticket and
 * a start URL on the discover origin. Client ids and auth methods are not returned.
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

  const lookup = requestBody(input);
  const signIn = options.signIn ? await createDiscoveredSignIn(options.signIn) : undefined;
  const body = {
    ...lookup,
    ...(signIn
      ? {
          codeChallenge: signIn.codeChallenge,
          codeChallengeMethod: signIn.codeChallengeMethod,
          state: signIn.state,
          nonce: signIn.nonce,
          redirectUri: options.signIn?.redirectUri,
        }
      : {}),
  };
  const abandon = async (): Promise<void> => {
    if (signIn) {
      await discardSignIn(signIn.state, options.signIn?.storage);
    }
  };
  const fetchImpl = options.fetch ?? globalThis.fetch;
  if (!fetchImpl) {
    await abandon();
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
    await abandon();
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
    await abandon();
    throw new ZuthTenantError('discovery_failed', 'Discovery response is too large');
  }
  if (!response.ok) {
    await abandon();
    throw new ZuthTenantError('discovery_failed', `Discovery request failed (${response.status})`);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    await abandon();
    throw new ZuthTenantError('discovery_failed', 'Discovery response was not JSON');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    await abandon();
    throw new ZuthTenantError('discovery_failed', 'Discovery response was not an object');
  }

  const raw = parsed as RawDiscovery;
  const loginTicket = readString(raw.loginTicket) ?? readString(raw.login_ticket);
  const startRaw = readString(raw.startUrl) ?? readString(raw.start_url);
  if (!loginTicket || loginTicket.length > 4096 || !startRaw) {
    await abandon();
    throw new ZuthTenantError('discovery_failed', 'Discovery response did not include a login ticket and start URL');
  }
  let startUrl: URL;
  try {
    startUrl = assertFetchableUrl(startRaw, 'startUrl');
  } catch (error) {
    await abandon();
    throw new ZuthTenantError(
      'invalid_url',
      error instanceof Error ? error.message : 'startUrl is not allowed',
    );
  }
  if (startUrl.origin !== discoverUrl.origin) {
    await abandon();
    throw new ZuthTenantError('invalid_url', 'startUrl must be on the discover endpoint origin');
  }
  if (signIn && !startUrl.searchParams.get('state')) {
    startUrl.searchParams.set('state', signIn.state);
  }
  // Client ids, methods, matched/fallback, and tenant names are intentionally dropped.
  return { loginTicket, startUrl: startUrl.toString() };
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
