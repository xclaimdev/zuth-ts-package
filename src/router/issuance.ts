import { assertFetchableUrl, assertSameIssuerOrigin, canonicalIssuer } from '../internal/url';
import { ZuthRouterError } from './errors';

const MIN_KEY_BYTES = 32;
const HEADER = 'X-Zuth-Issuance-Key';

export interface RouterClientOptions {
  /** Pinned Zuth issuer. The issuance key is sent only to this origin. */
  issuer: string;
  /** Public router `client_id` for this product and environment. */
  clientId: string;
  env?: NodeJS.ProcessEnv;
  fetch?: typeof fetch;
}

export interface LoginTicketRequest {
  redirectUri: string;
  loginHint: string;
  codeChallenge: string;
  codeChallengeMethod?: 'S256';
  endUserIp: string;
  scope?: string;
  responseType?: 'code';
  state?: string;
  nonce?: string;
}

/**
 * Development and test may boot without a key. Only `ZUTH_ENV` is read.
 * `NODE_ENV` is ignored. Unset, or any other value, is production.
 */
export function isRelaxedRuntime(env: NodeJS.ProcessEnv = process.env): boolean {
  const named = env.ZUTH_ENV?.trim() ?? '';
  return named === 'development' || named === 'test';
}

function keyBytes(value: string): number {
  return new TextEncoder().encode(value).byteLength;
}

/**
 * Read `ZUTH_ISSUANCE_KEY`. The return value is the raw header. Do not log it.
 * A missing or short key throws a message that does not contain the value.
 */
export function readIssuanceKey(env: NodeJS.ProcessEnv = process.env): string {
  const key = (env.ZUTH_ISSUANCE_KEY ?? '').trim();
  if (!key) {
    throw new ZuthRouterError('issuance_key_missing', 'ZUTH_ISSUANCE_KEY is required');
  }
  if (keyBytes(key) < MIN_KEY_BYTES) {
    throw new ZuthRouterError('issuance_key_invalid', 'ZUTH_ISSUANCE_KEY must be at least 32 bytes');
  }
  return key;
}

/**
 * Call this while the process is starting, before it accepts traffic.
 * Outside development and test, a missing or short key refuses boot.
 * Development and test may omit the key here. A short key is still refused.
 */
export function assertIssuanceKey(env: NodeJS.ProcessEnv = process.env): void {
  const key = (env.ZUTH_ISSUANCE_KEY ?? '').trim();
  if (!key && isRelaxedRuntime(env)) {
    return;
  }
  readIssuanceKey(env);
}

/** Header for `requestUrl` only when that URL is on the configured issuer origin. */
export function issuanceKeyHeader(requestUrl: string, issuer: string, key: string): Record<string, string> {
  let url: URL;
  let pinned: string;
  try {
    url = assertFetchableUrl(requestUrl, 'login ticket URL');
    pinned = canonicalIssuer(issuer);
    assertSameIssuerOrigin(url, pinned, 'login ticket URL');
  } catch {
    throw new ZuthRouterError(
      'issuer_mismatch',
      'Issuance key is only sent to the configured issuer origin',
    );
  }
  if (url.origin !== new URL(pinned).origin) {
    throw new ZuthRouterError(
      'issuer_mismatch',
      'Issuance key is only sent to the configured issuer origin',
    );
  }
  return { [HEADER]: key };
}

function loginTicketUrl(issuer: string): URL {
  const pinned = canonicalIssuer(issuer);
  const url = new URL('/oauth/login-ticket', `${pinned}/`);
  assertSameIssuerOrigin(url, pinned, 'login ticket URL');
  return url;
}

function requireText(value: string | undefined, label: string): string {
  const trimmed = value?.trim() ?? '';
  if (!trimmed) {
    throw new ZuthRouterError('config_invalid', `${label} is required`);
  }
  return trimmed;
}

/**
 * Product backend. `POST {issuer}/oauth/login-ticket` with `X-Zuth-Issuance-Key`.
 * Redirects are errors. The key is not written to the error or to a log.
 */
export async function issueLoginTicket(
  options: RouterClientOptions,
  request: LoginTicketRequest,
): Promise<{ ticket: string }> {
  const key = readIssuanceKey(options.env ?? process.env);
  const clientId = requireText(options.clientId, 'clientId');
  const redirectUri = requireText(request.redirectUri, 'redirectUri');
  const loginHint = requireText(request.loginHint, 'loginHint');
  const codeChallenge = requireText(request.codeChallenge, 'codeChallenge');
  const endUserIp = normalizeEndUserIp(request.endUserIp);
  if (request.codeChallengeMethod && request.codeChallengeMethod !== 'S256') {
    throw new ZuthRouterError('config_invalid', 'codeChallengeMethod must be S256');
  }
  if (!endUserIp) {
    throw new ZuthRouterError('config_invalid', 'endUserIp must be a public IPv4 address');
  }

  let url: URL;
  try {
    url = loginTicketUrl(options.issuer);
  } catch {
    throw new ZuthRouterError('issuer_mismatch', 'Issuer is not a fetchable Zuth origin');
  }
  const headers = issuanceKeyHeader(url.toString(), options.issuer, key);
  const body: Record<string, string> = {
    client_id: clientId,
    redirect_uri: redirectUri,
    login_hint: loginHint,
    code_challenge: codeChallenge,
    code_challenge_method: 'S256',
    scope: request.scope?.trim() || 'openid profile email',
    response_type: 'code',
    end_user_ip: endUserIp,
  };
  if (request.state?.trim()) {
    body.state = request.state.trim();
  }
  if (request.nonce?.trim()) {
    body.nonce = request.nonce.trim();
  }

  const fetchImpl = options.fetch ?? globalThis.fetch;
  if (!fetchImpl) {
    throw new ZuthRouterError('login_ticket_failed', 'fetch is not available');
  }

  let response: Response;
  try {
    response = await fetchImpl(url.toString(), {
      method: 'POST',
      redirect: 'error',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
        ...headers,
      },
      body: JSON.stringify(body),
    });
  } catch {
    throw new ZuthRouterError('login_ticket_failed', 'Login ticket request failed');
  }

  if (response.redirected || (response.status >= 300 && response.status < 400)) {
    throw new ZuthRouterError('login_ticket_failed', 'Login ticket request was redirected');
  }

  let payload: { ticket?: unknown };
  try {
    payload = (await response.json()) as { ticket?: unknown };
  } catch {
    throw new ZuthRouterError('login_ticket_failed', 'Login ticket response was not JSON');
  }
  if (!response.ok || typeof payload.ticket !== 'string' || payload.ticket.length === 0 || payload.ticket.length > 4096) {
    throw new ZuthRouterError('login_ticket_failed', 'Login ticket request was rejected');
  }
  return { ticket: payload.ticket };
}

/**
 * Construct at process start. Outside development and test this throws when
 * `ZUTH_ISSUANCE_KEY` is missing, or when the issuer is not https, before the
 * server accepts traffic. Development and test are `ZUTH_ENV` only.
 */
export function createRouterClient(options: RouterClientOptions): {
  issuer: string;
  clientId: string;
  issueLoginTicket: (request: LoginTicketRequest) => Promise<{ ticket: string }>;
} {
  const env = options.env ?? process.env;
  let issuer: string;
  try {
    issuer = canonicalIssuer(options.issuer);
  } catch {
    throw new ZuthRouterError('issuer_mismatch', 'Issuer is not a fetchable Zuth origin');
  }
  if (!isRelaxedRuntime(env) && new URL(issuer).protocol !== 'https:') {
    throw new ZuthRouterError('config_invalid', 'Issuer must use HTTPS outside development and test');
  }
  assertIssuanceKey(env);
  const clientId = requireText(options.clientId, 'clientId');
  return {
    issuer,
    clientId,
    issueLoginTicket: (request) => issueLoginTicket({ ...options, issuer, clientId }, request),
  };
}

/**
 * Zuth's login-ticket rule. Public IPv4, plus carrier-grade NAT
 * `100.64.0.0/10`. IPv4-mapped IPv6 (`::ffff:203.0.113.10`) is unwrapped.
 * IPv6, loopback, link-local, and the other private ranges are rejected
 * the same way as a missing address.
 */
function normalizeEndUserIp(value: string | undefined): string | null {
  if (!value) return null;
  let ip = value.trim();
  if (ip.toLowerCase().startsWith('::ffff:')) {
    ip = ip.slice(7);
  }
  if (!isStrictIpv4(ip)) return null;
  const parts = ip.split('.').map((part) => Number(part));
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return null;
  if (a === 169 && b === 254) return null;
  if (a === 172 && b >= 16 && b <= 31) return null;
  if (a === 192 && b === 168) return null;
  if (a >= 224) return null;
  return ip;
}

function isStrictIpv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return false;
    return Number(part) <= 255;
  });
}
