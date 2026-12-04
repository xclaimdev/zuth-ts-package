import { decodeJwtPart, randomUrlSafeString } from '../internal/encoding';
import { timingSafeEqualString } from '../internal/timing';
import { assertFetchableUrl, assertRedirectUri } from '../internal/url';
import { ZuthTenantError } from './errors';
import { createPkcePair } from './pkce';
import { resolveStorage, TenantAuthStorage } from './storage';

const STORAGE_PREFIX = 'zuth.tenant.tx.v1.';
const DEFAULT_SCOPE = 'openid profile email';
const DEFAULT_MAX_AGE_MS = 10 * 60 * 1000;
const MAX_TOKEN_CHARS = 32_768;

export interface StartSignInParams {
  /** Value the callback will require. Use the workspace slug, or the clientId from discovery. */
  tenantKey: string;
  clientId: string;
  redirectUri: string;
  authorizeUrl: string;
  /** Token endpoint used later by handleCallback. Stored with the transaction; not a secret. */
  tokenUrl: string;
  scope?: string;
  loginHint?: string;
  storage?: TenantAuthStorage;
  now?: () => number;
}

export interface StartSignInResult {
  url: string;
  state: string;
  nonce: string;
}

export interface HandleCallbackParams {
  callbackUrl: string;
  /** Must be the tenant this page started, not a value taken from the callback state. */
  tenantKey: string;
  clientId: string;
  storage?: TenantAuthStorage;
  fetch?: typeof fetch;
  /**
   * When true (default), the token response must include an id_token whose nonce
   * matches the value stored for this tenant. Set false only for a token endpoint
   * that does not return an id_token.
   */
  requireNonce?: boolean;
  now?: () => number;
  maxAgeMs?: number;
}

export interface TenantTokenSet {
  accessToken: string;
  tokenType: string;
  expiresIn?: number;
  refreshToken?: string;
  idToken?: string;
  scope?: string;
  clientId: string;
  tenantKey: string;
  nonceVerified: boolean;
}

interface SignInTransaction {
  state: string;
  nonce: string;
  codeVerifier: string;
  clientId: string;
  tenantKey: string;
  redirectUri: string;
  tokenUrl: string;
  createdAt: number;
}

function requireIdentifier(value: string, label: string): string {
  const trimmed = value?.trim();
  if (!trimmed) {
    throw new ZuthTenantError('discovery_invalid_input', `${label} is required`);
  }
  return trimmed;
}

function storageKey(state: string): string {
  return `${STORAGE_PREFIX}${state}`;
}

function urlError(error: unknown): ZuthTenantError {
  return new ZuthTenantError(
    'invalid_url',
    error instanceof Error ? error.message : 'URL is not allowed',
  );
}

/**
 * Start a public PKCE (S256) authorization against one tenant client.
 * state, nonce, and the code verifier are stored bound to tenantKey and clientId.
 * No client secret is accepted or sent.
 */
export async function startSignIn(params: StartSignInParams): Promise<StartSignInResult> {
  const tenantKey = requireIdentifier(params.tenantKey, 'tenantKey');
  const clientId = requireIdentifier(params.clientId, 'clientId');
  let redirectUri: string;
  let authorizeUrl: URL;
  let tokenUrl: URL;
  try {
    redirectUri = assertRedirectUri(params.redirectUri);
    authorizeUrl = assertFetchableUrl(params.authorizeUrl, 'authorizeUrl');
    tokenUrl = assertFetchableUrl(params.tokenUrl, 'tokenUrl');
  } catch (error) {
    throw urlError(error);
  }

  const storage = resolveStorage(params.storage);
  const { verifier, challenge, method } = await createPkcePair();
  const state = randomUrlSafeString(32);
  const nonce = randomUrlSafeString(32);
  const createdAt = params.now?.() ?? Date.now();

  const transaction: SignInTransaction = {
    state,
    nonce,
    codeVerifier: verifier,
    clientId,
    tenantKey,
    redirectUri,
    tokenUrl: tokenUrl.toString(),
    createdAt,
  };
  await storage.set(storageKey(state), JSON.stringify(transaction));

  authorizeUrl.searchParams.set('client_id', clientId);
  authorizeUrl.searchParams.set('redirect_uri', redirectUri);
  authorizeUrl.searchParams.set('response_type', 'code');
  authorizeUrl.searchParams.set('scope', params.scope?.trim() || DEFAULT_SCOPE);
  authorizeUrl.searchParams.set('state', state);
  authorizeUrl.searchParams.set('nonce', nonce);
  authorizeUrl.searchParams.set('code_challenge', challenge);
  authorizeUrl.searchParams.set('code_challenge_method', method);
  if (params.loginHint?.trim()) {
    authorizeUrl.searchParams.set('login_hint', params.loginHint.trim());
  }

  return { url: authorizeUrl.toString(), state, nonce };
}

/** Browser helper. Stores the transaction, then navigates to the authorize URL. */
export async function redirectToSignIn(params: StartSignInParams): Promise<void> {
  const nav = (globalThis as { window?: { location?: { assign?: (url: string) => void } } }).window;
  if (!nav?.location?.assign) {
    throw new ZuthTenantError('storage_unavailable', 'redirectToSignIn can only be used in a browser');
  }
  const { url } = await startSignIn(params);
  nav.location.assign(url);
}

function readTransaction(raw: string | null): SignInTransaction | null {
  if (!raw) {
    return null;
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return null;
    }
    const record = parsed as Partial<SignInTransaction>;
    if (
      typeof record.state !== 'string' ||
      typeof record.nonce !== 'string' ||
      typeof record.codeVerifier !== 'string' ||
      typeof record.clientId !== 'string' ||
      typeof record.tenantKey !== 'string' ||
      typeof record.redirectUri !== 'string' ||
      typeof record.tokenUrl !== 'string' ||
      typeof record.createdAt !== 'number'
    ) {
      return null;
    }
    return record as SignInTransaction;
  } catch {
    return null;
  }
}

function audienceIncludes(aud: unknown, clientId: string): boolean {
  if (typeof aud === 'string') {
    return timingSafeEqualString(aud, clientId);
  }
  if (Array.isArray(aud)) {
    return aud.some((value) => typeof value === 'string' && timingSafeEqualString(value, clientId));
  }
  return false;
}

interface TokenEndpointBody {
  access_token?: unknown;
  token_type?: unknown;
  expires_in?: unknown;
  refresh_token?: unknown;
  id_token?: unknown;
  scope?: unknown;
  error?: unknown;
}

/**
 * Complete the authorization-code callback.
 * Rejects a missing or unknown state, a transaction stored for a different
 * tenant or clientId, an expired transaction, and an id_token nonce that does
 * not match. The code is exchanged as a public client: the request has no secret.
 */
export async function handleCallback(params: HandleCallbackParams): Promise<TenantTokenSet> {
  const expectedTenant = requireIdentifier(params.tenantKey, 'tenantKey');
  const expectedClient = requireIdentifier(params.clientId, 'clientId');
  const storage = resolveStorage(params.storage);

  let callback: URL;
  try {
    callback = new URL(params.callbackUrl);
  } catch {
    throw new ZuthTenantError('oauth_error', 'Callback URL is not valid');
  }

  const oauthError = callback.searchParams.get('error');
  if (oauthError) {
    throw new ZuthTenantError('oauth_error', `OAuth error: ${oauthError}`);
  }

  const state = callback.searchParams.get('state');
  const code = callback.searchParams.get('code');
  if (!state) {
    throw new ZuthTenantError('state_mismatch', 'OAuth state is missing');
  }

  const storedRaw = await storage.get(storageKey(state));
  const transaction = readTransaction(storedRaw);
  if (!transaction || !timingSafeEqualString(transaction.state, state)) {
    throw new ZuthTenantError('state_mismatch', 'OAuth state does not match a stored sign-in');
  }

  // Another tenant's state must not be exchanged and must not be deleted.
  if (
    !timingSafeEqualString(transaction.tenantKey, expectedTenant) ||
    !timingSafeEqualString(transaction.clientId, expectedClient)
  ) {
    throw new ZuthTenantError(
      'tenant_mismatch',
      'OAuth state was issued for a different tenant or client',
    );
  }

  const now = params.now?.() ?? Date.now();
  const maxAge = params.maxAgeMs ?? DEFAULT_MAX_AGE_MS;
  if (now - transaction.createdAt > maxAge) {
    await storage.remove(storageKey(state));
    throw new ZuthTenantError('transaction_expired', 'Sign-in transaction has expired');
  }

  if (!code) {
    throw new ZuthTenantError('oauth_error', 'Authorization code is missing');
  }

  await storage.remove(storageKey(state));

  const fetchImpl = params.fetch ?? globalThis.fetch;
  if (!fetchImpl) {
    throw new ZuthTenantError('token_exchange_failed', 'fetch is not available');
  }

  const form = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: transaction.redirectUri,
    client_id: transaction.clientId,
    code_verifier: transaction.codeVerifier,
  });
  if (form.has('client_secret')) {
    throw new ZuthTenantError('public_client_only', 'Public clients must not send a client secret');
  }

  let response: Response;
  try {
    response = await fetchImpl(transaction.tokenUrl, {
      method: 'POST',
      redirect: 'error',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: form.toString(),
    });
  } catch {
    throw new ZuthTenantError('token_exchange_failed', 'Token request failed');
  }

  let payload: TokenEndpointBody;
  try {
    payload = (await response.json()) as TokenEndpointBody;
  } catch {
    throw new ZuthTenantError('token_exchange_failed', 'Token response was not JSON');
  }

  if (!response.ok) {
    const reason = typeof payload.error === 'string' ? payload.error : `status ${response.status}`;
    throw new ZuthTenantError('token_exchange_failed', `Token request failed (${reason})`);
  }

  if (typeof payload.access_token !== 'string' || payload.access_token.length === 0) {
    throw new ZuthTenantError('token_exchange_failed', 'Token response did not include an access token');
  }
  if (payload.access_token.length > MAX_TOKEN_CHARS) {
    throw new ZuthTenantError('token_exchange_failed', 'Access token is too large');
  }

  const requireNonce = params.requireNonce !== false;
  let nonceVerified = false;
  if (typeof payload.id_token === 'string' && payload.id_token.length > 0) {
    if (payload.id_token.length > MAX_TOKEN_CHARS) {
      throw new ZuthTenantError('nonce_mismatch', 'id_token is too large');
    }
    let claims: Record<string, unknown>;
    try {
      const parts = payload.id_token.split('.');
      if (parts.length !== 3) {
        throw new Error('malformed');
      }
      claims = decodeJwtPart(parts[1]);
    } catch {
      throw new ZuthTenantError('nonce_mismatch', 'id_token could not be read');
    }
    if (typeof claims.nonce !== 'string' || !timingSafeEqualString(claims.nonce, transaction.nonce)) {
      throw new ZuthTenantError('nonce_mismatch', 'id_token nonce does not match this sign-in');
    }
    if (claims.aud !== undefined && !audienceIncludes(claims.aud, transaction.clientId)) {
      throw new ZuthTenantError('tenant_mismatch', 'id_token aud does not match the tenant client');
    }
    nonceVerified = true;
  } else if (requireNonce) {
    throw new ZuthTenantError('nonce_mismatch', 'id_token is required to check nonce');
  }

  return {
    accessToken: payload.access_token,
    tokenType: typeof payload.token_type === 'string' ? payload.token_type : 'Bearer',
    expiresIn: typeof payload.expires_in === 'number' ? payload.expires_in : undefined,
    refreshToken: typeof payload.refresh_token === 'string' ? payload.refresh_token : undefined,
    idToken: typeof payload.id_token === 'string' ? payload.id_token : undefined,
    scope: typeof payload.scope === 'string' ? payload.scope : undefined,
    clientId: transaction.clientId,
    tenantKey: transaction.tenantKey,
    nonceVerified,
  };
}
