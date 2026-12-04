import { createPublicKey, verify as verifySignature, type KeyObject } from 'crypto';
import { ZuthVerifyError } from './errors';
import { canonicalIssuer } from '../internal/url';

export interface RsaJwk {
  kty: 'RSA';
  n: string;
  e: string;
  kid: string;
  alg?: string;
  use?: string;
}

interface CacheBucket {
  keys: Map<string, RsaJwk>;
  fetchedAt: number;
  /** Kids confirmed absent from a successful JWKS document. Value is an expiry in ms. */
  missedKids: Map<string, number>;
}

interface IssuerState {
  bucket?: CacheBucket;
  /** Last forced refetch for an unknown kid. One clock for every kid of this issuer. */
  lastForcedRefetchAt: number;
  staleAnnounced: boolean;
}

const issuers = new Map<string, IssuerState>();
const inflight = new Map<string, Promise<Map<string, RsaJwk>>>();

export function resetJwksCache(): void {
  issuers.clear();
  inflight.clear();
}

export function jwksUrlForIssuer(issuer: string): string {
  return `${canonicalIssuer(issuer)}/oauth/jwks`;
}

export interface JwksFetchOptions {
  fetch?: typeof fetch;
  timeoutMs?: number;
  jwksCacheTtlMs?: number;
  /** How long a previous good key set may be served after a fetch error. Default 1 hour. */
  jwksStaleIfErrorMs?: number;
  /** Minimum gap between forced refetches for unknown kids of one issuer. Default 30 seconds. */
  jwksRefetchCooldownMs?: number;
  now?: () => number;
}

const MAX_JWKS_BYTES = 65_536;
const DEFAULT_TTL_MS = 10 * 60 * 1000;
const DEFAULT_STALE_MS = 60 * 60 * 1000;
const DEFAULT_COOLDOWN_MS = 30_000;
const DEFAULT_TIMEOUT_MS = 8_000;
const MAX_CACHED_ISSUERS = 16;
const MAX_MISSED_KIDS = 64;

function publicKeyFromJwk(jwk: RsaJwk): KeyObject {
  return createPublicKey({
    key: { kty: 'RSA', n: jwk.n, e: jwk.e },
    format: 'jwk',
  });
}

export function verifyRs256(signingInput: string, signature: Buffer, jwk: RsaJwk): boolean {
  try {
    const key = publicKeyFromJwk(jwk);
    return verifySignature('RSA-SHA256', Buffer.from(signingInput), key, signature);
  } catch {
    return false;
  }
}

function readKeys(body: unknown): Map<string, RsaJwk> {
  const keys = new Map<string, RsaJwk>();
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return keys;
  }
  const list = (body as { keys?: unknown }).keys;
  if (!Array.isArray(list)) {
    return keys;
  }
  for (const item of list) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      continue;
    }
    const jwk = item as Record<string, unknown>;
    if (jwk.kty !== 'RSA' || typeof jwk.n !== 'string' || typeof jwk.e !== 'string') {
      continue;
    }
    if (typeof jwk.kid !== 'string' || jwk.kid.trim().length === 0) {
      continue;
    }
    if (typeof jwk.alg === 'string' && jwk.alg !== 'RS256') {
      continue;
    }
    if (typeof jwk.use === 'string' && jwk.use !== 'sig') {
      continue;
    }
    if (typeof jwk.d === 'string') {
      continue;
    }
    keys.set(jwk.kid, { kty: 'RSA', n: jwk.n, e: jwk.e, kid: jwk.kid });
  }
  return keys;
}

function stateFor(issuer: string): IssuerState {
  const existing = issuers.get(issuer);
  if (existing) {
    issuers.delete(issuer);
    issuers.set(issuer, existing);
    return existing;
  }
  const created: IssuerState = { lastForcedRefetchAt: 0, staleAnnounced: false };
  issuers.set(issuer, created);
  while (issuers.size > MAX_CACHED_ISSUERS) {
    const oldest = issuers.keys().next().value;
    if (oldest === undefined) {
      break;
    }
    issuers.delete(oldest);
  }
  return created;
}

function noteMiss(bucket: CacheBucket, kid: string, untilMs: number): void {
  if (!bucket.missedKids.has(kid) && bucket.missedKids.size >= MAX_MISSED_KIDS) {
    let oldestKey = '';
    let oldest = Number.POSITIVE_INFINITY;
    for (const [key, expiry] of bucket.missedKids) {
      if (expiry < oldest) {
        oldest = expiry;
        oldestKey = key;
      }
    }
    if (oldestKey) {
      bucket.missedKids.delete(oldestKey);
    }
  }
  bucket.missedKids.set(kid, untilMs);
}

function pruneMissed(bucket: CacheBucket | undefined, nowMs: number): void {
  if (!bucket) {
    return;
  }
  for (const [kid, expiry] of bucket.missedKids) {
    if (expiry <= nowMs) {
      bucket.missedKids.delete(kid);
    }
  }
}

async function readCappedBody(response: Response, signal: AbortSignal): Promise<string> {
  const declared = Number(response.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > MAX_JWKS_BYTES) {
    throw new ZuthVerifyError('jwks_unavailable', 'JWKS response is too large');
  }
  const reader = response.body?.getReader?.();
  if (!reader) {
    const text = await response.text();
    if (text.length > MAX_JWKS_BYTES) {
      throw new ZuthVerifyError('jwks_unavailable', 'JWKS response is too large');
    }
    return text;
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  let done = false;
  try {
    while (!done) {
      if (signal.aborted) {
        throw new ZuthVerifyError('jwks_unavailable', 'JWKS request failed');
      }
      const next = await reader.read();
      if (next.value) {
        total += next.value.byteLength;
        if (total > MAX_JWKS_BYTES) {
          await reader.cancel();
          throw new ZuthVerifyError('jwks_unavailable', 'JWKS response is too large');
        }
        chunks.push(next.value);
      }
      done = next.done;
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function fetchJwksOnce(issuer: string, options: JwksFetchOptions): Promise<Map<string, RsaJwk>> {
  const url = jwksUrlForIssuer(issuer);
  const fetchImpl = options.fetch ?? globalThis.fetch;
  if (!fetchImpl) {
    throw new ZuthVerifyError('jwks_unavailable', 'fetch is not available');
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs ?? DEFAULT_TIMEOUT_MS);
  try {
    const response = await fetchImpl(url, {
      method: 'GET',
      redirect: 'error',
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    });
    if (!response.ok) {
      throw new ZuthVerifyError('jwks_unavailable', `JWKS request failed (${response.status})`);
    }
    const text = await readCappedBody(response, controller.signal);
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new ZuthVerifyError('jwks_unavailable', 'JWKS response was not JSON');
    }
    const keys = readKeys(parsed);
    if (keys.size === 0) {
      throw new ZuthVerifyError('jwks_unavailable', 'JWKS contained no usable keys');
    }
    return keys;
  } catch (error) {
    if (error instanceof ZuthVerifyError) {
      throw error;
    }
    throw new ZuthVerifyError('jwks_unavailable', 'JWKS request failed');
  } finally {
    clearTimeout(timer);
  }
}

function loadKeys(issuer: string, options: JwksFetchOptions): Promise<Map<string, RsaJwk>> {
  const existing = inflight.get(issuer);
  if (existing) {
    return existing;
  }
  const task = fetchJwksOnce(issuer, options).finally(() => {
    if (inflight.get(issuer) === task) {
      inflight.delete(issuer);
    }
  });
  inflight.set(issuer, task);
  return task;
}

function serveStale(state: IssuerState, kid: string, issuer: string): RsaJwk | undefined {
  const key = state.bucket?.keys.get(kid);
  if (!key) {
    return undefined;
  }
  if (!state.staleAnnounced) {
    state.staleAnnounced = true;
    console.warn(`@zuth/auth: serving cached JWKS for ${issuer} after a fetch error`);
  }
  return key;
}

/**
 * Return the RSA key for `kid` from the pinned issuer's `/oauth/jwks`.
 * A warm cache that does not contain the kid is refetched once, subject to a
 * per-issuer cooldown. A failed or empty fetch keeps the last good key set
 * for up to an hour and never replaces it.
 */
export async function getVerificationKey(
  issuer: string,
  kid: string,
  options: JwksFetchOptions = {},
): Promise<RsaJwk> {
  const canonical = canonicalIssuer(issuer);
  const ttl = options.jwksCacheTtlMs ?? DEFAULT_TTL_MS;
  const staleMs = options.jwksStaleIfErrorMs ?? DEFAULT_STALE_MS;
  const cooldownMs = options.jwksRefetchCooldownMs ?? DEFAULT_COOLDOWN_MS;
  if (ttl < 0 || staleMs < 0 || cooldownMs < 0) {
    throw new ZuthVerifyError('config_invalid', 'JWKS cache timings must be >= 0');
  }
  const now = options.now?.() ?? Date.now();
  const state = stateFor(canonical);
  pruneMissed(state.bucket, now);

  const fresh = Boolean(state.bucket) && now - (state.bucket as CacheBucket).fetchedAt < ttl;
  if (fresh && state.bucket) {
    const cached = state.bucket.keys.get(kid);
    if (cached) {
      return cached;
    }
    const missedUntil = state.bucket.missedKids.get(kid);
    if (missedUntil !== undefined && missedUntil > now) {
      throw new ZuthVerifyError('unknown_kid', 'Signing key is not in the pinned JWKS');
    }
    if (now - state.lastForcedRefetchAt < cooldownMs) {
      throw new ZuthVerifyError('unknown_kid', 'Signing key is not in the pinned JWKS');
    }
    state.lastForcedRefetchAt = now;
  }

  try {
    const keys = await loadKeys(canonical, options);
    state.bucket = { keys, fetchedAt: now, missedKids: new Map() };
    state.staleAnnounced = false;
    const found = keys.get(kid);
    if (!found) {
      noteMiss(state.bucket, kid, now + Math.max(ttl, 1));
      throw new ZuthVerifyError('unknown_kid', 'Signing key is not in the pinned JWKS');
    }
    return found;
  } catch (error) {
    const withinStale =
      Boolean(state.bucket) && now - (state.bucket as CacheBucket).fetchedAt <= staleMs;
    if (withinStale) {
      const stale = serveStale(state, kid, canonical);
      if (stale) {
        return stale;
      }
    }
    if (error instanceof ZuthVerifyError) {
      throw error;
    }
    throw new ZuthVerifyError('jwks_unavailable', 'JWKS request failed');
  }
}
