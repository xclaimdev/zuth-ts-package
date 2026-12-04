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
  /** Kids confirmed missing after the single refetch. Cleared when the cache expires. */
  missedKids: Set<string>;
}

const buckets = new Map<string, CacheBucket>();

export function resetJwksCache(): void {
  buckets.clear();
}

export function jwksUrlForIssuer(issuer: string): string {
  return `${canonicalIssuer(issuer)}/oauth/jwks`;
}

export interface JwksFetchOptions {
  fetch?: typeof fetch;
  timeoutMs?: number;
  jwksCacheTtlMs?: number;
  now?: () => number;
}

const MAX_JWKS_CHARS = 65_536;
const DEFAULT_TTL_MS = 10 * 60 * 1000;
const DEFAULT_TIMEOUT_MS = 8_000;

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
    // Never import private material if a JWKS is misconfigured.
    if (typeof jwk.d === 'string') {
      continue;
    }
    keys.set(jwk.kid, { kty: 'RSA', n: jwk.n, e: jwk.e, kid: jwk.kid });
  }
  return keys;
}

async function fetchJwks(issuer: string, options: JwksFetchOptions, fetchedAt: number): Promise<CacheBucket> {
  const url = jwksUrlForIssuer(issuer);
  const fetchImpl = options.fetch ?? globalThis.fetch;
  if (!fetchImpl) {
    throw new ZuthVerifyError('jwks_unavailable', 'fetch is not available');
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs ?? DEFAULT_TIMEOUT_MS);
  let response: Response;
  try {
    response = await fetchImpl(url, {
      method: 'GET',
      redirect: 'error',
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    });
  } catch {
    throw new ZuthVerifyError('jwks_unavailable', 'JWKS request failed');
  } finally {
    clearTimeout(timer);
  }
  if (!response.ok) {
    throw new ZuthVerifyError('jwks_unavailable', `JWKS request failed (${response.status})`);
  }
  const text = await response.text();
  if (text.length > MAX_JWKS_CHARS) {
    throw new ZuthVerifyError('jwks_unavailable', 'JWKS response is too large');
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new ZuthVerifyError('jwks_unavailable', 'JWKS response was not JSON');
  }
  return { keys: readKeys(parsed), fetchedAt, missedKids: new Set() };
}

/**
 * Return the RSA key for `kid` from the pinned issuer's `/oauth/jwks`.
 * A warm cache that does not contain the kid is refetched once. A kid that is
 * still missing is remembered until the cache TTL so it is not fetched again.
 */
export async function getVerificationKey(
  issuer: string,
  kid: string,
  options: JwksFetchOptions = {},
): Promise<RsaJwk> {
  const canonical = canonicalIssuer(issuer);
  const ttl = options.jwksCacheTtlMs ?? DEFAULT_TTL_MS;
  if (ttl < 0) {
    throw new ZuthVerifyError('config_invalid', 'jwksCacheTtlMs must be >= 0');
  }
  const now = options.now?.() ?? Date.now();
  let bucket = buckets.get(canonical);
  const fresh = Boolean(bucket) && now - (bucket as CacheBucket).fetchedAt < ttl;
  if (!bucket || !fresh) {
    bucket = await fetchJwks(canonical, options, now);
    buckets.set(canonical, bucket);
  }

  const cached = bucket.keys.get(kid);
  if (cached) {
    return cached;
  }
  if (bucket.missedKids.has(kid)) {
    throw new ZuthVerifyError('unknown_kid', 'Signing key is not in the pinned JWKS');
  }

  // One refetch when the cached set does not contain this kid (rotation, or a cold miss).
  const refetched = await fetchJwks(canonical, options, options.now?.() ?? Date.now());
  refetched.missedKids = new Set(bucket.missedKids);
  buckets.set(canonical, refetched);
  const found = refetched.keys.get(kid);
  if (found) {
    refetched.missedKids.delete(kid);
    return found;
  }
  refetched.missedKids.add(kid);
  throw new ZuthVerifyError('unknown_kid', 'Signing key is not in the pinned JWKS');
}
