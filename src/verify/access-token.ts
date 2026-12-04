import { Buffer } from 'buffer';
import { decodeJwtPart } from '../internal/encoding';
import { canonicalIssuer, UnsafeUrlError } from '../internal/url';
import { ZuthVerifyError } from './errors';
import { getVerificationKey, resetJwksCache, verifyRs256, type JwksFetchOptions } from './jwks';

export { resetJwksCache };

const MAX_TOKEN_CHARS = 32_768;
const DEFAULT_SKEW_SECONDS = 30;
const MAX_SKEW_SECONDS = 300;

export interface ZuthAccessTokenClaims {
  iss: string;
  aud: string | string[];
  exp: number;
  nbf?: number;
  iat?: number;
  sub?: string;
  organizationId: string;
  tenantId?: string;
  /** The audience value that matched the resolver. */
  clientId: string;
  raw: Record<string, unknown>;
}

/**
 * Claims the resolver may use to find the tenant. `aud` is the token value and
 * is not yet checked. Look the tenant up by `organizationId` and return that
 * tenant's client id.
 */
export interface AudienceContext {
  iss: string;
  aud: string | string[];
  organizationId: string;
  sub?: string;
  raw: Record<string, unknown>;
}

export type AudienceResolver = (
  claims: AudienceContext,
) => string | readonly string[] | Promise<string | readonly string[]>;

export interface VerifyAccessTokenConfig extends JwksFetchOptions {
  /** Pinned issuer. JWKS is always fetched from `${issuer}/oauth/jwks`, never from the token. */
  issuer: string;
  /**
   * Returns the tenant client id (or the current and previous ids during rotation)
   * that `aud` must equal.
   */
  resolveAudience: AudienceResolver;
  /** Seconds of skew applied to exp and nbf. Default 30. Maximum 300. */
  clockSkewSeconds?: number;
}

function asRecord(value: unknown, code: 'token_malformed'): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new ZuthVerifyError(code, 'Access token is malformed');
  }
  return value as Record<string, unknown>;
}

function readNonEmptyString(value: unknown): string | undefined {
  if (typeof value !== 'string') {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function organizationOf(payload: Record<string, unknown>): string {
  const organizationId = readNonEmptyString(payload.organizationId);
  const tenantId = readNonEmptyString(payload.tenantId);
  let nested: string | undefined;
  const organization = payload.organization;
  if (organization && typeof organization === 'object' && !Array.isArray(organization)) {
    nested = readNonEmptyString((organization as Record<string, unknown>).id);
  }
  const present = [organizationId, tenantId, nested].filter((value): value is string => Boolean(value));
  if (present.length === 0) {
    throw new ZuthVerifyError('organization_missing', 'Access token is missing organizationId');
  }
  const unique = new Set(present);
  if (unique.size > 1) {
    throw new ZuthVerifyError('organization_mismatch', 'Access token organization claims do not match');
  }
  return present[0];
}

function audList(aud: unknown): string[] {
  if (typeof aud === 'string' && aud.length > 0) {
    return [aud];
  }
  if (Array.isArray(aud) && aud.length > 0 && aud.every((item) => typeof item === 'string' && item.length > 0)) {
    return aud;
  }
  throw new ZuthVerifyError('audience_mismatch', 'Access token aud is missing');
}

function expectedAudiences(resolved: string | readonly string[]): string[] {
  const list = typeof resolved === 'string' ? [resolved] : [...resolved];
  if (list.length === 0 || list.some((item) => typeof item !== 'string' || item.trim().length === 0)) {
    throw new ZuthVerifyError('audience_mismatch', 'Audience resolver returned no client id');
  }
  return list;
}

function skewSeconds(value: number | undefined): number {
  const skew = value ?? DEFAULT_SKEW_SECONDS;
  if (!Number.isFinite(skew) || skew < 0 || skew > MAX_SKEW_SECONDS) {
    throw new ZuthVerifyError('config_invalid', 'clockSkewSeconds must be between 0 and 300');
  }
  return skew;
}

/**
 * Verify a Zuth access token.
 * RS256 only. The issuer is the configured value, and the key is taken from
 * that issuer's `/oauth/jwks` by `kid`. `aud` must be the client id returned
 * by `resolveAudience`. `organizationId` is required (`tenantId` or
 * `organization.id` satisfies it when they agree). `exp` and `nbf` are checked
 * with a small skew. HS256, `none`, and any JWKS URL taken from the token are rejected.
 */
export async function verifyAccessToken(
  token: string,
  config: VerifyAccessTokenConfig,
): Promise<ZuthAccessTokenClaims> {
  if (!config?.issuer || !config.resolveAudience) {
    throw new ZuthVerifyError('config_invalid', 'issuer and resolveAudience are required');
  }
  if (typeof token !== 'string' || token.length === 0 || token.length > MAX_TOKEN_CHARS) {
    throw new ZuthVerifyError('token_malformed', 'Access token is malformed');
  }

  let pinned: string;
  try {
    pinned = canonicalIssuer(config.issuer);
  } catch (error) {
    if (error instanceof UnsafeUrlError) {
      throw new ZuthVerifyError('issuer_invalid', error.message);
    }
    throw error;
  }

  const parts = token.split('.');
  if (parts.length !== 3 || parts[0].length === 0 || parts[1].length === 0) {
    throw new ZuthVerifyError('token_malformed', 'Access token is malformed');
  }

  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  try {
    header = asRecord(decodeJwtPart(parts[0]), 'token_malformed');
    payload = asRecord(decodeJwtPart(parts[1]), 'token_malformed');
  } catch (error) {
    if (error instanceof ZuthVerifyError) {
      throw error;
    }
    throw new ZuthVerifyError('token_malformed', 'Access token is malformed');
  }

  // Algorithm is fixed before the signature bytes are used.
  // Embedded jku, x5u, and jwk headers are ignored.
  if (header.alg !== 'RS256') {
    throw new ZuthVerifyError('algorithm_rejected', 'Only RS256 access tokens are accepted');
  }
  if (parts[2].length === 0) {
    throw new ZuthVerifyError('signature_invalid', 'Access token signature is invalid');
  }
  if (typeof header.kid !== 'string' || header.kid.trim().length === 0) {
    throw new ZuthVerifyError('kid_missing', 'Access token is missing kid');
  }

  const tokenIss = typeof payload.iss === 'string' ? payload.iss : '';
  let tokenIssuer = '';
  try {
    tokenIssuer = tokenIss ? canonicalIssuer(tokenIss) : '';
  } catch {
    tokenIssuer = '';
  }
  if (!tokenIssuer || tokenIssuer !== pinned) {
    throw new ZuthVerifyError('issuer_mismatch', 'Access token issuer is not the pinned issuer');
  }

  const signature = Buffer.from(parts[2], 'base64url');
  if (signature.length === 0) {
    throw new ZuthVerifyError('signature_invalid', 'Access token signature is invalid');
  }
  const jwk = await getVerificationKey(pinned, header.kid, config);
  const valid = verifyRs256(`${parts[0]}.${parts[1]}`, signature, jwk);
  if (!valid) {
    throw new ZuthVerifyError('signature_invalid', 'Access token signature is invalid');
  }

  const skew = skewSeconds(config.clockSkewSeconds);
  const nowSec = Math.floor((config.now?.() ?? Date.now()) / 1000);
  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
    throw new ZuthVerifyError('token_expired', 'Access token is missing exp');
  }
  if (payload.exp + skew < nowSec) {
    throw new ZuthVerifyError('token_expired', 'Access token has expired');
  }
  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf)) {
      throw new ZuthVerifyError('token_not_yet_valid', 'Access token nbf is invalid');
    }
    if (payload.nbf - skew > nowSec) {
      throw new ZuthVerifyError('token_not_yet_valid', 'Access token is not yet valid');
    }
  }

  const organizationId = organizationOf(payload);
  const aud = audList(payload.aud);
  const context: AudienceContext = {
    iss: tokenIssuer,
    aud: Array.isArray(payload.aud) ? aud : aud[0],
    organizationId,
    sub: readNonEmptyString(payload.sub),
    raw: payload,
  };
  const expected = expectedAudiences(await config.resolveAudience(context));
  const matched = aud.find((value) => expected.includes(value));
  if (!matched) {
    throw new ZuthVerifyError('audience_mismatch', 'Access token aud is not the tenant client id');
  }

  return {
    iss: tokenIssuer,
    aud: context.aud,
    exp: payload.exp,
    nbf: typeof payload.nbf === 'number' ? payload.nbf : undefined,
    iat: typeof payload.iat === 'number' ? payload.iat : undefined,
    sub: context.sub,
    organizationId,
    tenantId: readNonEmptyString(payload.tenantId),
    clientId: matched,
    raw: payload,
  };
}
