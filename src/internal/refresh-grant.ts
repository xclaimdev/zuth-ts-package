import { decodeJwtPart } from './encoding';
import { timingSafeEqualString } from './timing';

/**
 * Refresh grant fields. `client_id` is the access token `aud`, never a caller-supplied router id.
 * The in-flight map is process-local. It is not logged.
 */

export class RefreshGrantError extends Error {
  readonly code = 'refresh_client' as const;

  constructor(message: string) {
    super(message);
    this.name = 'RefreshGrantError';
    Object.setPrototypeOf(this, RefreshGrantError.prototype);
  }
}

const inflight = new Map<string, Promise<unknown>>();

export function selectAudience(claims: Record<string, unknown>): string | null {
  const aud = claims.aud;
  if (typeof aud === 'string' && aud.length > 0) {
    return aud;
  }
  if (!Array.isArray(aud)) {
    return null;
  }
  const values = aud.filter((value): value is string => typeof value === 'string' && value.length > 0);
  if (values.length === 1) {
    return values[0];
  }
  if (values.length > 1 && typeof claims.azp === 'string') {
    const azp = claims.azp;
    if (values.some((value) => timingSafeEqualString(value, azp))) {
      return azp;
    }
  }
  return null;
}

export function audienceClientId(accessToken: string): string {
  const parts = accessToken.split('.');
  if (parts.length !== 3) {
    throw new RefreshGrantError('Refresh requires the access token aud');
  }
  let claims: Record<string, unknown>;
  try {
    claims = decodeJwtPart(parts[1]);
  } catch {
    throw new RefreshGrantError('Refresh requires the access token aud');
  }
  const audience = selectAudience(claims);
  if (!audience) {
    throw new RefreshGrantError('Refresh requires the access token aud');
  }
  return audience;
}

export function refreshGrantFields(
  refreshToken: string,
  accessToken: string,
): { grant_type: 'refresh_token'; refresh_token: string; client_id: string } {
  if (!refreshToken) {
    throw new RefreshGrantError('Refresh token is required');
  }
  return {
    grant_type: 'refresh_token',
    refresh_token: refreshToken,
    client_id: audienceClientId(accessToken),
  };
}

/** One refresh in flight per refresh token. A second caller waits for the first result. */
export function singleFlightRefresh<T>(refreshToken: string, run: () => Promise<T>): Promise<T> {
  const existing = inflight.get(refreshToken);
  if (existing) {
    return existing as Promise<T>;
  }
  const task = run().finally(() => {
    if (inflight.get(refreshToken) === task) {
      inflight.delete(refreshToken);
    }
  });
  inflight.set(refreshToken, task);
  return task;
}

/** Test helper. */
export function resetRefreshFlight(): void {
  inflight.clear();
}
