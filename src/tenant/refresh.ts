import { refreshGrantFields, singleFlightRefresh } from '../internal/refresh-grant';
import { assertFetchableUrl, assertSameIssuerOrigin, canonicalIssuer } from '../internal/url';
import { ZuthTenantError } from './errors';

export interface RefreshAccessTokenParams {
  refreshToken: string;
  /** Access token whose `aud` is sent as `client_id`. */
  accessToken: string;
  issuer: string;
  tokenUrl: string;
  fetch?: typeof fetch;
}

export interface RefreshedTokens {
  accessToken: string;
  tokenType: string;
  expiresIn?: number;
  refreshToken?: string;
  scope?: string;
  /** The `aud` sent as `client_id`. */
  audienceClientId: string;
}

/**
 * Public refresh. `client_id` is the access token `aud`.
 * One refresh runs at a time for a given refresh token in this process.
 * Redirects are errors. No client secret is sent.
 */
export async function refreshAccessToken(params: RefreshAccessTokenParams): Promise<RefreshedTokens> {
  let fields: ReturnType<typeof refreshGrantFields>;
  try {
    fields = refreshGrantFields(params.refreshToken, params.accessToken);
  } catch {
    throw new ZuthTenantError('token_exchange_failed', 'Refresh requires the access token aud');
  }

  let issuer: string;
  let tokenUrl: URL;
  try {
    issuer = canonicalIssuer(params.issuer);
    tokenUrl = assertFetchableUrl(params.tokenUrl, 'tokenUrl');
    assertSameIssuerOrigin(tokenUrl, issuer, 'tokenUrl');
  } catch (error) {
    throw new ZuthTenantError(
      'invalid_url',
      error instanceof Error ? error.message : 'URL is not allowed',
    );
  }

  const fetchImpl = params.fetch ?? globalThis.fetch;
  if (!fetchImpl) {
    throw new ZuthTenantError('token_exchange_failed', 'fetch is not available');
  }

  return singleFlightRefresh(params.refreshToken, async () => {
    const form = new URLSearchParams({
      grant_type: fields.grant_type,
      refresh_token: fields.refresh_token,
      client_id: fields.client_id,
    });
    let response: Response;
    try {
      response = await fetchImpl(tokenUrl.toString(), {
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
    if (response.redirected || (response.status >= 300 && response.status < 400)) {
      throw new ZuthTenantError('token_exchange_failed', 'Token request was redirected');
    }
    let payload: { access_token?: unknown; token_type?: unknown; expires_in?: unknown; refresh_token?: unknown; scope?: unknown };
    try {
      payload = (await response.json()) as typeof payload;
    } catch {
      throw new ZuthTenantError('token_exchange_failed', 'Token response was not JSON');
    }
    if (!response.ok || typeof payload.access_token !== 'string' || payload.access_token.length === 0) {
      throw new ZuthTenantError('token_exchange_failed', 'Token request failed');
    }
    return {
      accessToken: payload.access_token,
      tokenType: typeof payload.token_type === 'string' ? payload.token_type : 'Bearer',
      expiresIn: typeof payload.expires_in === 'number' ? payload.expires_in : undefined,
      refreshToken: typeof payload.refresh_token === 'string' ? payload.refresh_token : undefined,
      scope: typeof payload.scope === 'string' ? payload.scope : undefined,
      audienceClientId: fields.client_id,
    };
  });
}
