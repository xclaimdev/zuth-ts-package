import { createHash } from 'crypto';
import { handleCallback, memoryStorage, redirectToSignIn, startSignIn, ZuthTenantError } from './index';

const ISSUER = 'https://zuth.example';
const AUTHORIZE = `${ISSUER}/oauth/authorize`;
const TOKEN = `${ISSUER}/oauth/token`;
const REDIRECT = 'https://orbit.example/auth/callback';

function base64Url(value: string): string {
  return Buffer.from(value).toString('base64url');
}

function fakeIdToken(payload: Record<string, unknown>): string {
  const header = base64Url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const body = base64Url(JSON.stringify(payload));
  return `${header}.${body}.sig`;
}

function challengeFor(verifier: string): string {
  return createHash('sha256').update(verifier).digest('base64url');
}

describe('tenant browser flow', () => {
  test('stores S256 PKCE material bound to the tenant and client', async () => {
    const storage = memoryStorage();
    const started = await startSignIn({
      tenantKey: 'xejet',
      clientId: 'client-xejet',
      issuer: ISSUER,
      loginTicket: 'opaque-ticket',
      redirectUri: REDIRECT,
      authorizeUrl: AUTHORIZE,
      tokenUrl: TOKEN,
      storage,
      now: () => 1_700_000_000_000,
    });

    const url = new URL(started.url);
    expect(url.origin + url.pathname).toBe(AUTHORIZE);
    expect(url.searchParams.get('response_type')).toBe('code');
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
    expect(url.searchParams.get('state')).toBe(started.state);
    expect(url.searchParams.get('nonce')).toBe(started.nonce);
    expect(url.searchParams.get('client_id')).toBe('client-xejet');
    expect(url.searchParams.get('login_ticket')).toBe('opaque-ticket');
    expect(url.searchParams.get('login_hint')).toBeNull();
    expect(url.searchParams.get('client_secret')).toBeNull();

    const stored = JSON.parse(Object.values(storage.snapshot())[0]);
    expect(stored.tenantKey).toBe('xejet');
    expect(stored.clientId).toBe('client-xejet');
    expect(stored.state).toBe(started.state);
    expect(stored.nonce).toBe(started.nonce);
    expect(url.searchParams.get('code_challenge')).toBe(challengeFor(stored.codeVerifier));
    expect(stored.codeVerifier).not.toBe(url.searchParams.get('code_challenge'));
  });

  test('exchanges the code as a public client and checks nonce', async () => {
    const storage = memoryStorage();
    const started = await startSignIn({
      tenantKey: 'xejet',
      clientId: 'client-xejet',
      issuer: ISSUER,
      loginTicket: 'opaque-ticket',
      redirectUri: REDIRECT,
      authorizeUrl: AUTHORIZE,
      tokenUrl: TOKEN,
      storage,
    });
    let request: { url?: string; body?: string; headers?: Record<string, string> } = {};
    const tokens = await handleCallback({
      callbackUrl: `https://orbit.example/auth/callback?code=auth-code&state=${started.state}`,
      tenantKey: 'xejet',
      clientId: 'client-xejet',
      issuer: ISSUER,
      storage,
      fetch: (async (url, init) => {
        request = {
          url: String(url),
          body: String(init?.body),
          headers: init?.headers as Record<string, string>,
        };
        return new Response(
          JSON.stringify({
            access_token: 'access-1',
            token_type: 'Bearer',
            expires_in: 3600,
            refresh_token: 'refresh-1',
            id_token: fakeIdToken({ nonce: started.nonce, aud: 'client-xejet', iss: ISSUER }),
          }),
          { status: 200 },
        );
      }) as typeof fetch,
    });

    const form = new URLSearchParams(request.body);
    expect(request.url).toBe(TOKEN);
    expect(request.headers?.['Content-Type']).toBe('application/x-www-form-urlencoded');
    expect(form.get('grant_type')).toBe('authorization_code');
    expect(form.get('code')).toBe('auth-code');
    expect(form.get('client_id')).toBe('client-xejet');
    expect(form.get('redirect_uri')).toBe(REDIRECT);
    expect(form.get('code_verifier')).toBeTruthy();
    expect(form.has('client_secret')).toBe(false);
    expect(request.body).not.toContain('client_secret');
    expect(tokens).toMatchObject({
      accessToken: 'access-1',
      tokenType: 'Bearer',
      expiresIn: 3600,
      refreshToken: 'refresh-1',
      clientId: 'client-xejet',
      tenantKey: 'xejet',
      nonceVerified: true,
    });
    expect(storage.snapshot()).toEqual({});
  });

  test('rejects a state swap between tenants before any token request', async () => {
    const storage = memoryStorage();
    const tenantA = await startSignIn({
      tenantKey: 'xejet',
      clientId: 'client-xejet',
      issuer: ISSUER,
      loginTicket: 'opaque-ticket',
      redirectUri: REDIRECT,
      authorizeUrl: AUTHORIZE,
      tokenUrl: TOKEN,
      storage,
    });
    const tenantB = await startSignIn({
      tenantKey: 'acme',
      clientId: 'client-acme',
      issuer: ISSUER,
      loginTicket: 'opaque-ticket',
      redirectUri: REDIRECT,
      authorizeUrl: AUTHORIZE,
      tokenUrl: TOKEN,
      storage,
    });
    const fetchImpl = jest.fn() as unknown as typeof fetch;

    await expect(
      handleCallback({
        callbackUrl: `${REDIRECT}?code=code-a&state=${tenantA.state}`,
        tenantKey: 'acme',
        clientId: 'client-acme',
      issuer: ISSUER,
        storage,
        fetch: fetchImpl,
      }),
    ).rejects.toMatchObject({ code: 'tenant_mismatch' });

    await expect(
      handleCallback({
        callbackUrl: `${REDIRECT}?code=code-b&state=${tenantB.state}`,
        tenantKey: 'acme',
        clientId: 'client-xejet',
      issuer: ISSUER,
        storage,
        fetch: fetchImpl,
      }),
    ).rejects.toMatchObject({ code: 'tenant_mismatch' });

    expect(fetchImpl).not.toHaveBeenCalled();
    expect(Object.keys(storage.snapshot())).toHaveLength(2);
  });

  test('rejects a mismatched nonce and an id_token for another client', async () => {
    const storage = memoryStorage();
    const started = await startSignIn({
      tenantKey: 'xejet',
      clientId: 'client-xejet',
      issuer: ISSUER,
      loginTicket: 'opaque-ticket',
      redirectUri: REDIRECT,
      authorizeUrl: AUTHORIZE,
      tokenUrl: TOKEN,
      storage,
    });

    await expect(
      handleCallback({
        callbackUrl: `${REDIRECT}?code=code-1&state=${started.state}`,
        tenantKey: 'xejet',
        clientId: 'client-xejet',
      issuer: ISSUER,
        storage,
        fetch: (async () =>
          new Response(JSON.stringify({ access_token: 'access', id_token: fakeIdToken({ nonce: 'other-nonce', aud: 'client-xejet', iss: ISSUER }) }), {
            status: 200,
          })) as typeof fetch,
      }),
    ).rejects.toBeInstanceOf(ZuthTenantError);

    const again = await startSignIn({
      tenantKey: 'xejet',
      clientId: 'client-xejet',
      issuer: ISSUER,
      loginTicket: 'opaque-ticket',
      redirectUri: REDIRECT,
      authorizeUrl: AUTHORIZE,
      tokenUrl: TOKEN,
      storage,
    });
    await expect(
      handleCallback({
        callbackUrl: `${REDIRECT}?code=code-2&state=${again.state}`,
        tenantKey: 'xejet',
        clientId: 'client-xejet',
      issuer: ISSUER,
        storage,
        fetch: (async () =>
          new Response(
            JSON.stringify({
              access_token: fakeIdToken({ aud: 'client-xejet', iss: ISSUER }),
              id_token: fakeIdToken({ nonce: again.nonce, aud: 'client-acme', iss: ISSUER }),
            }),
            { status: 200 },
          )) as typeof fetch,
      }),
    ).rejects.toMatchObject({ code: 'tenant_mismatch' });
  });

  test('rejects an unknown state, a missing code, and an expired transaction', async () => {
    const storage = memoryStorage();
    const fetchImpl = jest.fn() as unknown as typeof fetch;
    await expect(
      handleCallback({
        callbackUrl: `${REDIRECT}?code=code&state=not-stored`,
        tenantKey: 'xejet',
        clientId: 'client-xejet',
      issuer: ISSUER,
        storage,
        fetch: fetchImpl,
      }),
    ).rejects.toMatchObject({ code: 'state_mismatch' });

    await expect(
      handleCallback({
        callbackUrl: `${REDIRECT}?error=access_denied&state=whatever`,
        tenantKey: 'xejet',
        clientId: 'client-xejet',
      issuer: ISSUER,
        storage,
        fetch: fetchImpl,
      }),
    ).rejects.toMatchObject({ code: 'oauth_error' });

    const started = await startSignIn({
      tenantKey: 'xejet',
      clientId: 'client-xejet',
      issuer: ISSUER,
      loginTicket: 'opaque-ticket',
      redirectUri: REDIRECT,
      authorizeUrl: AUTHORIZE,
      tokenUrl: TOKEN,
      storage,
      now: () => 1_000,
    });
    await expect(
      handleCallback({
        callbackUrl: `${REDIRECT}?code=code&state=${started.state}`,
        tenantKey: 'xejet',
        clientId: 'client-xejet',
      issuer: ISSUER,
        storage,
        fetch: fetchImpl,
        now: () => 1_000 + 10 * 60 * 1000 + 1,
      }),
    ).rejects.toMatchObject({ code: 'transaction_expired' });
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  test('redirectToSignIn assigns the authorize URL', async () => {
    const assigned: string[] = [];
    const previous = (global as { window?: unknown }).window;
    (global as { window?: unknown }).window = {
      location: { assign: (url: string) => assigned.push(url) },
    };
    try {
      await redirectToSignIn({
        tenantKey: 'xejet',
        clientId: 'client-xejet',
      issuer: ISSUER,
      loginTicket: 'opaque-ticket',
        redirectUri: REDIRECT,
        authorizeUrl: AUTHORIZE,
        tokenUrl: TOKEN,
        storage: memoryStorage(),
      });
    } finally {
      if (previous === undefined) {
        delete (global as { window?: unknown }).window;
      } else {
        (global as { window?: unknown }).window = previous;
      }
    }
    expect(assigned[0]).toContain('code_challenge_method=S256');
    expect(assigned[0].startsWith(AUTHORIZE)).toBe(true);
  });

  test('rejects an authorize or token URL on another origin', async () => {
    const storage = memoryStorage();
    await expect(
      startSignIn({
        tenantKey: 'xejet',
        clientId: 'client-xejet',
        issuer: ISSUER,
      loginTicket: 'opaque-ticket',
        redirectUri: REDIRECT,
        authorizeUrl: 'https://evil.example/oauth/authorize',
        tokenUrl: TOKEN,
        storage,
      }),
    ).rejects.toMatchObject({ code: 'invalid_url' });
    await expect(
      startSignIn({
        tenantKey: 'xejet',
        clientId: 'client-xejet',
        issuer: ISSUER,
      loginTicket: 'opaque-ticket',
        redirectUri: REDIRECT,
        authorizeUrl: AUTHORIZE,
        tokenUrl: 'https://service.zuthspace.com/oauth/token',
        storage,
      }),
    ).rejects.toMatchObject({ code: 'invalid_url' });
  });

  test('requires id_token iss and aud, and checks azp when aud is a list', async () => {
    const storage = memoryStorage();
    const started = await startSignIn({
      tenantKey: 'xejet',
      clientId: 'client-xejet',
      issuer: ISSUER,
      loginTicket: 'opaque-ticket',
      redirectUri: REDIRECT,
      authorizeUrl: AUTHORIZE,
      tokenUrl: TOKEN,
      storage,
    });
    const exchange = (idToken: string) =>
      handleCallback({
        callbackUrl: `${REDIRECT}?code=code&state=${started.state}`,
        tenantKey: 'xejet',
        clientId: 'client-xejet',
        issuer: ISSUER,
        storage,
        fetch: (async () =>
          new Response(JSON.stringify({ access_token: 'access', id_token: idToken }), { status: 200 })) as typeof fetch,
      });

    await expect(exchange(fakeIdToken({ nonce: started.nonce, aud: 'client-xejet' }))).rejects.toMatchObject({
      code: 'tenant_mismatch',
    });

    const again = await startSignIn({
      tenantKey: 'xejet',
      clientId: 'client-xejet',
      issuer: ISSUER,
      loginTicket: 'opaque-ticket',
      redirectUri: REDIRECT,
      authorizeUrl: AUTHORIZE,
      tokenUrl: TOKEN,
      storage,
    });
    await expect(
      handleCallback({
        callbackUrl: `${REDIRECT}?code=code&state=${again.state}&iss=https://evil.example`,
        tenantKey: 'xejet',
        clientId: 'client-xejet',
        issuer: ISSUER,
        storage,
        fetch: jest.fn() as unknown as typeof fetch,
      }),
    ).rejects.toMatchObject({ code: 'tenant_mismatch' });

    const third = await startSignIn({
      tenantKey: 'xejet',
      clientId: 'client-xejet',
      issuer: ISSUER,
      loginTicket: 'opaque-ticket',
      redirectUri: REDIRECT,
      authorizeUrl: AUTHORIZE,
      tokenUrl: TOKEN,
      storage,
    });
    await expect(
      handleCallback({
        callbackUrl: `${REDIRECT}?code=code&state=${third.state}`,
        tenantKey: 'xejet',
        clientId: 'client-xejet',
        issuer: ISSUER,
        storage,
        fetch: (async () =>
          new Response(
            JSON.stringify({
              access_token: 'access',
              id_token: fakeIdToken({
                nonce: third.nonce,
                iss: ISSUER,
                aud: ['client-xejet', 'client-other'],
              }),
            }),
            { status: 200 },
          )) as typeof fetch,
      }),
    ).rejects.toMatchObject({ code: 'tenant_mismatch' });

    const fourth = await startSignIn({
      tenantKey: 'xejet',
      clientId: 'client-xejet',
      issuer: ISSUER,
      loginTicket: 'opaque-ticket',
      redirectUri: REDIRECT,
      authorizeUrl: AUTHORIZE,
      tokenUrl: TOKEN,
      storage,
    });
    await expect(
      handleCallback({
        callbackUrl: `${REDIRECT}?code=code&state=${fourth.state}&iss=${ISSUER}`,
        tenantKey: 'xejet',
        clientId: 'client-xejet',
        issuer: ISSUER,
        storage,
        fetch: (async () =>
          new Response(
            JSON.stringify({
              access_token: 'access',
              id_token: fakeIdToken({
                nonce: fourth.nonce,
                iss: ISSUER,
                aud: ['client-xejet', 'client-other'],
                azp: 'client-xejet',
              }),
            }),
            { status: 200 },
          )) as typeof fetch,
      }),
    ).resolves.toMatchObject({ nonceVerified: true, clientId: 'client-xejet' });
  });
});
