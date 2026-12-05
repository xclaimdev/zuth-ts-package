import { audienceClientId, refreshGrantFields, resetRefreshFlight } from '../internal/refresh-grant';
import { refreshAccessToken } from './refresh';

function jwt(payload: Record<string, unknown>): string {
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
  return `${encode({ alg: 'RS256', typ: 'JWT' })}.${encode(payload)}.sig`;
}

describe('refresh client_id', () => {
  beforeEach(() => resetRefreshFlight());

  test('sends client_id equal to the access token aud', () => {
    const access = jwt({ aud: 'tenant-client', iss: 'https://zuth.example' });
    expect(audienceClientId(access)).toBe('tenant-client');
    expect(refreshGrantFields('refresh-1', access)).toEqual({
      grant_type: 'refresh_token',
      refresh_token: 'refresh-1',
      client_id: 'tenant-client',
    });
    expect(audienceClientId(jwt({ aud: ['tenant-client'], azp: 'ignored' }))).toBe('tenant-client');
    expect(audienceClientId(jwt({ aud: ['tenant-client', 'other'], azp: 'other' }))).toBe('other');
    expect(() => audienceClientId(jwt({ aud: ['tenant-client', 'other'] }))).toThrow(/aud/);
    expect(() => audienceClientId('not-a-jwt')).toThrow(/aud/);
    expect(() => refreshGrantFields('refresh-1', jwt({ aud: 'router-orbit' }))).not.toThrow();
    expect(refreshGrantFields('refresh-1', jwt({ aud: 'tenant-client' })).client_id).not.toBe('router-orbit');
  });

  test('posts that aud and single-flights the refresh token', async () => {
    const access = jwt({ aud: 'tenant-client' });
    let calls = 0;
    let release: () => void = () => undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const fetchImpl = (async (_url: string | URL, init?: RequestInit) => {
      calls += 1;
      await gate;
      const body = new URLSearchParams(String(init?.body));
      expect(body.get('client_id')).toBe('tenant-client');
      expect(body.get('grant_type')).toBe('refresh_token');
      expect(body.has('client_secret')).toBe(false);
      expect(init?.redirect).toBe('error');
      return new Response(
        JSON.stringify({ access_token: jwt({ aud: 'tenant-client' }), refresh_token: 'refresh-2', expires_in: 300 }),
        { status: 200 },
      );
    }) as typeof fetch;

    const params = {
      refreshToken: 'refresh-1',
      accessToken: access,
      issuer: 'https://zuth.example',
      tokenUrl: 'https://zuth.example/oauth/token',
      fetch: fetchImpl,
    };
    const first = refreshAccessToken(params);
    const second = refreshAccessToken(params);
    release();
    const [a, b] = await Promise.all([first, second]);
    expect(calls).toBe(1);
    expect(a.refreshToken).toBe('refresh-2');
    expect(b.audienceClientId).toBe('tenant-client');
    expect(a).toEqual(b);
  });

  test('does not send the issuance key and rejects another origin', async () => {
    const fetchImpl = jest.fn() as unknown as typeof fetch;
    await expect(
      refreshAccessToken({
        refreshToken: 'refresh-1',
        accessToken: jwt({ aud: 'tenant-client' }),
        issuer: 'https://zuth.example',
        tokenUrl: 'https://evil.example/oauth/token',
        fetch: fetchImpl,
      }),
    ).rejects.toMatchObject({ code: 'invalid_url' });
    expect(fetchImpl).not.toHaveBeenCalled();
  });
});
