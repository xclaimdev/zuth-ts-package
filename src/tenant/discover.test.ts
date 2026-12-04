import { discoverTenant, DiscoveryClient, ZuthTenantError } from './index';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('discoverTenant', () => {
  const discoverUrl = 'https://orbit.example/api/v1/public/auth/discover';

  test('posts an email and returns client id plus authorize hints', async () => {
    const seen: { url?: string; body?: unknown; method?: string } = {};
    const result = await discoverTenant(
      { email: 'ada@xejet.com' },
      {
        discoverUrl,
        fetch: (async (url, init) => {
          seen.url = String(url);
          seen.method = init?.method;
          seen.body = JSON.parse(String(init?.body));
          return jsonResponse({
            clientId: 'client-xejet',
            authorizeUrl: 'https://zuth.example/oauth/authorize',
            tokenUrl: 'https://zuth.example/oauth/token',
            issuer: 'https://zuth.example',
            methods: ['OTP', 'SSO'],
            matched: true,
          });
        }) as typeof fetch,
      },
    );

    expect(seen.url).toBe(discoverUrl);
    expect(seen.method).toBe('POST');
    expect(seen.body).toEqual({ email: 'ada@xejet.com' });
    expect(result).toEqual({
      clientId: 'client-xejet',
      matched: true,
      authorizeUrl: 'https://zuth.example/oauth/authorize',
      tokenUrl: 'https://zuth.example/oauth/token',
      issuer: 'https://zuth.example',
      methods: ['OTP', 'SSO'],
    });
  });

  test('posts a workspace slug or an invite token', async () => {
    const bodies: unknown[] = [];
    const fetchImpl = (async (_url, init) => {
      bodies.push(JSON.parse(String(init?.body)));
      return jsonResponse({ clientId: 'client-a', matched: true });
    }) as typeof fetch;

    await discoverTenant({ slug: 'xejet' }, { discoverUrl, fetch: fetchImpl });
    await discoverTenant({ inviteToken: 'invite-1' }, { discoverUrl, fetch: fetchImpl });
    expect(bodies).toEqual([{ slug: 'xejet' }, { inviteToken: 'invite-1' }]);
  });

  test('reads nested and snake_case hints', async () => {
    const result = await discoverTenant(
      { slug: 'xejet' },
      {
        discoverUrl,
        fetch: (async () =>
          jsonResponse({
            client_id: 'client-a',
            hints: { authorize_url: 'https://zuth.example/oauth/authorize', token_url: 'https://zuth.example/oauth/token' },
          })) as typeof fetch,
      },
    );
    expect(result.clientId).toBe('client-a');
    expect(result.authorizeUrl).toBe('https://zuth.example/oauth/authorize');
    expect(result.tokenUrl).toBe('https://zuth.example/oauth/token');
    expect(result.matched).toBe(true);
  });

  test('generic miss keeps the fallback client and drops tenant names', async () => {
    const result = await discoverTenant(
      { email: 'nobody@unknown.example' },
      {
        discoverUrl,
        fetch: (async () =>
          jsonResponse({
            clientId: 'shared-fallback',
            authorizeUrl: 'https://zuth.example/oauth/authorize',
            matched: false,
            organizationName: 'Xejet',
            tenantName: 'Secret Tenant',
            workspaceName: 'xejet',
          })) as typeof fetch,
      },
    );

    expect(result.matched).toBe(false);
    expect(result.clientId).toBe('shared-fallback');
    expect(result.authorizeUrl).toBe('https://zuth.example/oauth/authorize');
    expect(JSON.stringify(result)).not.toContain('Xejet');
    expect(JSON.stringify(result)).not.toContain('Secret');
    expect(Object.keys(result).sort()).toEqual(
      ['authorizeUrl', 'clientId', 'issuer', 'matched', 'methods', 'tokenUrl'].sort(),
    );
  });

  test('fallback true and the configured fallback client id are misses', async () => {
    const fallback = await discoverTenant(
      { email: 'a@b.co' },
      {
        discoverUrl,
        fetch: (async () => jsonResponse({ clientId: 'shared', fallback: true })) as typeof fetch,
      },
    );
    expect(fallback.matched).toBe(false);

    const byId = await discoverTenant(
      { email: 'a@b.co' },
      {
        discoverUrl,
        fallbackClientId: 'shared',
        fetch: (async () => jsonResponse({ clientId: 'shared', authorizeUrl: 'https://zuth.example/oauth/authorize' })) as typeof fetch,
      },
    );
    expect(byId.matched).toBe(false);

    const explicitHit = await discoverTenant(
      { email: 'a@b.co' },
      {
        discoverUrl,
        fallbackClientId: 'shared',
        fetch: (async () => jsonResponse({ clientId: 'shared', matched: true })) as typeof fetch,
      },
    );
    expect(explicitHit.matched).toBe(true);
  });

  test('rejects a non-success response and an incomplete body', async () => {
    await expect(
      discoverTenant(
        { email: 'a@b.co' },
        { discoverUrl, fetch: (async () => jsonResponse({ clientId: 'x' }, 404)) as typeof fetch },
      ),
    ).rejects.toMatchObject({ code: 'discovery_failed' });

    await expect(
      discoverTenant(
        { email: 'a@b.co' },
        { discoverUrl, fetch: (async () => jsonResponse({ matched: false })) as typeof fetch },
      ),
    ).rejects.toMatchObject({ code: 'discovery_failed' });
  });

  test('requires exactly one lookup and a safe discover URL', async () => {
    const fetchImpl = jest.fn() as unknown as typeof fetch;
    await expect(discoverTenant({}, { discoverUrl, fetch: fetchImpl })).rejects.toBeInstanceOf(ZuthTenantError);
    await expect(
      discoverTenant({ email: 'a@b.co', slug: 'xejet' }, { discoverUrl, fetch: fetchImpl }),
    ).rejects.toMatchObject({ code: 'discovery_invalid_input' });
    await expect(
      discoverTenant({ email: 'not-an-email' }, { discoverUrl, fetch: fetchImpl }),
    ).rejects.toMatchObject({ code: 'discovery_invalid_input' });
    await expect(
      discoverTenant({ email: 'a@b.co' }, { discoverUrl: 'http://evil.example/discover', fetch: fetchImpl }),
    ).rejects.toMatchObject({ code: 'invalid_url' });
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  test('DiscoveryClient uses the bound endpoint', async () => {
    const client = new DiscoveryClient({
      discoverUrl,
      fetch: (async () => jsonResponse({ clientId: 'client-a', matched: true })) as typeof fetch,
    });
    await expect(client.discover({ slug: 'acme' })).resolves.toMatchObject({ clientId: 'client-a', matched: true });
  });
});
