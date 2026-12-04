import { discoverTenant, DiscoveryClient, memoryStorage, ZuthTenantError } from './index';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const TICKET = {
  loginTicket: 'ticket-opaque',
  startUrl: 'https://orbit.example/api/v1/public/auth/start',
};

describe('discoverTenant', () => {
  const discoverUrl = 'https://orbit.example/api/v1/public/auth/discover';

  test('posts an email and returns only a ticket and a same-origin start URL', async () => {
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
            ...TICKET,
            clientId: 'client-xejet',
            authorizeUrl: 'https://zuth.example/oauth/authorize',
            methods: ['OTP', 'SSO'],
            matched: true,
            organizationName: 'Xejet',
          });
        }) as typeof fetch,
      },
    );

    expect(seen.url).toBe(discoverUrl);
    expect(seen.method).toBe('POST');
    expect(seen.body).toEqual({ email: 'ada@xejet.com' });
    expect(result).toEqual(TICKET);
    expect(JSON.stringify(result)).not.toContain('client-xejet');
    expect(JSON.stringify(result)).not.toContain('Xejet');
    expect(JSON.stringify(result)).not.toContain('OTP');
  });

  test('posts a workspace slug or an invite token', async () => {
    const bodies: unknown[] = [];
    const fetchImpl = (async (_url, init) => {
      bodies.push(JSON.parse(String(init?.body)));
      return jsonResponse(TICKET);
    }) as typeof fetch;

    await discoverTenant({ slug: 'xejet' }, { discoverUrl, fetch: fetchImpl });
    await discoverTenant({ inviteToken: 'invite-1' }, { discoverUrl, fetch: fetchImpl });
    expect(bodies).toEqual([{ slug: 'xejet' }, { inviteToken: 'invite-1' }]);
  });

  test('a miss uses the same fields as a hit', async () => {
    const hit = await discoverTenant(
      { email: 'ada@xejet.com' },
      { discoverUrl, fetch: (async () => jsonResponse(TICKET)) as typeof fetch },
    );
    const miss = await discoverTenant(
      { email: 'nobody@unknown.example' },
      {
        discoverUrl,
        fetch: (async () =>
          jsonResponse({
            login_ticket: TICKET.loginTicket,
            start_url: TICKET.startUrl,
            clientId: 'shared-fallback',
            matched: false,
            fallback: true,
            tenantName: 'Secret Tenant',
          })) as typeof fetch,
      },
    );
    expect(Object.keys(hit).sort()).toEqual(['loginTicket', 'startUrl']);
    expect(miss).toEqual(hit);
    expect(JSON.stringify(miss)).not.toContain('Secret');
    expect(JSON.stringify(miss)).not.toContain('shared-fallback');
  });

  test('rejects a client-id body, a foreign start URL, and a non-success response', async () => {
    await expect(
      discoverTenant(
        { email: 'a@b.co' },
        { discoverUrl, fetch: (async () => jsonResponse({ clientId: 'client-xejet', matched: true })) as typeof fetch },
      ),
    ).rejects.toMatchObject({ code: 'discovery_failed' });

    await expect(
      discoverTenant(
        { email: 'a@b.co' },
        {
          discoverUrl,
          fetch: (async () =>
            jsonResponse({
              loginTicket: 'ticket',
              startUrl: 'https://evil.example/start',
            })) as typeof fetch,
        },
      ),
    ).rejects.toMatchObject({ code: 'invalid_url' });

    await expect(
      discoverTenant(
        { email: 'a@b.co' },
        { discoverUrl, fetch: (async () => jsonResponse(TICKET, 404)) as typeof fetch },
      ),
    ).rejects.toMatchObject({ code: 'discovery_failed' });
  });

  test('sends the PKCE challenge and keeps the client id out of the result', async () => {
    const storage = memoryStorage();
    let sent: Record<string, string> = {};
    const result = await discoverTenant(
      { email: 'ada@xejet.com' },
      {
        discoverUrl,
        signIn: {
          tenantKey: 'email',
          issuer: 'https://zuth.example',
          redirectUri: 'https://orbit.example/auth/callback',
          storage,
        },
        fetch: (async (_url, init) => {
          sent = JSON.parse(String(init?.body)) as Record<string, string>;
          return jsonResponse(TICKET);
        }) as typeof fetch,
      },
    );
    expect(sent.codeChallengeMethod).toBe('S256');
    expect(sent.codeChallenge).toBeTruthy();
    expect(sent.state).toBeTruthy();
    expect(sent).not.toHaveProperty('clientId');
    expect(result.loginTicket).toBe(TICKET.loginTicket);
    expect(new URL(result.startUrl).searchParams.get('state')).toBe(sent.state);
    expect(Object.keys(storage.snapshot())).toHaveLength(1);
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
      fetch: (async () => jsonResponse(TICKET)) as typeof fetch,
    });
    await expect(client.discover({ slug: 'acme' })).resolves.toEqual(TICKET);
  });
});
