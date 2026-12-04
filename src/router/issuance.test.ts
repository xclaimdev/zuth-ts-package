import {
  assertIssuanceKey,
  createRouterClient,
  isRelaxedRuntime,
  issuanceKeyHeader,
  issueLoginTicket,
  readIssuanceKey,
  ZuthRouterError,
} from './index';

const ISSUER = 'https://zuth.example';
const KEY = 'k'.repeat(32);
const SECRET_MARKER = 'super-secret-issuance-key-value-32b';

function ticketRequest() {
  return {
    redirectUri: 'https://orbit.example/auth/callback',
    loginHint: 'ada@xejet.com',
    codeChallenge: 'a'.repeat(43),
    endUserIp: '203.0.113.10',
    state: 'state-1',
    nonce: 'nonce-1',
  };
}

describe('issuance key', () => {
  test('refuses boot outside development and test when the key is missing or short', () => {
    expect(() => assertIssuanceKey({ ZUTH_ENV: 'production' })).toThrow(ZuthRouterError);
    expect(() => assertIssuanceKey({ ZUTH_ENV: 'production', NODE_ENV: 'development' })).toThrow(
      ZuthRouterError,
    );
    expect(() => assertIssuanceKey({})).toThrow(/ZUTH_ISSUANCE_KEY is required/);
    try {
      readIssuanceKey({ ZUTH_ISSUANCE_KEY: 'short-key', ZUTH_ENV: 'production' });
      throw new Error('expected short key to fail');
    } catch (error) {
      expect(error).toBeInstanceOf(ZuthRouterError);
      expect((error as Error).message).toBe('ZUTH_ISSUANCE_KEY must be at least 32 bytes');
      expect((error as Error).message).not.toContain('short-key');
    }
  });

  test('treats runtime as relaxed only when ZUTH_ENV is development or test', () => {
    expect(isRelaxedRuntime({ ZUTH_ENV: 'development', NODE_ENV: 'production' })).toBe(true);
    expect(isRelaxedRuntime({ ZUTH_ENV: ' test ' })).toBe(true);
    expect(isRelaxedRuntime({ NODE_ENV: 'development' })).toBe(false);
    expect(isRelaxedRuntime({ NODE_ENV: 'test' })).toBe(false);
    expect(isRelaxedRuntime({ ZUTH_ENV: 'production', NODE_ENV: 'development' })).toBe(false);
    expect(isRelaxedRuntime({})).toBe(false);
    expect(() => assertIssuanceKey({ NODE_ENV: 'development' })).toThrow(/ZUTH_ISSUANCE_KEY is required/);
    expect(() => assertIssuanceKey({ NODE_ENV: 'test' })).toThrow(/ZUTH_ISSUANCE_KEY is required/);
    expect(() => assertIssuanceKey({ ZUTH_ENV: 'development', NODE_ENV: 'production' })).not.toThrow();
    expect(() => assertIssuanceKey({ ZUTH_ENV: 'test', NODE_ENV: 'production' })).not.toThrow();
    expect(() => assertIssuanceKey({ ZUTH_ENV: 'test', ZUTH_ISSUANCE_KEY: 'too-short' })).toThrow(
      /at least 32 bytes/,
    );
    expect(readIssuanceKey({ ZUTH_ISSUANCE_KEY: `  ${KEY}  ` })).toBe(KEY);
  });

  test('does not put the key in an error when the request URL is another origin', () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    const log = jest.spyOn(console, 'log').mockImplementation(() => undefined);
    const error = jest.spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      issuanceKeyHeader('https://evil.example/oauth/login-ticket', ISSUER, SECRET_MARKER);
      throw new Error('expected mismatch');
    } catch (caught) {
      expect(caught).toBeInstanceOf(ZuthRouterError);
      expect((caught as Error).message).not.toContain(SECRET_MARKER);
      expect(String(caught)).not.toContain(SECRET_MARKER);
    }
    expect(warn).not.toHaveBeenCalled();
    expect(log).not.toHaveBeenCalled();
    expect(error).not.toHaveBeenCalled();
    warn.mockRestore();
    log.mockRestore();
    error.mockRestore();
  });
});

describe('issueLoginTicket', () => {
  test('sends the issuance key only to the issuer and refuses redirects', async () => {
    const calls: Array<{ url: string; redirect?: RequestRedirect; header?: string; body?: string }> = [];
    const fetchImpl = (async (url: string | URL, init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      calls.push({
        url: String(url),
        redirect: init?.redirect,
        header: headers.get('X-Zuth-Issuance-Key') ?? undefined,
        body: String(init?.body),
      });
      return new Response(JSON.stringify({ ticket: 'ticket-1' }), { status: 200 });
    }) as typeof fetch;

    const result = await issueLoginTicket(
      { issuer: ISSUER, clientId: 'router-orbit', env: { ZUTH_ISSUANCE_KEY: KEY }, fetch: fetchImpl },
      ticketRequest(),
    );

    expect(result).toEqual({ ticket: 'ticket-1' });
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe(`${ISSUER}/oauth/login-ticket`);
    expect(calls[0].redirect).toBe('error');
    expect(calls[0].header).toBe(KEY);
    const body = JSON.parse(calls[0].body ?? '{}');
    expect(body.client_id).toBe('router-orbit');
    expect(body.end_user_ip).toBe('203.0.113.10');
    expect(body.code_challenge_method).toBe('S256');
    expect(JSON.stringify(calls)).not.toMatch(/console/);
  });

  test('does not follow a redirect and does not echo the key', async () => {
    const fetchImpl = jest.fn(async () => new Response(null, { status: 302, headers: { Location: 'https://evil.example/steal' } }));
    await expect(
      issueLoginTicket(
        {
          issuer: ISSUER,
          clientId: 'router-orbit',
          env: { ZUTH_ISSUANCE_KEY: SECRET_MARKER },
          fetch: fetchImpl as unknown as typeof fetch,
        },
        ticketRequest(),
      ),
    ).rejects.toMatchObject({ code: 'login_ticket_failed' });
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    try {
      await issueLoginTicket(
        {
          issuer: ISSUER,
          clientId: 'router-orbit',
          env: { ZUTH_ISSUANCE_KEY: SECRET_MARKER },
          fetch: fetchImpl as unknown as typeof fetch,
        },
        ticketRequest(),
      );
    } catch (error) {
      expect((error as Error).message).not.toContain(SECRET_MARKER);
      expect((error as Error).message).not.toContain('evil.example');
    }
  });

  test('createRouterClient fails closed at boot in production', () => {
    expect(() =>
      createRouterClient({
        issuer: ISSUER,
        clientId: 'router-orbit',
        env: { ZUTH_ENV: 'production' },
      }),
    ).toThrow(/ZUTH_ISSUANCE_KEY is required/);
    const client = createRouterClient({
      issuer: ISSUER,
      clientId: 'router-orbit',
      env: { ZUTH_ENV: 'test', ZUTH_ISSUANCE_KEY: KEY },
    });
    expect(client.issuer).toBe(ISSUER);
    expect(client.clientId).toBe('router-orbit');
  });

  test('createRouterClient refuses a non-https issuer outside development and test', () => {
    const httpIssuer = 'http://127.0.0.1:3000';
    expect(() =>
      createRouterClient({
        issuer: httpIssuer,
        clientId: 'router-orbit',
        env: { ZUTH_ENV: 'production', ZUTH_ISSUANCE_KEY: KEY, NODE_ENV: 'development' },
      }),
    ).toThrow(/Issuer must use HTTPS outside development and test/);
    expect(() =>
      createRouterClient({
        issuer: httpIssuer,
        clientId: 'router-orbit',
        env: { NODE_ENV: 'development', ZUTH_ISSUANCE_KEY: KEY },
      }),
    ).toThrow(/Issuer must use HTTPS/);
    const local = createRouterClient({
      issuer: httpIssuer,
      clientId: 'router-orbit',
      env: { ZUTH_ENV: 'development', ZUTH_ISSUANCE_KEY: KEY, NODE_ENV: 'production' },
    });
    expect(local.issuer).toBe(httpIssuer);
    const hosted = createRouterClient({
      issuer: ISSUER,
      clientId: 'router-orbit',
      env: { ZUTH_ENV: 'production', ZUTH_ISSUANCE_KEY: KEY },
    });
    expect(hosted.issuer).toBe(ISSUER);
  });

  test('accepts public IPv4 and CGNAT, and rejects private, loopback, and IPv6', async () => {
    const sent: string[] = [];
    const fetchImpl = (async (_url: string | URL, init?: RequestInit) => {
      sent.push(JSON.parse(String(init?.body)).end_user_ip);
      return new Response(JSON.stringify({ ticket: 'ticket-1' }), { status: 200 });
    }) as typeof fetch;
    const options = {
      issuer: ISSUER,
      clientId: 'router-orbit',
      env: { ZUTH_ISSUANCE_KEY: KEY },
      fetch: fetchImpl,
    };
    for (const ip of ['203.0.113.10', '100.64.0.1', '100.127.255.254', '8.8.8.8', '172.15.0.1']) {
      await issueLoginTicket(options, { ...ticketRequest(), endUserIp: ip });
    }
    await issueLoginTicket(options, { ...ticketRequest(), endUserIp: '::ffff:203.0.113.10' });
    expect(sent).toEqual([
      '203.0.113.10',
      '100.64.0.1',
      '100.127.255.254',
      '8.8.8.8',
      '172.15.0.1',
      '203.0.113.10',
    ]);

    const rejected = [
      '127.0.0.1',
      '10.1.2.3',
      '192.168.0.1',
      '172.16.0.1',
      '172.31.255.255',
      '169.254.1.1',
      '0.1.2.3',
      '224.0.0.1',
      '255.255.255.255',
      '::1',
      '2001:db8::1',
      '::ffff:10.0.0.1',
      '::ffff:127.0.0.1',
      '203.0.113.010',
      '203.0.113',
      '',
    ];
    for (const ip of rejected) {
      await expect(
        issueLoginTicket(options, { ...ticketRequest(), endUserIp: ip }),
      ).rejects.toMatchObject({ code: 'config_invalid', message: 'endUserIp must be a public IPv4 address' });
    }
    expect(sent).toHaveLength(6);
  });
});

describe('router entry', () => {
  test('throws when the module is imported in a window or document context', () => {
    const scope = globalThis as { window?: unknown; document?: unknown };
    const previousWindow = scope.window;
    const previousDocument = scope.document;
    const load = () => {
      jest.isolateModules(() => {
        require('./index');
      });
    };
    try {
      scope.window = {};
      expect(load).toThrow(/@zuth\/auth\/router is server-only/);
      delete scope.window;
      scope.document = {};
      expect(load).toThrow(/cannot be imported in a browser/);
      try {
        load();
      } catch (error) {
        expect((error as Error).message).not.toContain(KEY);
        expect((error as Error).message).not.toContain('ZUTH_ISSUANCE_KEY=');
      }
    } finally {
      if (previousWindow === undefined) delete scope.window;
      else scope.window = previousWindow;
      if (previousDocument === undefined) delete scope.document;
      else scope.document = previousDocument;
    }
  });
});
