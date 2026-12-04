import { generateKeyPairSync, sign as signRsa, createHmac } from 'crypto';
import { resetJwksCache, verifyAccessToken, ZuthVerifyError, jwksUrlForIssuer } from './index';

const ISSUER = 'https://zuth.example';
const JWKS = `${ISSUER}/oauth/jwks`;
const NOW_MS = 1_700_000_000_000;
const NOW_SEC = Math.floor(NOW_MS / 1000);

function base64Url(value: Buffer | string): string {
  const buffer = typeof value === 'string' ? Buffer.from(value) : value;
  return buffer.toString('base64url');
}

interface KeyPair {
  kid: string;
  privateKey: ReturnType<typeof generateKeyPairSync>['privateKey'];
  jwk: { kty: 'RSA'; n: string; e: string; kid: string; alg: 'RS256'; use: 'sig' };
}

function makeKey(kid: string): KeyPair {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const exported = publicKey.export({ format: 'jwk' }) as { kty: string; n: string; e: string };
  return {
    kid,
    privateKey,
    jwk: { kty: 'RSA', n: exported.n, e: exported.e, kid, alg: 'RS256', use: 'sig' },
  };
}

function signRs256(key: KeyPair, payload: Record<string, unknown>, headerExtras: Record<string, unknown> = {}): string {
  const header = { alg: 'RS256', typ: 'JWT', kid: key.kid, ...headerExtras };
  const input = `${base64Url(JSON.stringify(header))}.${base64Url(JSON.stringify(payload))}`;
  const signature = signRsa('RSA-SHA256', Buffer.from(input), key.privateKey);
  return `${input}.${base64Url(signature)}`;
}

function claims(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    iss: ISSUER,
    aud: 'client-xejet',
    exp: NOW_SEC + 600,
    nbf: NOW_SEC - 10,
    iat: NOW_SEC - 10,
    sub: 'user-1',
    organizationId: 'org-xejet',
    ...overrides,
  };
}

describe('verifyAccessToken', () => {
  const keyA = makeKey('key-a');
  const keyB = makeKey('key-b');

  beforeEach(() => {
    resetJwksCache();
  });

  function jwksFetch(keys: KeyPair['jwk'][], calls: string[]): typeof fetch {
    return (async (url: string | URL | Request) => {
      const href = String(url);
      calls.push(href);
      if (href.includes('evil') || href.includes('jku.example')) {
        throw new Error(`refusing unexpected JWKS fetch ${href}`);
      }
      return new Response(JSON.stringify({ keys }), { status: 200 });
    }) as typeof fetch;
  }

  async function verify(token: string, fetchImpl: typeof fetch, resolveAudience?: (org: string) => string | string[]) {
    return verifyAccessToken(token, {
      issuer: `${ISSUER}/`,
      fetch: fetchImpl,
      now: () => NOW_MS,
      resolveAudience: (context) => (resolveAudience ? resolveAudience(context.organizationId) : 'client-xejet'),
    });
  }

  test('jwks URL is only the pinned issuer path', () => {
    expect(jwksUrlForIssuer(`${ISSUER}/`)).toBe(JWKS);
  });

  test('accepts an RS256 token and selects the key by kid', async () => {
    const calls: string[] = [];
    const token = signRs256(keyB, claims(), { jku: 'https://jku.example/jwks', x5u: 'https://evil.example/cert' });
    const result = await verify(token, jwksFetch([keyA.jwk, keyB.jwk], calls));
    expect(result.organizationId).toBe('org-xejet');
    expect(result.clientId).toBe('client-xejet');
    expect(result.iss).toBe(ISSUER);
    expect(calls).toEqual([JWKS]);
  });

  test('rejects a foreign issuer and does not fetch that host', async () => {
    const calls: string[] = [];
    const token = signRs256(keyA, claims({ iss: 'https://evil.example' }));
    await expect(verify(token, jwksFetch([keyA.jwk], calls))).rejects.toMatchObject({
      name: 'ZuthVerifyError',
      code: 'issuer_mismatch',
    });
    expect(calls).toEqual([]);
  });

  test('rejects the wrong audience', async () => {
    const calls: string[] = [];
    const token = signRs256(keyA, claims({ aud: 'client-acme' }));
    let sawOrg = '';
    await expect(
      verify(token, jwksFetch([keyA.jwk], calls), (org) => {
        sawOrg = org;
        return 'client-xejet';
      }),
    ).rejects.toMatchObject({ code: 'audience_mismatch' });
    expect(sawOrg).toBe('org-xejet');
  });

  test('accepts aud when the resolver returns the current and previous client ids', async () => {
    const calls: string[] = [];
    const token = signRs256(keyA, claims({ aud: ['api', 'client-previous'] }));
    const result = await verify(token, jwksFetch([keyA.jwk], calls), () => ['client-xejet', 'client-previous']);
    expect(result.clientId).toBe('client-previous');
  });

  test('rejects HS256 and none without fetching JWKS', async () => {
    const calls: string[] = [];
    const fetchImpl = jwksFetch([keyA.jwk], calls);
    const hsHeader = base64Url(JSON.stringify({ alg: 'HS256', typ: 'JWT', kid: 'key-a' }));
    const body = base64Url(JSON.stringify(claims()));
    const hsInput = `${hsHeader}.${body}`;
    const hsSig = createHmac('sha256', 'shared-secret').update(hsInput).digest();
    const hsToken = `${hsInput}.${base64Url(hsSig)}`;
    const noneToken = `${base64Url(JSON.stringify({ alg: 'none', kid: 'key-a' }))}.${body}.`;

    await expect(verify(hsToken, fetchImpl)).rejects.toMatchObject({ code: 'algorithm_rejected' });
    await expect(verify(noneToken, fetchImpl)).rejects.toBeInstanceOf(ZuthVerifyError);
    await expect(verify(noneToken, fetchImpl)).rejects.toMatchObject({ code: 'algorithm_rejected' });
    expect(calls).toEqual([]);
  });

  test('refetches once for an unknown kid and then stops', async () => {
    const calls: string[] = [];
    const fetchImpl = jwksFetch([keyA.jwk], calls);
    await verify(signRs256(keyA, claims()), fetchImpl);
    expect(calls).toHaveLength(1);

    await expect(verify(signRs256(keyB, claims()), fetchImpl)).rejects.toMatchObject({ code: 'unknown_kid' });
    expect(calls).toHaveLength(2);

    await expect(verify(signRs256(keyB, claims()), fetchImpl)).rejects.toMatchObject({ code: 'unknown_kid' });
    expect(calls).toHaveLength(2);
  });

  test('accepts a rotated kid after a single refetch', async () => {
    const calls: string[] = [];
    const responses = [[keyA.jwk], [keyA.jwk, keyB.jwk]];
    const fetchImpl = (async (url: string | URL | Request) => {
      calls.push(String(url));
      const keys = responses.shift() ?? [keyA.jwk, keyB.jwk];
      return new Response(JSON.stringify({ keys }), { status: 200 });
    }) as typeof fetch;

    await verify(signRs256(keyA, claims()), fetchImpl);
    const result = await verify(signRs256(keyB, claims()), fetchImpl);
    expect(result.clientId).toBe('client-xejet');
    expect(calls).toEqual([JWKS, JWKS]);
  });

  test('requires an organization and checks exp and nbf with skew', async () => {
    const calls: string[] = [];
    const fetchImpl = jwksFetch([keyA.jwk], calls);
    const resolver = jest.fn(() => 'client-xejet');

    await expect(
      verifyAccessToken(signRs256(keyA, claims({ organizationId: undefined })), {
        issuer: ISSUER,
        fetch: fetchImpl,
        now: () => NOW_MS,
        resolveAudience: resolver,
      }),
    ).rejects.toMatchObject({ code: 'organization_missing' });
    expect(resolver).not.toHaveBeenCalled();

    const fromTenant = await verify(
      signRs256(keyA, claims({ organizationId: undefined, tenantId: 'org-from-tenant' })),
      fetchImpl,
    );
    expect(fromTenant.organizationId).toBe('org-from-tenant');

    const fromNested = await verify(
      signRs256(keyA, claims({ organizationId: undefined, organization: { id: 'org-nested' } })),
      fetchImpl,
    );
    expect(fromNested.organizationId).toBe('org-nested');

    await expect(
      verify(signRs256(keyA, claims({ organizationId: 'org-a', tenantId: 'org-b' })), fetchImpl),
    ).rejects.toMatchObject({ code: 'organization_mismatch' });

    await expect(
      verify(signRs256(keyA, claims({ exp: NOW_SEC - 31 })), fetchImpl),
    ).rejects.toMatchObject({ code: 'token_expired' });

    await expect(verify(signRs256(keyA, claims({ exp: NOW_SEC - 30 })), fetchImpl)).resolves.toMatchObject({
      organizationId: 'org-xejet',
    });

    await expect(
      verify(signRs256(keyA, claims({ nbf: NOW_SEC + 31 })), fetchImpl),
    ).rejects.toMatchObject({ code: 'token_not_yet_valid' });

    await expect(verify(signRs256(keyA, claims({ nbf: NOW_SEC + 30 })), fetchImpl)).resolves.toMatchObject({
      clientId: 'client-xejet',
    });
  });

  test('serves the last good JWKS after an error and does not replace it with an empty set', async () => {
    let now = NOW_MS;
    let mode: 'ok' | 'fail' | 'empty' = 'ok';
    const calls: string[] = [];
    const fetchImpl = (async () => {
      calls.push(mode);
      if (mode === 'fail') {
        throw new Error('jwks down');
      }
      const keys = mode === 'empty' ? [] : [keyA.jwk];
      return new Response(JSON.stringify({ keys }), { status: 200 });
    }) as typeof fetch;
    const verifyAt = (exp: number) =>
      verifyAccessToken(signRs256(keyA, claims({ exp })), {
        issuer: ISSUER,
        fetch: fetchImpl,
        now: () => now,
        jwksCacheTtlMs: 10 * 60 * 1000,
        jwksStaleIfErrorMs: 60 * 60 * 1000,
        resolveAudience: () => 'client-xejet',
      });

    await verifyAt(NOW_SEC + 7200);
    expect(calls).toEqual(['ok']);

    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    mode = 'fail';
    now = NOW_MS + 11 * 60 * 1000;
    await expect(verifyAt(NOW_SEC + 7200)).resolves.toMatchObject({ clientId: 'client-xejet' });

    mode = 'empty';
    now = NOW_MS + 12 * 60 * 1000;
    await expect(verifyAt(NOW_SEC + 7200)).resolves.toMatchObject({ clientId: 'client-xejet' });
    expect(calls).toEqual(['ok', 'fail', 'empty']);

    mode = 'fail';
    now = NOW_MS + 61 * 60 * 1000;
    await expect(verifyAt(NOW_SEC + 86400)).rejects.toMatchObject({ code: 'jwks_unavailable' });
    warn.mockRestore();
  });

  test('unknown-kid refetches share one cooldown and one in-flight request', async () => {
    const calls: string[] = [];
    const fetchImpl = jwksFetch([keyA.jwk], calls);
    await verify(signRs256(keyA, claims()), fetchImpl);
    await expect(verify(signRs256(keyB, claims()), fetchImpl)).rejects.toMatchObject({ code: 'unknown_kid' });
    const keyC = makeKey('key-c');
    await expect(verify(signRs256(keyC, claims()), fetchImpl)).rejects.toMatchObject({ code: 'unknown_kid' });
    expect(calls).toHaveLength(2);

    let started = 0;
    let release: () => void = () => undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    resetJwksCache();
    const blocked = (async () => {
      started += 1;
      await gate;
      return new Response(JSON.stringify({ keys: [keyA.jwk] }), { status: 200 });
    }) as typeof fetch;
    const first = verifyAccessToken(signRs256(keyA, claims()), {
      issuer: ISSUER,
      fetch: blocked,
      now: () => NOW_MS,
      resolveAudience: () => 'client-xejet',
    });
    const second = verifyAccessToken(signRs256(keyA, claims()), {
      issuer: ISSUER,
      fetch: blocked,
      now: () => NOW_MS,
      resolveAudience: () => 'client-xejet',
    });
    await Promise.resolve();
    expect(started).toBe(1);
    release();
    await expect(Promise.all([first, second])).resolves.toHaveLength(2);
  });

  test('keeps a bounded issuer cache', async () => {
    const calls: string[] = [];
    const fetchImpl = (async (url: string | URL | Request) => {
      calls.push(String(url));
      return new Response(JSON.stringify({ keys: [keyA.jwk] }), { status: 200 });
    }) as typeof fetch;
    for (let index = 0; index < 17; index += 1) {
      const issuer = `https://issuer-${index}.example`;
      await verifyAccessToken(signRs256(keyA, claims({ iss: issuer })), {
        issuer,
        fetch: fetchImpl,
        now: () => NOW_MS,
        resolveAudience: () => 'client-xejet',
      });
    }
    const before = calls.length;
    await verifyAccessToken(signRs256(keyA, claims({ iss: 'https://issuer-0.example' })), {
      issuer: 'https://issuer-0.example',
      fetch: fetchImpl,
      now: () => NOW_MS,
      resolveAudience: () => 'client-xejet',
    });
    expect(calls.length).toBe(before + 1);
    const cachedAgain = calls.length;
    await verifyAccessToken(signRs256(keyA, claims({ iss: 'https://issuer-16.example' })), {
      issuer: 'https://issuer-16.example',
      fetch: fetchImpl,
      now: () => NOW_MS,
      resolveAudience: () => 'client-xejet',
    });
    expect(calls.length).toBe(cachedAgain);
  });

  test('rejects a signature from the wrong key', async () => {
    const calls: string[] = [];
    const token = signRs256(keyB, claims());
    const wrong = { ...keyB.jwk, n: keyA.jwk.n, e: keyA.jwk.e };
    await expect(verify(token, jwksFetch([wrong], calls))).rejects.toMatchObject({ code: 'signature_invalid' });
  });
});
