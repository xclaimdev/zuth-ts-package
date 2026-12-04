import { createHmac } from 'crypto';
import {
  LEGACY_WEBHOOK_SCHEME_REMOVAL,
  memoryReplayStore,
  redisReplayStore,
  resetWebhookReplayCache,
  signWebhook,
  verifyWebhook,
  ZUTH_WEBHOOK_EVENT_TYPES,
} from './index';

const SECRET = 'whsec-test';
const NOW_MS = 1_700_000_000_000;
const NOW_SEC = Math.floor(NOW_MS / 1000);

function legacySignature(body: string, secret = SECRET): string {
  return createHmac('sha256', secret).update(body).digest('hex');
}

function v1Signature(body: string, timestamp: number, secret = SECRET): string {
  return createHmac('sha256', secret).update(`${timestamp}.${body}`).digest('hex');
}

describe('verifyWebhook', () => {
  beforeEach(() => {
    resetWebhookReplayCache();
  });

  test('verifies the zuth-v1 scheme, including a comma-separated signature list', async () => {
    const body = JSON.stringify({
      id: 'evt-1',
      type: 'user.deactivated',
      data: { userId: 'user-1', organizationId: 'org-1' },
    });
    const mac = v1Signature(body, NOW_SEC);
    const verified = await verifyWebhook(
      body,
      {
        'X-Zuth-Signature': `v1=${'0'.repeat(64)}, v1=${mac}`,
        'X-Zuth-Timestamp': String(NOW_SEC),
        'X-Zuth-Event': 'membership.removed',
        'X-Zuth-Delivery': 'delivery-from-header',
      },
      { secret: SECRET, now: () => NOW_MS, replayStore: memoryReplayStore() },
    );

    expect(verified.eventType).toBe('user.deactivated');
    expect(verified.data).toEqual({ userId: 'user-1', organizationId: 'org-1' });
    expect(verified.timestamp).toBe(NOW_SEC);
    expect(verified.deliveryId).toBe('evt-1');
    expect(ZUTH_WEBHOOK_EVENT_TYPES).toContain('membership.removed');
  });

  test('signWebhook matches an independent HMAC of timestamp.body', async () => {
    const body = JSON.stringify({ type: 'domain.lapsed', domain: 'xejet.com' });
    const signed = signWebhook(body, {
      secret: SECRET,
      timestamp: NOW_SEC,
      eventType: 'domain.lapsed',
      deliveryId: 'delivery-2',
    });
    expect(signed.headers['X-Zuth-Signature']).toBe(`v1=${v1Signature(body, NOW_SEC)}`);
    expect(signed.headers['X-Zuth-Timestamp']).toBe(String(NOW_SEC));

    const verified = await verifyWebhook(body, signed.headers, {
      secret: SECRET,
      now: () => NOW_MS,
      replayStore: memoryReplayStore(),
    });
    expect(verified.eventType).toBe('domain.lapsed');
  });

  test('rejects a bad signature, a raw-body downgrade, and the wrong secret', async () => {
    const body = JSON.stringify({ type: 'client.disabled' });
    const headers = {
      'X-Zuth-Signature': `v1=${v1Signature(body, NOW_SEC)}`,
      'X-Zuth-Timestamp': String(NOW_SEC),
    };
    const store = memoryReplayStore();
    await expect(
      verifyWebhook(`${body} `, headers, { secret: SECRET, now: () => NOW_MS, replayStore: store }),
    ).rejects.toMatchObject({ code: 'webhook_signature' });

    await expect(
      verifyWebhook(body, { ...headers, 'X-Zuth-Signature': `v1=${legacySignature(body)}` }, {
        secret: SECRET,
        now: () => NOW_MS,
        replayStore: store,
      }),
    ).rejects.toMatchObject({ code: 'webhook_signature' });

    await expect(
      verifyWebhook(body, headers, { secret: 'other-secret', now: () => NOW_MS, replayStore: store }),
    ).rejects.toMatchObject({ code: 'webhook_signature' });
  });

  test('rejects timestamps outside the window and a replayed delivery', async () => {
    const body = JSON.stringify({ type: 'membership.removed' });
    const store = memoryReplayStore();
    const old = NOW_SEC - 301;
    await expect(
      verifyWebhook(
        body,
        { 'X-Zuth-Signature': `v1=${v1Signature(body, old)}`, 'X-Zuth-Timestamp': String(old) },
        { secret: SECRET, now: () => NOW_MS, replayWindowSeconds: 300, clockSkewSeconds: 0, replayStore: store },
      ),
    ).rejects.toMatchObject({ code: 'webhook_timestamp' });

    const future = NOW_SEC + 31;
    await expect(
      verifyWebhook(
        body,
        { 'X-Zuth-Signature': `v1=${v1Signature(body, future)}`, 'X-Zuth-Timestamp': String(future) },
        { secret: SECRET, now: () => NOW_MS, clockSkewSeconds: 30, replayStore: store },
      ),
    ).rejects.toMatchObject({ code: 'webhook_timestamp' });

    const headers = {
      'X-Zuth-Signature': `v1=${v1Signature(body, NOW_SEC)}`,
      'X-Zuth-Timestamp': String(NOW_SEC),
      'X-Zuth-Delivery': 'delivery-replay',
    };
    await verifyWebhook(body, headers, { secret: SECRET, now: () => NOW_MS, replayStore: store });
    await expect(
      verifyWebhook(body, { ...headers, 'X-Zuth-Delivery': 'delivery-other' }, {
        secret: SECRET,
        now: () => NOW_MS,
        replayStore: store,
      }),
    ).rejects.toMatchObject({ code: 'webhook_replay' });
  });

  test('legacy scheme is opt-in, warns, and replays only when the body has an id', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    const withoutId = JSON.stringify({ type: 'user.deactivated', userId: 'user-1', organizationId: 'org-1' });
    const headers = {
      'X-Webhook-Signature': legacySignature(withoutId),
      'X-Webhook-Event': 'membership.removed',
      'X-Webhook-Delivery': 'header-delivery',
    };
    await expect(
      verifyWebhook(withoutId, headers, { secret: SECRET, scheme: 'legacy', replayStore: memoryReplayStore() }),
    ).rejects.toMatchObject({ code: 'webhook_config' });

    const first = await verifyWebhook(withoutId, headers, {
      secret: SECRET,
      scheme: 'legacy',
      allowLegacyScheme: true,
      replayStore: memoryReplayStore(),
    });
    const second = await verifyWebhook(withoutId, headers, {
      secret: SECRET,
      scheme: 'legacy',
      allowLegacyScheme: true,
      replayStore: memoryReplayStore(),
    });
    expect(first.eventType).toBe('user.deactivated');
    expect(first.deliveryId).toBeNull();
    expect(second.data).toEqual({ type: 'user.deactivated', userId: 'user-1', organizationId: 'org-1' });
    expect(warn).toHaveBeenCalled();
    expect(LEGACY_WEBHOOK_SCHEME_REMOVAL).toMatchObject({ version: '1.3.0', date: '2026-06-30' });

    const withId = JSON.stringify({ id: 'evt-legacy', type: 'user.deactivated', userId: 'user-1' });
    const replayStore = memoryReplayStore();
    const idHeaders = { 'X-Webhook-Signature': legacySignature(withId) };
    await verifyWebhook(withId, idHeaders, {
      secret: SECRET,
      scheme: 'legacy',
      allowLegacyScheme: true,
      replayStore,
    });
    await expect(
      verifyWebhook(withId, idHeaders, {
        secret: SECRET,
        scheme: 'legacy',
        allowLegacyScheme: true,
        replayStore,
      }),
    ).rejects.toMatchObject({ code: 'webhook_replay' });

    const signed = signWebhook(withoutId, {
      secret: SECRET,
      scheme: 'legacy',
      allowLegacyScheme: true,
      eventType: 'user.deactivated',
    });
    expect(signed.headers['X-Webhook-Signature']).toBe(legacySignature(withoutId));
    expect(signed.timestamp).toBeNull();
    warn.mockRestore();
  });

  test('accepts the previous secret during rotation and a redis replay store', async () => {
    const body = JSON.stringify({ id: 'evt-rot', type: 'client.disabled' });
    const previous = 'whsec-previous';
    const verified = await verifyWebhook(
      body,
      {
        'X-Zuth-Signature': `v1=${v1Signature(body, NOW_SEC, previous)}`,
        'X-Zuth-Timestamp': String(NOW_SEC),
      },
      { secret: [SECRET, previous], now: () => NOW_MS, replayStore: memoryReplayStore() },
    );
    expect(verified.eventType).toBe('client.disabled');
    expect(signWebhook(body, { secret: [SECRET, previous], timestamp: NOW_SEC }).headers['X-Zuth-Signature']).toBe(
      `v1=${v1Signature(body, NOW_SEC, SECRET)}`,
    );

    const seen: { key?: string; ttl?: number } = {};
    const stored = new Set<string>();
    const store = redisReplayStore({
      async setIfAbsent(key, ttlMs) {
        seen.key = key;
        seen.ttl = ttlMs;
        if (stored.has(key)) {
          return false;
        }
        stored.add(key);
        return true;
      },
    });
    const headers = {
      'X-Zuth-Signature': `v1=${v1Signature(body, NOW_SEC)}`,
      'X-Zuth-Timestamp': String(NOW_SEC),
    };
    await verifyWebhook(body, headers, { secret: SECRET, now: () => NOW_MS, replayStore: store });
    await expect(
      verifyWebhook(body, headers, { secret: SECRET, now: () => NOW_MS, replayStore: store }),
    ).rejects.toMatchObject({ code: 'webhook_replay' });
    expect(seen.key).toContain('zuth:webhook:replay:');
    expect(seen.ttl).toBeGreaterThan(0);
  });

  test('header names are configurable', async () => {
    const body = JSON.stringify({ type: 'client.disabled', data: { clientId: 'client-1' } });
    const verified = await verifyWebhook(
      Buffer.from(body),
      {
        'X-App-Signature': `v1=${v1Signature(body, NOW_SEC)}`,
        'X-App-Timestamp': String(NOW_SEC),
      },
      {
        secret: SECRET,
        now: () => NOW_MS,
        replayStore: memoryReplayStore(),
        headers: { signature: 'X-App-Signature', timestamp: 'X-App-Timestamp' },
      },
    );
    expect(verified.eventType).toBe('client.disabled');
    expect(verified.data).toEqual({ clientId: 'client-1' });
  });

  test('rejects an empty secret and a non-JSON body after a valid signature', async () => {
    await expect(
      verifyWebhook('{}', { 'X-Zuth-Signature': 'v1=abcd', 'X-Zuth-Timestamp': String(NOW_SEC) }, { secret: '' }),
    ).rejects.toMatchObject({ code: 'webhook_config' });

    const body = 'not-json';
    await expect(
      verifyWebhook(
        body,
        { 'X-Zuth-Signature': `v1=${v1Signature(body, NOW_SEC)}`, 'X-Zuth-Timestamp': String(NOW_SEC) },
        { secret: SECRET, now: () => NOW_MS, replayStore: memoryReplayStore() },
      ),
    ).rejects.toMatchObject({ code: 'webhook_body' });
  });
});
