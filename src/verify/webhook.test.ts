import { createHmac } from 'crypto';
import {
  memoryReplayStore,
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
        'X-Zuth-Event': 'user.deactivated',
        'X-Zuth-Delivery': 'delivery-1',
      },
      { secret: SECRET, now: () => NOW_MS, replayStore: memoryReplayStore() },
    );

    expect(verified.eventType).toBe('user.deactivated');
    expect(verified.data).toEqual({ userId: 'user-1', organizationId: 'org-1' });
    expect(verified.timestamp).toBe(NOW_SEC);
    expect(verified.deliveryId).toBe('delivery-1');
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

  test('legacy scheme matches the current raw-body HMAC header', async () => {
    const body = JSON.stringify({ userId: 'user-1', organizationId: 'org-1' });
    const headers = {
      'X-Webhook-Signature': legacySignature(body),
      'X-Webhook-Event': 'user.deactivated',
    };
    const first = await verifyWebhook(body, headers, { secret: SECRET, scheme: 'legacy', replayStore: memoryReplayStore() });
    const second = await verifyWebhook(body, headers, { secret: SECRET, scheme: 'legacy', replayStore: memoryReplayStore() });
    expect(first.eventType).toBe('user.deactivated');
    expect(second.data).toEqual({ userId: 'user-1', organizationId: 'org-1' });

    const signed = signWebhook(body, { secret: SECRET, scheme: 'legacy', eventType: 'user.deactivated' });
    expect(signed.headers['X-Webhook-Signature']).toBe(legacySignature(body));
    expect(signed.timestamp).toBeNull();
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
