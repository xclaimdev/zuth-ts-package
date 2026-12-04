import { createHmac, timingSafeEqual } from 'crypto';
import { ZuthVerifyError } from './errors';

/**
 * Zuth signed-event schemes.
 *
 * `zuth-v1` (default) signs the timestamp and the raw body. The event type and
 * the delivery id are read from that body. `X-Zuth-Event` and `X-Zuth-Delivery`
 * are not authenticated and are ignored.
 *
 * zuth-v1:
 * - Signature: HMAC-SHA256 over the exact UTF-8 string `${timestamp}.${rawBody}`
 * - `X-Zuth-Signature`: `v1=<lowercase hex>` (a bare hex digest is also accepted)
 * - `X-Zuth-Timestamp`: unix seconds
 * - Body fields `type`, `event`, or `eventType` supply the event name
 * - Body fields `id`, `eventId`, or `deliveryId` supply the delivery id
 * - Default replay window 300 seconds, skew 30 seconds
 * - Pass `secret` as one string, or two strings while a secret is rotating
 *
 * `legacy` is the current zuth-backend `WebhookService`: HMAC-SHA256 hex of the
 * raw body in `X-Webhook-Signature`, with no timestamp. It has no replay
 * protection unless the signed body itself contains an id. It is opt-in
 * (`scheme: 'legacy'` and `allowLegacyScheme: true`) and is scheduled for
 * removal in `@zuth/auth` 1.3.0 on 2026-06-30, once zuth-backend sends zuth-v1.
 * Verify a request with one scheme only. Do not retry the other scheme after a failure.
 *
 * Header names and the signed payload format can be overridden so a sender can
 * be matched without an SDK change. Overrides do not make an unsigned header trusted.
 */
export const LEGACY_WEBHOOK_SCHEME_REMOVAL = {
  version: '1.3.0',
  date: '2026-06-30',
  reason: 'Remove when zuth-backend sends zuth-v1 signed events.',
} as const;
export const ZUTH_WEBHOOK_EVENT_TYPES = [
  'user.deactivated',
  'membership.removed',
  'domain.lapsed',
  'client.disabled',
] as const;

export type ZuthWebhookEventType = (typeof ZUTH_WEBHOOK_EVENT_TYPES)[number];

export type WebhookSchemeName = 'zuth-v1' | 'legacy';

export interface WebhookHeaderNames {
  signature?: string;
  timestamp?: string;
  event?: string;
  deliveryId?: string;
}

export interface WebhookSchemeOptions {
  /** Current secret, or `[current, previous]` during a rotation overlap. At most two. */
  secret: string | readonly string[];
  scheme?: WebhookSchemeName;
  /**
   * Required with `scheme: 'legacy'`. Legacy has no timestamp. Identical
   * deliveries can be replayed unless the signed body contains an id.
   * Removed in 1.3.0 (2026-06-30).
   */
  allowLegacyScheme?: boolean;
  /** Default `timestamp.body` for zuth-v1 and `raw` for legacy. */
  payloadFormat?: 'raw' | 'timestamp.body';
  signatureEncoding?: 'hex' | 'base64';
  headers?: WebhookHeaderNames;
}

export interface WebhookReplayStore {
  /**
   * Record `id` for `ttlMs` measured from `nowMs` (the verifier's clock, not the wall clock).
   * Return true when `id` was already recorded and is still inside that window.
   *
   * The default store is process memory. It does not survive a restart and it is
   * not shared across instances. Pass a shared store (for example `redisReplayStore`)
   * whenever more than one process verifies webhooks.
   */
  consume(id: string, nowMs: number, ttlMs: number): boolean | Promise<boolean>;
}

/**
 * Minimal Redis command used by `redisReplayStore`.
 * `SET key value PX ttl NX` in ioredis maps onto this: return true when the key was stored.
 */
export interface ReplaySetIfAbsent {
  setIfAbsent(key: string, ttlMs: number): Promise<boolean>;
}

export interface WebhookVerifyOptions extends WebhookSchemeOptions {
  /** Seconds. Default 300. */
  replayWindowSeconds?: number;
  /** Seconds added on either side of the window. Default 30. Maximum 300. */
  clockSkewSeconds?: number;
  /** Default true for zuth-v1 and false for legacy. */
  requireTimestamp?: boolean;
  now?: () => number;
  replayStore?: WebhookReplayStore;
}

export interface SignWebhookOptions extends WebhookSchemeOptions {
  /** Unix seconds. Default now, for schemes that sign a timestamp. */
  timestamp?: number;
  eventType?: string;
  deliveryId?: string;
}

export interface SignedWebhookHeaders {
  signature: string;
  timestamp: number | null;
  headers: Record<string, string>;
}

export interface VerifiedWebhook {
  eventType: string;
  /** Parsed JSON body. */
  event: unknown;
  /** `event.data` when the body is an envelope, otherwise the whole body. */
  data: unknown;
  timestamp: number | null;
  deliveryId: string | null;
}

export function memoryReplayStore(): WebhookReplayStore {
  const seen = new Map<string, number>();
  return {
    consume(id, nowMs, ttlMs) {
      for (const [key, expiry] of seen) {
        if (expiry <= nowMs) {
          seen.delete(key);
        }
      }
      const existing = seen.get(id);
      if (existing !== undefined && existing > nowMs) {
        return true;
      }
      seen.set(id, nowMs + ttlMs);
      return false;
    },
  };
}

/**
 * Replay store backed by a shared Redis (or any SET NX PX).
 * The in-memory default is single-instance only. Use this when the API runs
 * more than one process or restarts inside the replay window.
 */
export function redisReplayStore(redis: ReplaySetIfAbsent): WebhookReplayStore {
  return {
    async consume(id, _nowMs, ttlMs) {
      const stored = await redis.setIfAbsent(`zuth:webhook:replay:${id}`, ttlMs);
      return !stored;
    },
  };
}

let defaultReplayStore = memoryReplayStore();
let warnedMemoryStore = false;
let warnedLegacyScheme = false;

export function resetWebhookReplayCache(): void {
  defaultReplayStore = memoryReplayStore();
  warnedMemoryStore = false;
  warnedLegacyScheme = false;
}

function replayStoreFor(options: WebhookVerifyOptions): WebhookReplayStore {
  if (options.replayStore) {
    return options.replayStore;
  }
  if (!warnedMemoryStore) {
    warnedMemoryStore = true;
    console.warn(
      '@zuth/auth: webhook replay store is in-memory and only protects a single process. Pass replayStore (for example redisReplayStore) when more than one instance verifies webhooks.',
    );
  }
  return defaultReplayStore;
}

function warnLegacyScheme(): void {
  if (warnedLegacyScheme) {
    return;
  }
  warnedLegacyScheme = true;
  console.warn(
    `@zuth/auth: webhook scheme "legacy" has no timestamp. Replay protection works only when the signed body contains an id. It will be removed in @zuth/auth ${LEGACY_WEBHOOK_SCHEME_REMOVAL.version} (${LEGACY_WEBHOOK_SCHEME_REMOVAL.date}), after zuth-backend sends zuth-v1. Do not verify the same request with both schemes.`,
  );
}

interface ResolvedScheme {
  payloadFormat: 'raw' | 'timestamp.body';
  signatureEncoding: 'hex' | 'base64';
  requireTimestamp: boolean;
  signatureHeader: string;
  timestampHeader: string;
  eventHeader: string;
  deliveryHeader: string;
  replayWindowSeconds: number;
  clockSkewSeconds: number;
}

function resolveScheme(options: WebhookVerifyOptions | SignWebhookOptions, verify: boolean): ResolvedScheme {
  const scheme = options.scheme ?? 'zuth-v1';
  if (scheme !== 'zuth-v1' && scheme !== 'legacy') {
    throw new ZuthVerifyError('webhook_config', 'Unknown webhook scheme');
  }
  const legacy = scheme === 'legacy';
  if (legacy && options.allowLegacyScheme !== true) {
    throw new ZuthVerifyError(
      'webhook_config',
      `scheme "legacy" requires allowLegacyScheme. It is removed in @zuth/auth ${LEGACY_WEBHOOK_SCHEME_REMOVAL.version} (${LEGACY_WEBHOOK_SCHEME_REMOVAL.date}).`,
    );
  }
  if (legacy) {
    warnLegacyScheme();
  }
  const verifyOptions = options as WebhookVerifyOptions;
  const replayWindowSeconds = verify ? verifyOptions.replayWindowSeconds ?? 300 : 300;
  const clockSkewSeconds = verify ? verifyOptions.clockSkewSeconds ?? 30 : 30;
  if (!Number.isFinite(replayWindowSeconds) || replayWindowSeconds < 0 || replayWindowSeconds > 86_400) {
    throw new ZuthVerifyError('webhook_config', 'replayWindowSeconds must be between 0 and 86400');
  }
  if (!Number.isFinite(clockSkewSeconds) || clockSkewSeconds < 0 || clockSkewSeconds > 300) {
    throw new ZuthVerifyError('webhook_config', 'clockSkewSeconds must be between 0 and 300');
  }
  return {
    payloadFormat: options.payloadFormat ?? (legacy ? 'raw' : 'timestamp.body'),
    signatureEncoding: options.signatureEncoding ?? 'hex',
    requireTimestamp: verifyOptions.requireTimestamp ?? !legacy,
    signatureHeader: options.headers?.signature ?? (legacy ? 'X-Webhook-Signature' : 'X-Zuth-Signature'),
    timestampHeader: options.headers?.timestamp ?? (legacy ? 'X-Webhook-Timestamp' : 'X-Zuth-Timestamp'),
    eventHeader: options.headers?.event ?? (legacy ? 'X-Webhook-Event' : 'X-Zuth-Event'),
    deliveryHeader: options.headers?.deliveryId ?? (legacy ? 'X-Webhook-Delivery' : 'X-Zuth-Delivery'),
    replayWindowSeconds,
    clockSkewSeconds,
  };
}

function rawBodyText(rawBody: string | Uint8Array | Buffer): string {
  if (typeof rawBody === 'string') {
    return rawBody;
  }
  if (rawBody instanceof Uint8Array) {
    return Buffer.from(rawBody).toString('utf8');
  }
  throw new ZuthVerifyError('webhook_body', 'Webhook body must be the raw request bytes or string');
}

export function headerValue(
  headers: Headers | Record<string, string | string[] | undefined>,
  name: string,
): string | undefined {
  if (typeof Headers !== 'undefined' && headers instanceof Headers) {
    return headers.get(name) ?? undefined;
  }
  const record = headers as Record<string, string | string[] | undefined>;
  const target = name.toLowerCase();
  for (const [key, value] of Object.entries(record)) {
    if (key.toLowerCase() !== target || value === undefined) {
      continue;
    }
    return Array.isArray(value) ? value[0] : value;
  }
  return undefined;
}

function digest(secret: string, content: string, encoding: 'hex' | 'base64'): string {
  return createHmac('sha256', secret).update(content, 'utf8').digest(encoding);
}

function signedContent(raw: string, timestamp: string | undefined, format: 'raw' | 'timestamp.body'): string {
  if (format === 'raw') {
    return raw;
  }
  if (!timestamp) {
    throw new ZuthVerifyError('webhook_timestamp', 'Webhook timestamp is required');
  }
  return `${timestamp}.${raw}`;
}

function extractSignatures(header: string): string[] {
  return header
    .split(',')
    .map((part) => part.trim())
    .filter((part) => part.length > 0)
    .map((part) => {
      const separator = part.indexOf('=');
      if (separator <= 0) {
        return part;
      }
      const prefix = part.slice(0, separator);
      if (/^v\d+$/i.test(prefix) || prefix.toLowerCase() === 'sha256') {
        return part.slice(separator + 1).trim();
      }
      return part;
    })
    .filter((part) => part.length > 0);
}

function signaturesMatch(expected: string, provided: string, encoding: 'hex' | 'base64'): boolean {
  try {
    if (encoding === 'hex' && !/^[0-9a-f]+$/i.test(provided)) {
      return false;
    }
    if (encoding === 'base64' && !/^[A-Za-z0-9+/_-]+={0,2}$/.test(provided)) {
      return false;
    }
    const left = Buffer.from(expected, encoding);
    const right = Buffer.from(provided, encoding === 'hex' ? 'hex' : 'base64');
    if (left.length === 0 || left.length !== right.length) {
      return false;
    }
    return timingSafeEqual(left, right);
  } catch {
    return false;
  }
}

function requireSecrets(secret: string | readonly string[]): string[] {
  const list = typeof secret === 'string' ? [secret] : [...secret];
  if (list.length === 0 || list.length > 2 || list.some((item) => typeof item !== 'string' || item.length === 0)) {
    throw new ZuthVerifyError('webhook_config', 'Provide one webhook secret, or two during rotation');
  }
  return list;
}

function stringField(record: Record<string, unknown>, key: string): string | undefined {
  const value = record[key];
  if (typeof value !== 'string') {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

/** Event name from the signed JSON only. Unsigned event headers are ignored. */
function eventTypeOf(body: unknown): string {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return '';
  }
  const record = body as Record<string, unknown>;
  for (const key of ['type', 'event', 'eventType'] as const) {
    const value = stringField(record, key);
    if (value) {
      return value;
    }
  }
  return '';
}

/** Delivery id from the signed JSON only. Unsigned delivery headers are ignored. */
function deliveryIdOf(body: unknown): string | null {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return null;
  }
  const record = body as Record<string, unknown>;
  for (const key of ['id', 'eventId', 'deliveryId'] as const) {
    const value = stringField(record, key);
    if (value) {
      return value;
    }
  }
  const event = record.event;
  if (event && typeof event === 'object' && !Array.isArray(event)) {
    const nested = stringField(event as Record<string, unknown>, 'id');
    if (nested) {
      return nested;
    }
  }
  return null;
}

function eventData(body: unknown): unknown {
  if (body && typeof body === 'object' && !Array.isArray(body) && 'data' in body) {
    return (body as { data?: unknown }).data;
  }
  return body;
}

/**
 * Sign a webhook body with the selected scheme.
 * `rawBody` must be the exact bytes that will be sent.
 */
export function signWebhook(
  rawBody: string | Uint8Array | Buffer,
  options: SignWebhookOptions,
): SignedWebhookHeaders {
  const scheme = resolveScheme(options, false);
  const secret = requireSecrets(options.secret)[0];
  const body = rawBodyText(rawBody);
  const needsTimestamp = scheme.payloadFormat === 'timestamp.body' || scheme.requireTimestamp;
  const timestamp = needsTimestamp ? options.timestamp ?? Math.floor(Date.now() / 1000) : null;
  const content = signedContent(body, timestamp === null ? undefined : String(timestamp), scheme.payloadFormat);
  const mac = digest(secret, content, scheme.signatureEncoding);
  const presented = scheme.payloadFormat === 'timestamp.body' && scheme.signatureEncoding === 'hex' ? `v1=${mac}` : mac;
  const headers: Record<string, string> = {
    [scheme.signatureHeader]: presented,
  };
  if (timestamp !== null) {
    headers[scheme.timestampHeader] = String(timestamp);
  }
  if (options.eventType) {
    headers[scheme.eventHeader] = options.eventType;
  }
  if (options.deliveryId) {
    headers[scheme.deliveryHeader] = options.deliveryId;
  }
  return { signature: presented, timestamp, headers };
}

/**
 * Verify a Zuth webhook. Pass the raw body; do not re-serialize JSON first.
 * A bad signature, a timestamp outside the replay window, or a repeated
 * delivery is rejected.
 */
export async function verifyWebhook(
  rawBody: string | Uint8Array | Buffer,
  headers: Headers | Record<string, string | string[] | undefined>,
  options: WebhookVerifyOptions,
): Promise<VerifiedWebhook> {
  const scheme = resolveScheme(options, true);
  const secrets = requireSecrets(options.secret);
  const body = rawBodyText(rawBody);
  const nowMs = options.now?.() ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);

  const timestampHeader = headerValue(headers, scheme.timestampHeader)?.trim();
  let timestamp: number | null = null;
  if (timestampHeader) {
    if (!/^\d{1,13}$/.test(timestampHeader)) {
      throw new ZuthVerifyError('webhook_timestamp', 'Webhook timestamp is invalid');
    }
    timestamp = Number(timestampHeader);
    const skew = scheme.clockSkewSeconds;
    if (timestamp < nowSec - scheme.replayWindowSeconds - skew) {
      throw new ZuthVerifyError('webhook_timestamp', 'Webhook timestamp is outside the replay window');
    }
    if (timestamp > nowSec + skew) {
      throw new ZuthVerifyError('webhook_timestamp', 'Webhook timestamp is in the future');
    }
  } else if (scheme.requireTimestamp || scheme.payloadFormat === 'timestamp.body') {
    throw new ZuthVerifyError('webhook_timestamp', 'Webhook timestamp is required');
  }

  const signatureHeader = headerValue(headers, scheme.signatureHeader);
  if (!signatureHeader?.trim()) {
    throw new ZuthVerifyError('webhook_signature', 'Webhook signature is missing');
  }
  const content = signedContent(
    body,
    timestamp === null ? undefined : String(timestamp),
    scheme.payloadFormat,
  );
  const candidates = extractSignatures(signatureHeader);
  let matchedMac: string | null = null;
  for (const secret of secrets) {
    const expected = digest(secret, content, scheme.signatureEncoding);
    const matches = candidates.some((candidate) =>
      signaturesMatch(
        expected,
        scheme.signatureEncoding === 'hex' ? candidate.toLowerCase() : candidate,
        scheme.signatureEncoding,
      ),
    );
    if (matches && matchedMac === null) {
      matchedMac = expected;
    }
  }
  if (!matchedMac) {
    throw new ZuthVerifyError('webhook_signature', 'Webhook signature is invalid');
  }

  let event: unknown;
  try {
    event = JSON.parse(body);
  } catch {
    throw new ZuthVerifyError('webhook_body', 'Webhook body was not JSON');
  }

  const eventType = eventTypeOf(event);
  if (!eventType) {
    throw new ZuthVerifyError('webhook_body', 'Webhook body is missing an event type');
  }
  // Unsigned X-Zuth-Event / X-Zuth-Delivery (and the legacy equivalents) are not read.
  const deliveryId = deliveryIdOf(event);
  const replayKeys: string[] = [];
  if (scheme.payloadFormat === 'timestamp.body' && timestamp !== null) {
    replayKeys.push(`sig:${timestamp}.${matchedMac}`);
  }
  if (deliveryId) {
    replayKeys.push(`delivery:${matchedMac}.${deliveryId}`);
  }
  if (replayKeys.length > 0) {
    const store = replayStoreFor(options);
    const ttlMs = scheme.replayWindowSeconds * 1000 + scheme.clockSkewSeconds * 1000;
    for (const replayKey of replayKeys) {
      const replayed = await store.consume(replayKey, nowMs, ttlMs);
      if (replayed) {
        throw new ZuthVerifyError('webhook_replay', 'Webhook delivery was already accepted');
      }
    }
  }

  return {
    eventType,
    event,
    data: eventData(event),
    timestamp,
    deliveryId,
  };
}
