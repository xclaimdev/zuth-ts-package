import { createHmac, timingSafeEqual } from 'crypto';
import { ZuthVerifyError } from './errors';

/**
 * Zuth signed-event schemes.
 *
 * `zuth-v1` (default) is the Phase 2 scheme. The current zuth-backend `dev`
 * branch still signs with `legacy` and does not send a timestamp, and the
 * Zuth-ClientAPI sender was not in the repo when this verifier was written.
 * Header names and the signed payload are configurable so a sender can be
 * matched without an SDK change.
 *
 * zuth-v1:
 * - Signature: HMAC-SHA256 over the exact UTF-8 string `${timestamp}.${rawBody}`
 * - `X-Zuth-Signature`: `v1=<lowercase hex>` (a bare hex digest is also accepted)
 * - `X-Zuth-Timestamp`: unix seconds
 * - `X-Zuth-Event`: event type (optional when the JSON body carries `type`)
 * - `X-Zuth-Delivery`: optional id used as the replay key
 * - Default replay window 300 seconds, skew 30 seconds
 *
 * legacy (WebhookService on zuth-backend today):
 * - Signature: HMAC-SHA256 hex over the raw body bytes (the server uses
 *   `JSON.stringify(eventData)` as that body)
 * - `X-Webhook-Signature`: hex digest, no timestamp
 */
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
  secret: string;
  scheme?: WebhookSchemeName;
  /** Default `timestamp.body` for zuth-v1 and `raw` for legacy. */
  payloadFormat?: 'raw' | 'timestamp.body';
  signatureEncoding?: 'hex' | 'base64';
  headers?: WebhookHeaderNames;
}

export interface WebhookReplayStore {
  /**
   * Record `id` for `ttlMs` measured from `nowMs` (the verifier's clock, not the wall clock).
   * Return true when `id` was already recorded and is still inside that window.
   */
  consume(id: string, nowMs: number, ttlMs: number): boolean | Promise<boolean>;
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

let defaultReplayStore = memoryReplayStore();

export function resetWebhookReplayCache(): void {
  defaultReplayStore = memoryReplayStore();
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

function requireSecret(secret: string): string {
  if (typeof secret !== 'string' || secret.length === 0) {
    throw new ZuthVerifyError('webhook_config', 'Webhook secret is required');
  }
  return secret;
}

function eventTypeOf(body: unknown, header: string | undefined): string {
  if (header?.trim()) {
    return header.trim();
  }
  if (body && typeof body === 'object' && !Array.isArray(body)) {
    const record = body as Record<string, unknown>;
    for (const key of ['type', 'event', 'eventType'] as const) {
      const value = record[key];
      if (typeof value === 'string' && value.trim().length > 0) {
        return value.trim();
      }
    }
  }
  return '';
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
  const secret = requireSecret(options.secret);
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
  const secret = requireSecret(options.secret);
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
  const expected = digest(secret, content, scheme.signatureEncoding);
  const candidates = extractSignatures(signatureHeader);
  const matches = candidates.some((candidate) =>
    signaturesMatch(expected, scheme.signatureEncoding === 'hex' ? candidate.toLowerCase() : candidate, scheme.signatureEncoding),
  );
  if (!matches) {
    throw new ZuthVerifyError('webhook_signature', 'Webhook signature is invalid');
  }

  const deliveryHeader = headerValue(headers, scheme.deliveryHeader)?.trim();
  const deliveryId = deliveryHeader && deliveryHeader.length > 0 ? deliveryHeader : null;
  // The signature covers the timestamp, so a new delivery id cannot replay the same body.
  // Legacy signatures do not cover a timestamp; identical retries from the current
  // sender stay valid unless the caller supplies a delivery id.
  const replayKeys: string[] = [];
  if (scheme.payloadFormat === 'timestamp.body' && timestamp !== null) {
    replayKeys.push(`sig:${timestamp}.${expected}`);
  }
  if (deliveryId) {
    // Namespace by the MAC so two webhook secrets cannot collide on the same delivery id.
    replayKeys.push(`delivery:${expected}.${deliveryId}`);
  }
  if (replayKeys.length > 0) {
    const store = options.replayStore ?? defaultReplayStore;
    const ttlMs = scheme.replayWindowSeconds * 1000 + scheme.clockSkewSeconds * 1000;
    for (const replayKey of replayKeys) {
      const replayed = await store.consume(replayKey, nowMs, ttlMs);
      if (replayed) {
        throw new ZuthVerifyError('webhook_replay', 'Webhook delivery was already accepted');
      }
    }
  }

  let event: unknown;
  try {
    event = JSON.parse(body);
  } catch {
    throw new ZuthVerifyError('webhook_body', 'Webhook body was not JSON');
  }
  return {
    eventType: eventTypeOf(event, headerValue(headers, scheme.eventHeader)),
    event,
    data: eventData(event),
    timestamp,
    deliveryId,
  };
}
