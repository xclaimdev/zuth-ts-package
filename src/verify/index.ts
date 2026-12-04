/**
 * Server-side verification for Zuth access tokens and signed webhooks.
 * Do not import this module from browser code: it uses Node crypto.
 *
 * @packageDocumentation
 */

export { verifyAccessToken, resetJwksCache } from './access-token';
export type {
  AudienceContext,
  AudienceResolver,
  VerifyAccessTokenConfig,
  ZuthAccessTokenClaims,
} from './access-token';

export { jwksUrlForIssuer } from './jwks';

export {
  verifyWebhook,
  signWebhook,
  memoryReplayStore,
  redisReplayStore,
  resetWebhookReplayCache,
  ZUTH_WEBHOOK_EVENT_TYPES,
  LEGACY_WEBHOOK_SCHEME_REMOVAL,
} from './webhook';
export type {
  SignWebhookOptions,
  SignedWebhookHeaders,
  VerifiedWebhook,
  WebhookHeaderNames,
  ReplaySetIfAbsent,
  WebhookReplayStore,
  WebhookSchemeName,
  WebhookSchemeOptions,
  WebhookVerifyOptions,
  ZuthWebhookEventType,
} from './webhook';

export { ZuthVerifyError } from './errors';
export type { VerifyErrorCode } from './errors';
