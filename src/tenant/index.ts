/**
 * Browser (and universal) tenant sign-in for multi-tenant Zuth apps.
 * Discover, redeem, start, and callback-client calls were removed in 2.0.0.
 *
 * @packageDocumentation
 */

export { startSignIn, redirectToSignIn, handleCallback } from './browser';
export type {
  StartSignInParams,
  StartSignInResult,
  HandleCallbackParams,
  TenantTokenSet,
} from './browser';

export { refreshAccessToken } from './refresh';
export type { RefreshAccessTokenParams, RefreshedTokens } from './refresh';

export { browserSessionStorage, memoryStorage } from './storage';
export type { TenantAuthStorage } from './storage';

export { ZuthTenantError } from './errors';
export type { TenantErrorCode } from './errors';
