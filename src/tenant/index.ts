/**
 * Browser (and universal) tenant sign-in for multi-tenant Zuth apps.
 *
 * @packageDocumentation
 */

export {
  discoverTenant,
  DiscoveryClient,
} from './discover';
export type { DiscoverInput, DiscoverOptions, DiscoveryResult } from './discover';

export {
  bindDiscoveredClient,
  createDiscoveredSignIn,
  discardSignIn,
  startSignIn,
  redirectToSignIn,
  handleCallback,
} from './browser';
export type {
  DiscoveredSignInMaterial,
  DiscoveredSignInParams,
  StartSignInParams,
  StartSignInResult,
  HandleCallbackParams,
  TenantTokenSet,
} from './browser';

export { browserSessionStorage, memoryStorage } from './storage';
export type { TenantAuthStorage } from './storage';

export { ZuthTenantError } from './errors';
export type { TenantErrorCode } from './errors';
