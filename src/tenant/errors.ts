export type TenantErrorCode =
  | 'discovery_invalid_input'
  | 'discovery_failed'
  | 'storage_unavailable'
  | 'public_client_only'
  | 'invalid_url'
  | 'state_mismatch'
  | 'tenant_mismatch'
  | 'nonce_mismatch'
  | 'transaction_expired'
  | 'token_exchange_failed'
  | 'oauth_error';

/** Error raised by the browser tenant module. `code` is stable for callers. */
export class ZuthTenantError extends Error {
  readonly code: TenantErrorCode;

  constructor(code: TenantErrorCode, message: string) {
    super(message);
    this.name = 'ZuthTenantError';
    this.code = code;
    Object.setPrototypeOf(this, ZuthTenantError.prototype);
  }
}
