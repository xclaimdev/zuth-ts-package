export type VerifyErrorCode =
  | 'config_invalid'
  | 'issuer_invalid'
  | 'issuer_mismatch'
  | 'algorithm_rejected'
  | 'kid_missing'
  | 'unknown_kid'
  | 'jwks_unavailable'
  | 'signature_invalid'
  | 'token_malformed'
  | 'token_expired'
  | 'token_not_yet_valid'
  | 'audience_mismatch'
  | 'organization_missing'
  | 'organization_mismatch'
  | 'webhook_signature'
  | 'webhook_timestamp'
  | 'webhook_replay'
  | 'webhook_body'
  | 'webhook_config';

/** Error raised by the server verifier. `code` is stable for HTTP mapping. */
export class ZuthVerifyError extends Error {
  readonly code: VerifyErrorCode;

  constructor(code: VerifyErrorCode, message: string) {
    super(message);
    this.name = 'ZuthVerifyError';
    this.code = code;
    Object.setPrototypeOf(this, ZuthVerifyError.prototype);
  }
}
