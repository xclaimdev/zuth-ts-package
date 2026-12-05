export type RouterErrorCode =
  | 'issuance_key_missing'
  | 'issuance_key_invalid'
  | 'issuer_mismatch'
  | 'login_ticket_failed'
  | 'config_invalid';

/** Server router error. Messages never include the issuance key. */
export class ZuthRouterError extends Error {
  readonly code: RouterErrorCode;

  constructor(code: RouterErrorCode, message: string) {
    super(message);
    this.name = 'ZuthRouterError';
    this.code = code;
    Object.setPrototypeOf(this, ZuthRouterError.prototype);
  }
}
