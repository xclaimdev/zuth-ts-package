/**
 * Server-side Zuth router client. Do not import this from browser code.
 * The issuance key stays in `ZUTH_ISSUANCE_KEY` on the product backend.
 *
 * @packageDocumentation
 */

export { ZuthRouterError } from './errors';
export type { RouterErrorCode } from './errors';
export {
  assertIssuanceKey,
  createRouterClient,
  isRelaxedRuntime,
  issuanceKeyHeader,
  issueLoginTicket,
  readIssuanceKey,
} from './issuance';
export type { LoginTicketRequest, RouterClientOptions } from './issuance';
