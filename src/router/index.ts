/**
 * Server-side Zuth router client. Importing this module in a browser throws.
 * The issuance key stays in `ZUTH_ISSUANCE_KEY` on the product backend.
 *
 * @packageDocumentation
 */

const browserGlobal = globalThis as { window?: unknown; document?: unknown };
if (browserGlobal.window !== undefined || browserGlobal.document !== undefined) {
  throw new Error(
    '@zuth/auth/router is server-only and cannot be imported in a browser. It reads ZUTH_ISSUANCE_KEY.',
  );
}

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
