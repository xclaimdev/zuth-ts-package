# Changelog

## 2.0.0

Router sign-in. Products send one public router client. The tenant client id is the access token `aud` after the code exchange.

- `@zuth/auth/router` reads `ZUTH_ISSUANCE_KEY` and posts `POST {issuer}/oauth/login-ticket` with `X-Zuth-Issuance-Key`. The header is sent only to the configured issuer origin, with `redirect: 'error'`. The key is never logged. `assertIssuanceKey()` / `createRouterClient()` fail closed at boot outside development and test when the key is missing or shorter than 32 bytes. Development and test are `ZUTH_ENV` only. `NODE_ENV` is not read. `createRouterClient` refuses a non-https issuer outside those two values. Importing the router entry in a browser throws.
- `issueLoginTicket` accepts a public IPv4 address and carrier-grade NAT (`100.64.0.0/10`). Loopback, link-local, other private ranges, and IPv6 are refused. `::ffff:` IPv4-mapped addresses are unwrapped.
- Product APIs verify access tokens with `@zuth/auth/verify`. `audienceClientId` from the browser is not a substitute, and the browser `id_token` decode is not a signature check.
- Removed `discoverTenant`, `DiscoveryClient`, `createDiscoveredSignIn`, `bindDiscoveredClient`, and `discardSignIn`. Product discover, redeem, start, and callback-client calls are not part of this SDK. See [docs/ROUTER_MIGRATION.md](docs/ROUTER_MIGRATION.md).
- `startSignIn` takes the router `clientId` and the opaque `loginTicket`.
- Refresh sends `client_id` equal to the access token `aud`. `Zuth.oauth.refreshToken(refreshToken, accessToken)` and `refreshAccessToken` both do this, and they single-flight one refresh per token in the process.
- [docs/ZUTH_MANAGER.md](docs/ZUTH_MANAGER.md) is the note for inserting `RouterClient` rows.

## 1.1.0

Tenant-aware sign-in for every Xclaim product. The root `@zuth/auth` API is unchanged. The root client is the legacy password and MFA helper. New sign-in uses the subpath exports.

- `@zuth/auth/tenant`: discovery returns an opaque login ticket and a same-origin start URL. Hit and miss share that shape. Public PKCE (S256). The callback checks state, nonce, tenant, issuer, and audience.
- Authorize and token URLs must use the pinned issuer origin.
- `@zuth/auth/verify`: pinned-issuer RS256 access-token check. After a JWKS error, the last good keys are served for up to one hour. Unknown-kid refetches share a 30 second cooldown per issuer, and the cache is size-capped.
- Webhook event type and delivery id are taken from the signed body. `secret` accepts the current secret and the previous one during rotation. `redisReplayStore` is the shared replay adapter. The in-memory store is single-process only.
- The `legacy` webhook scheme is opt-in (`allowLegacyScheme`), warns once, has no replay protection unless the body contains an id, and will be removed in 1.3.0 on 2026-06-30.
- [docs/INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md) for product teams.
- [docs/MIGRATION_CHECKLIST.md](docs/MIGRATION_CHECKLIST.md) for frontend, backend, environment, and QA.
- [docs/DISCOVERY_CONTRACT.md](docs/DISCOVERY_CONTRACT.md) for web, iOS, and Android.
- `prepare` builds the package so a git install works before the npm publish.

## 1.0.0

- Initial release.
- Authentication (register, login, logout), OAuth/OIDC, MFA, and session helpers.
