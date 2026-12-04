# Changelog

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
