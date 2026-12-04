# Changelog

## 1.1.0

Tenant-aware sign-in for every Xclaim product. The root `@zuth/auth` API is unchanged.

- `@zuth/auth/tenant`: discovery client, public PKCE (S256) sign-in, and a callback that checks state, nonce, and tenant.
- `@zuth/auth/verify`: pinned-issuer RS256 access-token check, and HMAC webhook verification (`zuth-v1` and `legacy`).
- [docs/INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md) for product teams.
- [docs/MIGRATION_CHECKLIST.md](docs/MIGRATION_CHECKLIST.md) for frontend, backend, environment, and QA.
- [docs/DISCOVERY_CONTRACT.md](docs/DISCOVERY_CONTRACT.md) for web, iOS, and Android.
- `prepare` builds the package so a git install works before the npm publish.

## 1.0.0

- Initial release.
- Authentication (register, login, logout), OAuth/OIDC, MFA, and session helpers.
