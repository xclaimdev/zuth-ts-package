@zuth/auth 1.1.0 is how Xclaim products sign people into the right organization. People Manager, ampro360, PulseConnect, ZiggyLearn, Orbit, and later apps should use it instead of one global client and a shared secret.

The browser discovers a public client and signs in with PKCE. The API checks the access token itself: pinned issuer, RS256 only, audience equal to that tenant's client, and organizationId required. Webhooks are HMAC-signed. HS256 and the "/auth/me" fallback are not part of this check. The existing root package API still works.

Each product's web and API owners need to act before multi-tenant login ships. Ask Zuth admin for a public client per app and platform, register redirect URIs, and set ZUTH_ISSUER and ZUTH_ALLOWED_AUDIENCES for dev, uat, and prod. Do not put a client secret in a frontend.

The package is not on npm yet. The guide shows a git install and a tarball.

Guide: https://github.com/xclaimdev/zuth-ts-package/blob/cursor/tenant-aware-sdk-62f5/docs/INTEGRATION_GUIDE.md
Checklist: https://github.com/xclaimdev/zuth-ts-package/blob/cursor/tenant-aware-sdk-62f5/docs/MIGRATION_CHECKLIST.md
Pull request: https://github.com/xclaimdev/zuth-ts-package/pull/1
