@zuth/auth 2.0.0 is how Xclaim products sign people into the right organization. The browser sends one public router client and a login ticket the product server got from Zuth. It does not call discover, redeem, start, or callback-client. After the code exchange, the tenant client id is the access token `aud`. Refresh sends that `aud` as `client_id`.

People Manager, ampro360, PulseConnect, ZiggyLearn, Orbit, and later apps should use this instead of one global client and a shared secret. The API still checks the access token itself: pinned issuer, RS256 only, audience equal to that tenant's client, and organizationId required. Webhooks are HMAC-signed. The existing root package API still works for the old password and MFA calls.

Each product's server must set `ZUTH_ISSUANCE_KEY` and call `assertIssuanceKey()` at boot. The key is not logged and is not a frontend variable. Zuth Manager stores only the SHA-256 on the `RouterClient` row. Ask Zuth admin for the router client id and the exact redirect URLs for dev, uat, and prod.

The package is not on npm yet. The guide shows a git install and a tarball.

Guide: docs/INTEGRATION_GUIDE.md
Router migration: docs/ROUTER_MIGRATION.md
Zuth Manager: docs/ZUTH_MANAGER.md
