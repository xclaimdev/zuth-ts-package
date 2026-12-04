# Per-product migration checklist

Use this for People Manager, ampro360, PulseConnect, ZiggyLearn, Orbit, and any later product. The steps are in [INTEGRATION_GUIDE.md](INTEGRATION_GUIDE.md). Do one environment at a time: dev, then uat, then prod.

## Frontend

- [ ] Remove the client secret from the web app, mobile app, and every `VITE_` / `NEXT_PUBLIC_` / bundled env var.
- [ ] Replace the single global client id with `discoverTenant`. The response is only `loginTicket` and `startUrl`. Do not branch on a client id, a matched flag, or auth methods.
- [ ] Start sign-in with `redirectToSignIn` or `startSignIn` when the page already knows its public client id. Pass `issuer`. Authorize and token URLs must be on that origin.
- [ ] Save `tenantKey` and `clientId` before the redirect. The callback passes those values into `handleCallback`. It does not read the tenant out of the `state` parameter.
- [ ] Keep the access token in memory, or in a session cookie your API sets. Do not put a refresh token in `localStorage`.
- [ ] On refresh, call the token endpoint as a public client (`grant_type=refresh_token`, `client_id`, no secret), then keep using the API. The API still verifies every access token.

## Backend

- [ ] Verify access tokens with `verifyAccessToken` from `@zuth/auth/verify`. Map `ZuthVerifyError` to 401.
- [ ] Set `issuer` from `ZUTH_ISSUER`. Do not build a JWKS URL from the token `iss`.
- [ ] `resolveAudience` returns that organization's client id (and the previous id during rotation). A fixed product can return `ZUTH_ALLOWED_AUDIENCES` until it has per-tenant clients.
- [ ] Scope every query and write by `claims.organizationId`. Do not authorize from `role`, `email`, or the email domain.
- [ ] Delete the HS256 shared-secret check and the `/auth/me` fallback.
- [ ] Webhook route reads the raw body, verifies it, then acts on the event type in the body. Pass `replayStore` from Redis (or another shared store) when more than one instance runs. `legacy` is opt-in, has no replay protection without a body id, and is removed in 1.3.0 (2026-06-30). `user.deactivated` and `membership.removed` remove access. `domain.lapsed` stops new domain joins. `client.disabled` ends sessions for that client.

## Environment

- [ ] `ZUTH_ISSUER` is the placeholder or real issuer for this environment only (dev, uat, prod differ).
- [ ] `ZUTH_ALLOWED_AUDIENCES` lists the public client ids for this app's platforms. No secrets in the list.
- [ ] `ZUTH_WEBHOOK_SECRET` is set on the server only, per environment.
- [ ] Redirect URIs for this environment are registered on the Zuth client, including localhost for dev.
- [ ] Nothing in the repo or the frontend bundle is a client secret, webhook secret, or private key.

## QA

- [ ] A member of a known organization can sign in on dev and call a guarded route.
- [ ] A user in two organizations, opening each workspace URL, gets a token whose `aud` and `organizationId` match that workspace. Tenant A's token is 401 on tenant B's data.
- [ ] An email at a domain that is not a customer gets the same discovery JSON as a hit (`loginTicket` and `startUrl` only) and does not see another customer's name or client id.
- [ ] A token with a foreign `iss`, the wrong `aud`, `alg` `HS256` or `none`, or no `organizationId` is 401, and the API does not call the foreign host.
- [ ] An expired token is 401. A refresh returns a new access token that still passes the check.
- [ ] A signed `user.deactivated` webhook suspends the user. A replay of the same `zuth-v1` delivery is rejected. A bad signature is rejected and does not change data.
- [ ] Sign-in still works for the current production organization after the change (no lockout on the shared client during migration).
