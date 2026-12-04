# Per-product migration checklist

Use this for People Manager, ampro360, PulseConnect, ZiggyLearn, Orbit, and any later product. The steps are in [INTEGRATION_GUIDE.md](INTEGRATION_GUIDE.md). Do one environment at a time: dev, then uat, then prod.

## Frontend

- [ ] Remove the client secret from the web app, mobile app, and every `VITE_` / `NEXT_PUBLIC_` / bundled env var.
- [ ] Stop calling product discover, redeem, start, and callback-client. The public client id is the router client id for this environment.
- [ ] Start sign-in with `redirectToSignIn` or `startSignIn`. Pass `issuer`, the router `clientId`, and the `loginTicket` from the server. Authorize and token URLs must be on that origin.
- [ ] Save `tenantKey` and the router `clientId` before the redirect. The callback passes those values into `handleCallback`. It does not read the tenant out of the `state` parameter.
- [ ] Keep the access token in memory, or in a session cookie your API sets. Do not put a refresh token in `localStorage`.
- [ ] On refresh, call `refreshAccessToken` (or `oauth.refreshToken(refreshToken, accessToken)`). `client_id` is the access token `aud`. No secret. The API still verifies every access token.

## Backend

- [ ] Verify every access token with `verifyAccessToken` from `@zuth/auth/verify` (RS256, pinned issuer, `aud` / `azp`). Do not trust `audienceClientId` from the browser. The browser `id_token` decode is not a signature check. Map `ZuthVerifyError` to 401.
- [ ] Set `issuer` from `ZUTH_ISSUER`. Do not build a JWKS URL from the token `iss`.
- [ ] `resolveAudience` returns that organization's client id (and the previous id during rotation). A fixed product can return `ZUTH_ALLOWED_AUDIENCES` until it has per-tenant clients.
- [ ] Scope every query and write by `claims.organizationId`. Do not authorize from `role`, `email`, or the email domain.
- [ ] Delete the HS256 shared-secret check and the `/auth/me` fallback.
- [ ] Webhook route reads the raw body, verifies it, then acts on the event type in the body. Pass `replayStore` from Redis (or another shared store) when more than one instance runs. `legacy` is opt-in, has no replay protection without a body id, and is removed in 1.3.0 (2026-06-30). `user.deactivated` and `membership.removed` remove access. `domain.lapsed` stops new domain joins. `client.disabled` ends sessions for that client.

## Environment

- [ ] `ZUTH_ISSUANCE_KEY` is set on the server. Boot calls `assertIssuanceKey()` or `createRouterClient()`. `ZUTH_ENV` is `development` or `test` only on those environments. The issuer is `https` outside those two. The key is not in the repo, the frontend, or logs. `@zuth/auth/router` is not imported by the browser.
- [ ] `ZUTH_ISSUER` is the issuer for this environment only (dev, uat, prod differ).
- [ ] `ZUTH_ALLOWED_AUDIENCES` lists the public client ids for this app's platforms. No secrets in the list.
- [ ] `ZUTH_WEBHOOK_SECRET` is set on the server only, per environment.
- [ ] Redirect URIs for this environment are registered on the Zuth client, including localhost for dev.
- [ ] Nothing in the repo or the frontend bundle is a client secret, webhook secret, or private key.

## QA

- [ ] A member of a known organization can sign in on dev and call a guarded route.
- [ ] A user in two organizations, opening each workspace URL, gets a token whose `aud` and `organizationId` match that workspace. Tenant A's token is 401 on tenant B's data.
- [ ] A known tenant address and an unknown address both receive a login ticket and the same sign-in page. Neither response contains another customer's client id.
- [ ] A token with a foreign `iss`, the wrong `aud`, `alg` `HS256` or `none`, or no `organizationId` is 401, and the API does not call the foreign host.
- [ ] An expired token is 401. A refresh returns a new access token that still passes the check.
- [ ] A signed `user.deactivated` webhook suspends the user. A replay of the same `zuth-v1` delivery is rejected. A bad signature is rejected and does not change data.
- [ ] Sign-in still works for the current production organization after the change (no lockout on the shared client during migration).
