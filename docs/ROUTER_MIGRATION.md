# Router migration (2.0.0)

`@zuth/auth` 2.0.0 removes the calls that let a browser learn a tenant client id before the person proves they own the address. Those calls are the product discover endpoint, its redeem step, the product start route that puts a tenant `client_id` on the authorize redirect, and the callback-client lookup.

The replacement is the Zuth router flow. One public router client id per product and environment. The product backend asks Zuth for a login ticket. The browser only ever sends that router client id. After the code exchange, `aud` and `azp` are the tenant client (or the router's default client).

## What was removed

| 1.1.0 | 2.0.0 |
| --- | --- |
| `discoverTenant` / `DiscoveryClient` | Do not call product discover. |
| `createDiscoveredSignIn`, `bindDiscoveredClient`, `discardSignIn` | The server calls `issueLoginTicket`. The browser calls `startSignIn` with the returned `ticket`. |
| Product `POST .../auth/discover`, redeem, `.../auth/start`, callback-client | Delete these routes when the product moves. Do not keep them as a fallback. |
| Refresh `client_id` chosen by the caller | `client_id` is the access token `aud`. |

`Zuth.oauth.refreshToken` now takes `(refreshToken, accessToken)`. The second argument is the access token, not a client id.

## Boot

On the product server, call `assertIssuanceKey()` or `createRouterClient()` before the process accepts traffic. `@zuth/auth/router` throws as soon as it is imported in a browser (`window` or `document`). Do not import it from frontend code.

`ZUTH_ISSUANCE_KEY` is the raw issuance key (at least 32 bytes). Zuth stores only its SHA-256. The SDK does not log the key. Outside development and test, a missing or short key throws at that boot call. Only `ZUTH_ENV` selects the runtime: `development` or `test` may omit the key at boot. `NODE_ENV` is not read. If `ZUTH_ENV` is unset, the process is treated as production.

`createRouterClient` also refuses an issuer that is not `https` outside development and test. `http://127.0.0.1` is allowed only when `ZUTH_ENV` is `development` or `test`.

`issueLoginTicket` still requires the key at call time, including in development. A request cannot be authenticated without it.

## Sign-in

1. The browser, or the product backend, creates PKCE S256, `state`, and `nonce`. The verifier stays where the token request will run.
2. The product backend calls `issueLoginTicket` with the router `clientId`, the registered `redirectUri`, `loginHint`, `endUserIp`, and the PKCE challenge. `endUserIp` is the person's public IPv4, as the product observed it. Carrier-grade NAT (`100.64.0.0/10`) is accepted. Loopback, link-local, the other private ranges, and IPv6 are refused. An IPv4-mapped address (`::ffff:203.0.113.10`) is sent as `203.0.113.10`. Do not send `127.0.0.1`. The SDK posts `{issuer}/oauth/login-ticket` with `X-Zuth-Issuance-Key` and `redirect: 'error'`. The header is attached only when the URL is on the configured issuer origin.
3. The browser calls `startSignIn` / `redirectToSignIn` with the router `clientId`, the same issuer, and `loginTicket`. The authorize URL carries `login_ticket`. It does not carry a tenant client id.
4. `handleCallback` exchanges the code with the router `client_id` and `code_verifier`. No client secret. It reads `aud` from the `id_token` payload so the browser can store which client the refresh grant must send. That decode is not a signature check. Product APIs must verify every access token with `verifyAccessToken` from `@zuth/auth/verify`: RS256 only, issuer pinned to `ZUTH_ISSUER`, and `aud` / `azp` equal to the tenant client. Do not trust `audienceClientId` (or any other claim) that the browser sends to the API.
5. `refreshAccessToken` sends `client_id` equal to the access token `aud`. One refresh is in flight per refresh token in the process. A second tab that presents the same refresh token after the first has rotated it revokes the family. Replace the stored refresh token with the new one.

## Refresh

```typescript
import { refreshAccessToken } from '@zuth/auth/tenant';

const next = await refreshAccessToken({
  refreshToken,
  accessToken,
  issuer,
  tokenUrl: `${issuer}/oauth/token`,
});
```

Do not pass the router client id on refresh. Zuth rejects it. A missing or wrong `client_id` does not rotate the token. After a reuse error, drop the session.

## Legacy authorize

zuth-backend still accepts `/oauth/authorize?client_id={application}` until `ZUTH_LEGACY_AUTHORIZE_UNTIL`. New sign-in from Orbit, People Manager, ReqSys, and ampro360 uses the router. Do not add new callers of the legacy client id.
