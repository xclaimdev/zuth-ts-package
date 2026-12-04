# Integrating tenant-aware Zuth

This is the doc a product team follows to adopt `@zuth/auth` 1.1.0. It covers People Manager, ampro360, PulseConnect, ZiggyLearn, Orbit, and any later Xclaim app.

Use `@zuth/auth/tenant` in the browser (and in React Native). Use `@zuth/auth/verify` on the server. The root `@zuth/auth` class is unchanged and is only for the older password, MFA, and session calls.

Related docs:

- [MIGRATION_CHECKLIST.md](MIGRATION_CHECKLIST.md) is the short per-product list.
- [DISCOVERY_CONTRACT.md](DISCOVERY_CONTRACT.md) is the HTTP contract for iOS and Android.

## Prerequisites

Ask the Zuth admin for the following before you write code. Collect them per environment (dev, uat, prod). Store secrets in the server environment, never in the repo and never in a frontend bundle.

| Ask for | What you do with it |
| --- | --- |
| A public PKCE client per product and per platform (web, iOS, Android) | This is `clientId`. There is no client secret. |
| Exact redirect URIs | Include the dev localhost callback, the uat and prod web callbacks, and mobile app links. |
| Issuer URL for dev, uat, and prod | Becomes `ZUTH_ISSUER`. JWKS is always `{issuer}/oauth/jwks`. |
| Allowed audiences | The client ids that may appear in `aud`. Becomes `ZUTH_ALLOWED_AUDIENCES`, or your per-tenant client table. |
| Webhook signing secret, if this product receives Zuth events | Server-only. One secret per environment. |

Placeholder values, safe to copy into a sample env file:

```bash
# dev
ZUTH_ISSUER=https://zuth-dev.example
ZUTH_ALLOWED_AUDIENCES=web-dev-client,ios-dev-client,android-dev-client
ZUTH_WEBHOOK_SECRET=replace-with-the-server-secret

# uat
ZUTH_ISSUER=https://zuth-uat.example
ZUTH_ALLOWED_AUDIENCES=web-uat-client,ios-uat-client,android-uat-client

# prod
ZUTH_ISSUER=https://zuth.example
ZUTH_ALLOWED_AUDIENCES=web-prod-client,ios-prod-client,android-prod-client
```

Those host names and client ids are placeholders. Do not paste a real client secret, webhook secret, or private key into git, Slack, or a frontend env var.

Each environment has its own issuer and its own clients. A dev token must not verify in prod.

## Install

The package is version 1.1.0 and is not on npm yet. `prepare` builds it, so a git install compiles the SDK.

From the development branch, after this change is merged:

```bash
npm install github:xclaimdev/zuth-ts-package#dev
```

```json
{
  "dependencies": {
    "@zuth/auth": "github:xclaimdev/zuth-ts-package#dev"
  }
}
```

Pin a commit when you need a frozen build:

```bash
npm install github:xclaimdev/zuth-ts-package#<40-character-sha>
```

Tarball, if you cannot use a git dependency:

```bash
git clone https://github.com/xclaimdev/zuth-ts-package.git
cd zuth-ts-package
git checkout dev
npm ci
npm pack
```

That writes `zuth-auth-1.1.0.tgz`. In the product repo:

```bash
npm install ../zuth-ts-package/zuth-auth-1.1.0.tgz
```

After the npm publish:

```bash
npm install @zuth/auth@1.1.0
```

TypeScript should resolve the subpaths. `moduleResolution` of `bundler` or `node16` uses the `exports` map. Older `node` resolution uses `typesVersions`, which this package also sets.

Import the server entry only from backend code. `@zuth/auth/verify` uses Node `crypto`.

```typescript
import { discoverTenant, handleCallback, redirectToSignIn } from '@zuth/auth/tenant';
import { verifyAccessToken, verifyWebhook } from '@zuth/auth/verify';
```

## Web sign-in

The browser never holds a client secret. Discovery does not return a client id, a matched flag, or auth methods. A hit and a miss are both HTTP 200 with the same two fields: an opaque `loginTicket` and a `startUrl` on your own origin. Navigate there either way. Your server redirects to Zuth. Do not branch the UI on the discover body.

`issuer` is this environment's `ZUTH_ISSUER`. Authorize and token URLs must use that origin. The SDK rejects any other origin, including a hard-coded production host from a dev build.

When the page already knows its public client id (a workspace install, not a value parsed from discovery), start PKCE directly:

```typescript
import { redirectToSignIn } from '@zuth/auth/tenant';

const issuer = 'https://zuth-dev.example';
const tenantKey = slug;
sessionStorage.setItem('zuth.expected', JSON.stringify({ tenantKey, clientId }));

await redirectToSignIn({
  tenantKey,
  clientId,
  issuer,
  redirectUri: `${location.origin}/auth/callback`,
  authorizeUrl: `${issuer}/oauth/authorize`,
  tokenUrl: `${issuer}/oauth/token`,
  loginHint: email,
});
```

Email-first sign-in, where the browser must not learn the client id from discovery:

```typescript
import { bindDiscoveredClient, discoverTenant } from '@zuth/auth/tenant';

const issuer = 'https://zuth-dev.example';
const tenantKey = 'email';
sessionStorage.setItem('zuth.expected', JSON.stringify({ tenantKey }));

const discovery = await discoverTenant(
  { email }, // or { slug } or { inviteToken } — send exactly one
  {
    discoverUrl: 'https://your-api.example/api/v1/public/auth/discover',
    signIn: {
      tenantKey,
      issuer,
      redirectUri: `${location.origin}/auth/callback`,
    },
  },
);
location.assign(discovery.startUrl);
```

`signIn` stores the PKCE verifier, `state`, and `nonce`, and sends the challenge with the discover request. The result is still only `{ loginTicket, startUrl }`. On your start page, the server knows the client id. Bind it there and then go to Zuth:

```typescript
const state = new URL(location.href).searchParams.get('state') ?? '';
const authorizeUrl = await bindDiscoveredClient({
  state,
  clientId, // from your server session, not from the discover JSON
  authorizeUrl: `${issuer}/oauth/authorize`,
});
location.assign(authorizeUrl);
```

The challenge method is S256. The sign-in transaction expires after 10 minutes. Save the tenant before you leave the page. The callback must pass that same tenant and client id. Do not take them from the `state` query parameter.

Callback route:

```typescript
import { handleCallback, ZuthTenantError } from '@zuth/auth/tenant';

const expected = JSON.parse(sessionStorage.getItem('zuth.expected') ?? '{}');
const issuer = 'https://zuth-dev.example';

try {
  const tokens = await handleCallback({
    callbackUrl: location.href,
    tenantKey: expected.tenantKey,
    clientId: expected.clientId,
    issuer,
  });
  // tokens.accessToken, tokens.refreshToken, tokens.expiresIn
  // Hand the access token to your API on each call. The API verifies it.
} catch (error) {
  if (error instanceof ZuthTenantError) {
    // Send the person back to the sign-in form. Do not show error.code to them
    // if it would confirm whether an account exists.
  }
  throw error;
}
```

`handleCallback` rejects a missing or unknown state, a state stored for another tenant or client, an expired transaction, an authorization-response `iss` that is not the pinned issuer, and an `id_token` whose `nonce`, `iss`, or `aud` does not match. When `aud` is a list of more than one value, `azp` must be the tenant client. The token request is `application/x-www-form-urlencoded` with `grant_type=authorization_code`, `code`, `redirect_uri`, `client_id`, and `code_verifier`. It does not send `client_secret`.

### Token storage and refresh

Keep the access token in memory and send it as `Authorization: Bearer`. Access tokens are short-lived. Treat `expiresIn` as a hint and refresh a little before expiry, or refresh once when your API returns 401.

Prefer letting your API set an HttpOnly, Secure, SameSite cookie after the callback, so the browser JavaScript never stores the refresh token. If the SPA must hold tokens:

- Access token: memory, or `sessionStorage` if a reload must keep the session.
- Refresh token: do not use `localStorage`. Prefer `sessionStorage` only when there is no backend cookie.
- Clear both on sign-out.

Refresh against the same token URL, still as a public client:

```typescript
async function refreshAccessToken(refreshToken: string, clientId: string, tokenUrl: string) {
  const body = new URLSearchParams({
    grant_type: 'refresh_token',
    refresh_token: refreshToken,
    client_id: clientId,
  });
  const response = await fetch(tokenUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
    body,
  });
  if (!response.ok) {
    throw new Error('refresh failed');
  }
  return response.json() as Promise<{ access_token: string; refresh_token?: string; expires_in?: number }>;
}
```

Do not add `client_secret`. A refresh token is bound to the client id. Disabling or rotating that client signs the device out. The new access token is still untrusted in the browser. Your API runs `verifyAccessToken` on every request.

The root `Zuth` class can still call password login and MFA. New multi-tenant sign-in does not go through that class.

## Backend verification

`verifyAccessToken` checks the token. It does not call `/auth/me`, and it does not accept HS256.

Rules the SDK enforces:

- `iss` must equal `ZUTH_ISSUER` after normalizing a trailing slash. JWKS is fetched only from `{issuer}/oauth/jwks`.
- The header `alg` must be `RS256`. `HS256`, `none`, and anything else are rejected before any key fetch.
- The key is the JWK with that `kid`. A warm cache that lacks the kid is refetched once, and every kid of that issuer shares a 30 second refetch cooldown. A kid confirmed missing is remembered for the cache TTL (10 minutes), and that negative cache is capped. At most 16 issuers are cached.
- If the JWKS fetch fails, times out, or returns no usable keys, the last good key set is kept and served for up to 1 hour. An empty or invalid document never replaces a good cache. After that hour, verification fails closed.
- `aud` must equal a client id returned by `resolveAudience`. An empty list rejects the token.
- `organizationId` is required. `tenantId` or `organization.id` is accepted when every present value is the same string. If they disagree, verification fails.
- `exp` is required. `nbf` is checked when present. The default clock skew is 30 seconds, and it cannot be set above 300.

`ZUTH_ISSUER` and `ZUTH_ALLOWED_AUDIENCES` are your application's environment variables. The SDK does not read `process.env`. You pass `issuer` and a resolver.

`resolveAudience` receives the verified claims, including `organizationId`. Return that organization's current client id, and the previous id while a rotation overlap is open. If the organization has no client row, return an empty list. Do not substitute `ZUTH_ALLOWED_AUDIENCES` for an unknown organization. That env var is only for a product that still has one client per platform and has not split tenants yet.

```typescript
function allowedAudiences(): string[] {
  return (process.env.ZUTH_ALLOWED_AUDIENCES ?? '')
    .split(',')
    .map((value) => value.trim())
    .filter((value) => value.length > 0);
}
```

### NestJS guard

```typescript
import {
  CanActivate,
  ExecutionContext,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { verifyAccessToken, ZuthVerifyError } from '@zuth/auth/verify';

@Injectable()
export class ZuthAuthGuard implements CanActivate {
  constructor(private readonly tenants: { clientIdsFor(organizationId: string): Promise<string[]> }) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest();
    const header = String(request.headers.authorization ?? '');
    const token = header.startsWith('Bearer ') ? header.slice('Bearer '.length).trim() : '';
    if (!token) {
      throw new UnauthorizedException();
    }
    try {
      const claims = await verifyAccessToken(token, {
        issuer: process.env.ZUTH_ISSUER ?? '',
        resolveAudience: (tokenClaims) => this.tenants.clientIdsFor(tokenClaims.organizationId),
      });
      request.user = claims;
      request.organizationId = claims.organizationId;
      return true;
    } catch (error) {
      if (error instanceof ZuthVerifyError) {
        throw new UnauthorizedException();
      }
      throw error;
    }
  }
}

```

`clientIdsFor` returns `[]` when the organization has no client. That rejects the token. Put `ZuthAuthGuard` on every route that reads or writes tenant data. `/health` can stay open. Do not skip the guard for "internal" routes that still accept a user token.

The `allowedAudiences` helper above is only for a product that still has a single client per platform. Do not call it when the tenant lookup misses.

### Express middleware

```typescript
import type { NextFunction, Request, Response } from 'express';
import { verifyAccessToken, ZuthVerifyError } from '@zuth/auth/verify';

export async function zuthAuth(req: Request, res: Response, next: NextFunction) {
  const header = String(req.headers.authorization ?? '');
  const token = header.startsWith('Bearer ') ? header.slice('Bearer '.length).trim() : '';
  if (!token) {
    res.status(401).json({ error: 'unauthorized' });
    return;
  }
  try {
    const claims = await verifyAccessToken(token, {
      issuer: process.env.ZUTH_ISSUER ?? '',
      resolveAudience: () =>
        (process.env.ZUTH_ALLOWED_AUDIENCES ?? '')
          .split(',')
          .map((value) => value.trim())
          .filter((value) => value.length > 0),
    });
    res.locals.user = claims;
    res.locals.organizationId = claims.organizationId;
    next();
  } catch (error) {
    if (error instanceof ZuthVerifyError) {
      res.status(401).json({ error: 'unauthorized' });
      return;
    }
    next(error);
  }
}
```

This allow-list resolver is for a product that has not split clients per organization. Once it has, resolve the client id from `claims.organizationId` and return `[]` when that organization has no row. Returning both the current and previous client ids is how rotation stays seamless. A shared list must not accept a token for an organization that has no client binding.

## Organization and tenant scoping

After verification, the tenant is `claims.organizationId`. Use it on every query and write.

- A token for organization A is not a token for organization B, even when the same person belongs to both. They switch workspaces by opening the other workspace URL, which uses the other client.
- Do not choose the tenant from the email domain after sign-in. The domain was only an input to discovery.
- Do not treat `role`, `groups`, or `email` on the token as permission to cross organizations. Your app's own membership decides what they can do inside `organizationId`.
- If you cache the JWKS, call `resetJwksCache` only in tests. Production code should keep the SDK cache.

`claims.clientId` is the audience value that matched. `claims.raw` is the verified payload. Prefer the typed fields over reading `raw` for authorization.

## Webhooks

Verify the raw body bytes. Parsing JSON and stringifying it again changes the HMAC. In Express, mount this route with `express.raw({ type: 'application/json' })` before `express.json()`.

### zuth-v1 and legacy

`zuth-v1` is the default and the scheme to implement for new deliveries:

- HMAC-SHA256 over the UTF-8 string `{unixSeconds}.{rawBody}`.
- `X-Zuth-Signature: v1={lowercase hex}` (a bare hex digest is also accepted).
- `X-Zuth-Timestamp`: unix seconds.
- The event type is `type`, `event`, or `eventType` on the signed JSON. The delivery id is `id`, `eventId`, or `deliveryId` on that JSON. `X-Zuth-Event` and `X-Zuth-Delivery` are not signed and are ignored.
- Replay window 300 seconds, plus 30 seconds of clock skew. The replay key is the signature, plus the body id when the body has one.
- `secret` may be `[current, previous]` while you rotate. At most two. Signing uses the first.

`legacy` is the zuth-backend sender that still signs the raw body into `X-Webhook-Signature` and does not send a timestamp. It is opt-in: `scheme: 'legacy'` and `allowLegacyScheme: true`. The SDK warns once. It will be removed in `@zuth/auth` 1.3.0 on 2026-06-30, after zuth-backend sends `zuth-v1`.

Legacy has no replay protection unless the signed body contains an id. An identical body with no id can be submitted again. Do not read the event name from `X-Webhook-Event`. Do not verify a failed request a second time with the other scheme.

```typescript
import { redisReplayStore, verifyWebhook, ZuthVerifyError } from '@zuth/auth/verify';
import Redis from 'ioredis';

const redis = new Redis(process.env.REDIS_URL);
const replayStore = redisReplayStore({
  async setIfAbsent(key, ttlMs) {
    const result = await redis.set(key, '1', 'PX', ttlMs, 'NX');
    return result === 'OK';
  },
});

export async function zuthWebhook(req: Request, res: Response) {
  const raw = Buffer.isBuffer(req.body) ? req.body : null;
  if (!raw) {
    res.status(400).json({ error: 'raw body required' });
    return;
  }
  try {
    const event = await verifyWebhook(raw, req.headers, {
      secret: [process.env.ZUTH_WEBHOOK_SECRET ?? '', process.env.ZUTH_WEBHOOK_SECRET_PREVIOUS ?? ''].filter(Boolean),
      replayStore,
    });
    if (event.eventType === 'user.deactivated' || event.eventType === 'membership.removed') {
      // Suspend or remove that membership. Do not delete the person from other organizations.
    } else if (event.eventType === 'domain.lapsed') {
      // Stop new joins that relied on that domain. Existing members keep access.
    } else if (event.eventType === 'client.disabled') {
      // Reject new sign-in for that client and end sessions tied to it.
    }
    res.status(204).end();
  } catch (error) {
    if (error instanceof ZuthVerifyError) {
      const status = error.code === 'webhook_body' ? 400 : 401;
      res.status(status).json({ error: 'invalid webhook' });
      return;
    }
    throw error;
  }
}
```

`memoryReplayStore()` is the default when you omit `replayStore`. It lives in one process, it is wiped on restart, and it does not protect a second instance. Use it in tests and on a single local process. Any deployed API with more than one instance needs a shared store such as the Redis adapter above.

Do the membership change only after `verifyWebhook` returns. A bad signature, a stale timestamp, or a replay must not change data. The event name you act on is `event.eventType` from the body, not a header.

| Event | What the product should do |
| --- | --- |
| `user.deactivated` | Suspend the user inside that organization within a minute. |
| `membership.removed` | Remove that organization membership. Leave other organizations alone. |
| `domain.lapsed` | Stop new domain-based joins. Do not kick existing members solely because the domain lapsed. |
| `client.disabled` | Stop sign-in for that client and drop sessions whose tokens were issued to it. |

`event.data` is the envelope's `data` field when the body has one, otherwise the whole JSON body. `event.eventType` and `event.deliveryId` come only from the signed body.

## Error codes

Show people a generic sign-in or "unauthorized" message. Log the `code` on the server. Do not log the token, the authorization code, or the webhook secret.

### ZuthTenantError (`@zuth/auth/tenant`)

| `code` | Meaning | What to do |
| --- | --- | --- |
| `discovery_invalid_input` | Missing discover URL, or not exactly one of email, slug, invite token. | Fix the caller. |
| `discovery_failed` | Discover endpoint was down, non-JSON, or had no login ticket and start URL. A generic miss is not this error. | Retry later. Show a generic failure. |
| `invalid_url` | A URL was not https (localhost http is allowed), `startUrl` left the discover origin, or authorize/token left the issuer origin. | Fix configuration. |
| `storage_unavailable` | `sessionStorage` or `window` was missing. | Pass `storage`, or call `redirectToSignIn` in the browser. |
| `public_client_only` | A client secret was about to be sent. | Remove it. |
| `state_mismatch` | Callback state was missing or not one this browser stored. | Restart sign-in. |
| `tenant_mismatch` | State belonged to another tenant, client, or issuer, or the id_token `iss`, `aud`, or `azp` did not match. | Restart sign-in. Do not exchange the code. |
| `nonce_mismatch` | id_token nonce did not match, or the id_token was missing. | Restart sign-in. Set `requireNonce: false` only if the token endpoint truly returns no id_token. |
| `transaction_expired` | More than 10 minutes passed before the callback. | Restart sign-in. |
| `token_exchange_failed` | Token endpoint rejected the code or returned no access token. | Restart sign-in. |
| `oauth_error` | The callback had `error=`, or the callback URL was unusable. | Restart sign-in. |

### ZuthVerifyError (`@zuth/auth/verify`)

| `code` | Meaning | HTTP |
| --- | --- | --- |
| `config_invalid` | Issuer or audience resolver missing, or skew out of range. | 500, fix the service config. |
| `issuer_invalid` | `ZUTH_ISSUER` is not an https URL (localhost http is allowed). | 500, fix the env var. |
| `issuer_mismatch` | Token `iss` is not the pinned issuer. No outbound call is made to that host. | 401 |
| `algorithm_rejected` | `alg` was not `RS256` (`HS256` and `none` included). | 401 |
| `kid_missing` | No `kid` header. | 401 |
| `unknown_kid` | Kid was not in the pinned JWKS. A repeat inside the cooldown does not fetch again. | 401 |
| `jwks_unavailable` | Pinned JWKS could not be fetched and there is no good key set younger than 1 hour. | 401 or 503 if your issuer is down. |
| `signature_invalid` | RSA signature did not match the pinned key. | 401 |
| `token_malformed` | Not a compact JWT. | 401 |
| `token_expired` | Missing or past `exp`, beyond skew. | 401 |
| `token_not_yet_valid` | `nbf` is still in the future, beyond skew. | 401 |
| `audience_mismatch` | `aud` is not a client id the resolver returned. | 401 |
| `organization_missing` | No `organizationId`, `tenantId`, or `organization.id`. | 401 |
| `organization_mismatch` | Those organization claims disagree. | 401 |
| `webhook_config` | Secret missing, more than two secrets, an unknown scheme, or `legacy` without `allowLegacyScheme`. | 500, fix the env var. |
| `webhook_signature` | HMAC did not match. | 401 |
| `webhook_timestamp` | Timestamp missing or outside the replay window. | 401 |
| `webhook_replay` | This signature or delivery id was already accepted. | 401 |
| `webhook_body` | Body was not the raw bytes, or not JSON, after a valid signature. | 400 |

## Security

Do:

- Use a public PKCE client in every frontend and mobile app.
- Pin `ZUTH_ISSUER` per environment and fetch keys only from that issuer's `/oauth/jwks`.
- Require RS256, `aud`, and `organizationId`.
- Scope every data access by `organizationId`.
- Keep access tokens short. Refresh with the public client, then verify the new access token on the API.
- Verify webhooks on the raw body and ignore replays.
- Log error codes and organization ids, not tokens or secrets.

Do not:

- Put a client secret, webhook secret, or private key in a frontend, a mobile binary, or a `VITE_` / public env var.
- Accept HS256, `none`, or a shared `JWT_SECRET` as proof of a Zuth access token.
- Trust `role` or any other claim as authority to act in a different organization. Your membership tables decide authorization inside the token's organization.
- Call `/auth/me`, or any URL taken from the token, to decide the token is real.
- Derive the JWKS host from the token `iss`.
- Show a different discovery error for an unknown domain than for a known one, and do not return tenant names from discovery.
- Turn a long clock skew into a way to accept expired tokens. The SDK caps skew at 300 seconds. Leave the default at 30.

## Mobile

iOS and Android do not use this npm package. They call the same discover endpoint and the same PKCE steps. Follow [DISCOVERY_CONTRACT.md](DISCOVERY_CONTRACT.md): one of `email`, `slug`, or `inviteToken`; the same `{ loginTicket, startUrl }` response for a hit and a miss; S256; `state` and `nonce` bound to the tenant and client; token exchange with `code_verifier` and no secret.

Register each app's https app link (prefer that over a custom scheme) on every tenant client. A refresh token from the old shared client will not work after the client id changes, so plan one re-sign-in. The API's allowed audience list must include the mobile client ids, or the per-tenant client those apps now use.

## Migrating from the old SDK

The root export still loads:

```typescript
import { Zuth } from '@zuth/auth';
```

Password login, MFA, and session calls on that object keep working. Sign-in that chooses a tenant moves to `@zuth/auth/tenant`. Token checks move to `@zuth/auth/verify`.

Remove these patterns:

| Old | Replacement |
| --- | --- |
| One `VITE_ZUTH_CLIENT_ID` for every tenant | `discoverTenant` returns a ticket and a same-origin start URL. The server chooses the client. |
| `client_secret` in the browser or mobile app | Public PKCE. Delete the secret from the client. |
| HS256 with `ZUTH_JWT_SECRET` or `JWT_SECRET` | `verifyAccessToken`. `algorithm_rejected` is the expected result for an HS256 token. |
| Trusting a token because `GET /auth/me` returned 200 | Verify the JWT. `/auth/me` can still load a profile after the token is verified. It is not the check. |
| JWKS or userinfo URL built from the token `iss` | `ZUTH_ISSUER` only. |
| `aud` ignored, or one global audience for every tenant | `resolveAudience` returns the client id for `claims.organizationId`. |
| Webhook JSON re-serialized before the HMAC | Pass the raw body to `verifyWebhook`. |

Roll out on dev first. Keep the current production organization's client on the allow-list until that tenant has signed in through the new path. A user in two organizations is covered by the checklist: each workspace has its own client, and the other workspace's token is 401.
