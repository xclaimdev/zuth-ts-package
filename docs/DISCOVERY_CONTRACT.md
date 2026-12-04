# Zuth tenant discovery contract

This is the request and response shared by Orbit web, Orbit's API, and the iOS and Android apps. The TypeScript SDK implements it in `@zuth/auth/tenant`. A hit and a miss use the same HTTP status and the same fields. The response never includes a client id, an auth method, or a tenant name.

## Request

`POST {discoverUrl}`

`Content-Type: application/json`

Send exactly one of these fields:

| Field | When |
| --- | --- |
| `email` | The person typed a work email. The app uses the domain. |
| `slug` | The person opened a workspace URL such as `/w/:slug`. |
| `inviteToken` | The person opened an invite link. |

```json
{ "email": "ada@xejet.com" }
```

```json
{ "slug": "xejet" }
```

```json
{ "inviteToken": "invite-token" }
```

The endpoint is rate-limited by the app. The SDK does not retry.

## Response

HTTP 200 for both a hit and a generic miss. The JSON is the same shape either way. Spend the same work on both paths so timing does not reveal a customer.

```json
{
  "loginTicket": "opaque-short-lived-ticket",
  "startUrl": "https://orbit.example/api/v1/public/auth/start"
}
```

| Field | Required | Meaning |
| --- | --- | --- |
| `loginTicket` | yes | Opaque. The client does not parse it. Aliases: `login_ticket`. |
| `startUrl` | yes | URL on the same origin as the discover endpoint. The client navigates here. Aliases: `start_url`. |

The server's start route reads the ticket and responds with a redirect to that tenant's Zuth authorize URL, or to the shared client on a miss. The client id is visible on that redirect. It is not a field of this JSON, so a script cannot enumerate tenants from the discover body.

Do not return `clientId`, `matched`, `fallback`, `methods`, `organizationName`, `tenantName`, or `workspaceName`. The SDK drops those fields if a server sends them. A body that has a client id but no ticket is a failure, not a miss.

`startUrl` must stay on the discover origin. The SDK rejects any other origin.

A miss is not an HTTP error. HTTP 4xx and 5xx are failures, not misses.

If the client is going to exchange the code itself, it sends `codeChallenge`, `codeChallengeMethod` (`S256`), `state`, `nonce`, and `redirectUri` in the same POST. The server copies those onto the authorize redirect. It does not invent a new state.

## What the client does next

1. Keep the tenant key the UI already had (the slug, or a fixed key when the person typed an email). Do not take a client id from this response.
2. Navigate to `startUrl`.
3. The start route redirects to `{pinnedIssuer}/oauth/authorize` with the stored PKCE challenge. Authorize and token URLs must use the app's pinned issuer origin.
4. On the callback, load the stored transaction by `state`. Reject it when the tenant key, client id, or issuer does not match the page that started sign-in. Exchange the code with `code_verifier` and no secret. Reject an `id_token` whose `nonce`, `iss`, or `aud` does not match. When `aud` lists more than one value, `azp` must be the tenant client. If the callback includes RFC 9207 `iss`, it must equal the pinned issuer.

## Token check (server)

The app backend, not the browser, verifies the access token:

- Pinned issuer from configuration.
- JWKS only from `{issuer}/oauth/jwks`.
- RS256, key selected by `kid`, one refetch when the kid is new, with a 30 second cooldown shared by every kid of that issuer. A fetch error keeps the last good keys for up to 1 hour.
- `aud` equals that tenant's client id.
- `organizationId` is present (`tenantId` or `organization.id` counts when they agree).
- `exp` and `nbf`, with a few seconds of clock skew.

## Webhooks

`zuth-v1` (SDK default), until the Zuth sender lands a different header map:

- HMAC-SHA256 over the UTF-8 string `{unixSeconds}.{rawBody}`.
- `X-Zuth-Signature: v1={lowercase hex}`.
- `X-Zuth-Timestamp: {unixSeconds}`.
- The event type and delivery id come from the signed JSON (`type` / `event` / `eventType`, and `id` / `eventId` / `deliveryId`). Do not trust `X-Zuth-Event` or `X-Zuth-Delivery`.
- Reject timestamps outside 300 seconds (30 seconds of skew) and reject a repeated signature.

The older raw-body HMAC (`X-Webhook-Signature`, no timestamp) is `scheme: 'legacy'` plus `allowLegacyScheme: true`. It has no replay protection unless the body contains an id. It is removed in `@zuth/auth` 1.3.0 on 2026-06-30. Do not try both schemes on one request. The default in-memory replay store is single-process only; pass a shared store such as `redisReplayStore` when more than one instance verifies deliveries.
