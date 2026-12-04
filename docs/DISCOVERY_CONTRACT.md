# Zuth tenant discovery contract

This is the request and response shared by Orbit web, Orbit's API, and the iOS and Android apps. The TypeScript SDK implements it in `@zuth/auth/tenant`. A hit and a miss use the same HTTP status and the same fields. The response never includes a tenant name.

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

HTTP 200 for both a hit and a generic miss.

```json
{
  "clientId": "tenant-or-fallback-client-id",
  "authorizeUrl": "https://service.zuthspace.com/oauth/authorize",
  "tokenUrl": "https://service.zuthspace.com/oauth/token",
  "issuer": "https://service.zuthspace.com",
  "methods": ["OTP", "SSO", "PASSWORD"],
  "matched": true
}
```

| Field | Required | Meaning |
| --- | --- | --- |
| `clientId` | yes | Public PKCE client. On a miss this is the shared fallback client. |
| `authorizeUrl` | no | Hint for the Zuth authorize endpoint. May also be sent as `hints.authorizeUrl`. |
| `tokenUrl` | no | Hint for the token endpoint. |
| `issuer` | no | Hint only. Token checks use the app's pinned issuer, not this value. |
| `methods` | no | `OTP`, `SSO`, `PASSWORD`, or a future method. |
| `matched` | no | `false` on a generic miss. Omitted on a hit. |
| `fallback` | no | `true` is also a generic miss when `matched` is omitted. |

Snake-case aliases `client_id`, `authorize_url`, and `token_url` are accepted by the SDK.

Do not return `organizationName`, `tenantName`, `workspaceName`, or any other tenant label. The SDK drops those fields if a server sends them.

A miss is not an HTTP error. HTTP 4xx and 5xx are failures, not misses.

During migration, a tenant that still uses the shared client sets `matched: true` so the SDK does not treat that client id as a miss.

## What the client does next

1. Keep `clientId` and the tenant key the UI already had (the slug, or the client id when the person typed an email).
2. Start PKCE S256 against `authorizeUrl` with that `clientId`. Send `state`, `nonce`, `code_challenge`, and `code_challenge_method=S256`. Do not send a client secret.
3. Store `state`, `nonce`, and the code verifier with that tenant key and client id.
4. On the callback, load the stored transaction by `state` and reject it when the tenant key or client id does not match the page that started sign-in. Then exchange the code with `code_verifier` and no secret. Reject an `id_token` whose `nonce` or `aud` does not match.

## Token check (server)

The app backend, not the browser, verifies the access token:

- Pinned issuer from configuration.
- JWKS only from `{issuer}/oauth/jwks`.
- RS256, key selected by `kid`, one refetch when the kid is new.
- `aud` equals that tenant's client id.
- `organizationId` is present (`tenantId` or `organization.id` counts when they agree).
- `exp` and `nbf`, with a few seconds of clock skew.

## Webhooks

`zuth-v1` (SDK default), until the Zuth sender lands a different header map:

- HMAC-SHA256 over the UTF-8 string `{unixSeconds}.{rawBody}`.
- `X-Zuth-Signature: v1={lowercase hex}`.
- `X-Zuth-Timestamp: {unixSeconds}`.
- Optional `X-Zuth-Event` and `X-Zuth-Delivery`.
- Reject timestamps outside 300 seconds (30 seconds of skew) and reject a repeated signature or delivery id.

The SDK also verifies the older Zuth header `X-Webhook-Signature` (HMAC-SHA256 hex of the raw body, no timestamp) when `scheme` is `legacy`. Header names can be overridden without a new SDK release.
