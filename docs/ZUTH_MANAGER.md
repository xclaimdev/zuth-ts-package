# Zuth Manager — router clients

This is the developer note for inserting the F5 router row. The Manager UI's Application form is for tenant applications. A router client is not one of those rows, and it has no client secret.

## What Timi inserts

One `RouterClient` row per product and environment (`dev`, `uat`, `production`).

| Column | What to put |
| --- | --- |
| `clientId` | The public `client_id` the product already uses for that environment, when the repo records one. The browser sends this on every sign-in. |
| `product` | `orbit`, `people-manager`, `reqsys`, or `ampro360` |
| `environment` | `dev`, `uat`, or `production` |
| `redirectUrls` | The exact callback URLs that product already registers for that environment. No wildcards. |
| `defaultClientId` | The `Application.clientId` that product uses today when the domain is not a verified tenant. |
| `name` | The sign-in page label. The same label for every address. |
| `issuanceKeyHash` | SHA-256 hex of the product's `ZUTH_ISSUANCE_KEY`. The raw key is not a column and is not committed. |
| `issuanceKeyHashNext` | Empty until rotation. During rotation it holds the next digest. |
| `status` | `ACTIVE` |

The issuance key is at least 32 random bytes. Timi or Forge provisions it and sets `ZUTH_ISSUANCE_KEY` on the product server. Zuth compares SHA-256 of `X-Zuth-Issuance-Key` to `issuanceKeyHash` or, during rotation, `issuanceKeyHashNext`. To rotate, write the new digest into `issuanceKeyHashNext`, deploy the product, then copy that digest to `issuanceKeyHash` and clear the next slot.

Set `settings.product` on each tenant `Application` to the same product id. Leave the router out of the `Application` table.

`@zuth/auth` reads the raw key from `ZUTH_ISSUANCE_KEY` and sends it only to the configured issuer origin. It does not log the key. See [ROUTER_MIGRATION.md](ROUTER_MIGRATION.md).

## Dev values that are already in the product repos

People Manager (`people-mgr-api` `dev`) registers these redirect URLs in `src/modules/platform/public-auth/redirect-allowlist.ts`:

- `https://dev-people.zuthspace.com/auth/callback`
- `http://localhost:5180/auth/callback`

The committed `ZUTH_ALLOWED_AUDIENCES` value in that repo's `.env.example` is a placeholder (`web-dev-client` under "Placeholders only"). Do not treat it as the live client id.

Orbit (`orbit-backend` `dev-v2`), ReqSys (`reqsys-backend` `develop`), and ampro360 (`ampro-multi-backend` `dev`) do not commit a live dev client id. Orbit builds redirects as `${ORBIT_PUBLIC_URL}/auth/callback` plus optional `ORBIT_ZUTH_REDIRECT_URIS`, and the example public URL is `http://localhost:5173`. ampro360's example `ZUTH_CLIENT_ID` and `ZUTH_REDIRECT_URI` are placeholders, and `render.yaml` marks both `sync: false`. ReqSys's example `JWT_AUDIENCE` is empty and the backend example has no Zuth redirect URI.

Use the live dev dashboard values for those three. Do not invent ids to fill the row.
