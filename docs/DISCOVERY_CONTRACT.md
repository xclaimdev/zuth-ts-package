# Discovery contract (removed in 2.0.0)

`@zuth/auth` 1.1.0 described a product discover response of `{ loginTicket, startUrl }`. 2.0.0 removes that call. Discover, redeem, the product start route, and callback-client are the tenant-client oracle: a hit and a miss differ once a client id is chosen.

Sign-in now uses the Zuth router. The product backend calls `POST {issuer}/oauth/login-ticket` with `X-Zuth-Issuance-Key`. The browser opens `{issuer}/oauth/authorize` with the public router `client_id` and `login_ticket`. The code exchange also uses the router client id. The tenant client id is the access token `aud` after the exchange.

Follow [ROUTER_MIGRATION.md](ROUTER_MIGRATION.md). The backend contract is `docs/F5-TENANT-ROUTING.md` in zuth-backend.

iOS and Android do not use this npm package. They follow the same router steps: one public client id per product and environment, PKCE S256, and no client secret. They do not call a product discover URL to learn a tenant client id.
