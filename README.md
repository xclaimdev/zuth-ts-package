# @zuth/auth

Official TypeScript SDK for Zuth Authentication - Easy integration for secure authentication, OAuth, OIDC, and MFA.

## Features

- 🔐 **Secure Authentication** - Email/password, OAuth, and OIDC support
- 🔑 **JWT Token Management** - Automatic token handling and refresh
- 🛡️ **Multi-Factor Authentication** - TOTP and Email MFA support
- 📱 **Session Management** - Track and manage user sessions
- 🔒 **Type-Safe** - Full TypeScript support with comprehensive types
- 🌐 **Browser & Node.js** - Works in both environments
- ⚡ **Lightweight** - Minimal dependencies, fast performance

## Installation

Product teams adopting tenant-aware sign-in should follow [docs/INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md) and [docs/MIGRATION_CHECKLIST.md](docs/MIGRATION_CHECKLIST.md). The package is not on npm yet. Until it is published, install it from git or from a tarball, as the guide describes.

```bash
npm install @zuth/auth
# or
yarn add @zuth/auth
# or
pnpm add @zuth/auth
```

## Quick Start

### Basic Setup

```typescript
import { Zuth } from '@zuth/auth';

const zuth = new Zuth({
  baseUrl: 'https://api.zuth.example.com',
});
```

### Authentication

#### Register a New User

```typescript
const user = await zuth.auth.register({
  email: 'user@example.com',
  password: 'securePassword123!',
  name: 'John Doe',
});
```

#### Login

```typescript
const response = await zuth.auth.login({
  email: 'user@example.com',
  password: 'securePassword123!',
});

// Access token is automatically stored
console.log('User:', response.user);
console.log('Token:', response.access_token);
```

#### Get Current User

```typescript
const user = await zuth.auth.getCurrentUser();
console.log('Current user:', user);
```

#### Logout

```typescript
await zuth.auth.logout();
// Token is automatically cleared
```

### OAuth Integration

#### Authorization Code Flow

```typescript
// 1. Get authorization URL (state is auto-generated if not provided)
const { url: authUrl, state } = zuth.oauth.getAuthorizationUrl({
  clientId: 'your-client-id',
  redirectUri: 'https://yourapp.com/callback',
  responseType: 'code',
  scope: 'openid profile email',
  // state is optional - will be auto-generated for CSRF protection
}, ['https://yourapp.com']); // Optional: validate redirect URI

// 2. Store state for validation (e.g., in sessionStorage)
sessionStorage.setItem('oauth_state', state);

// 3. Redirect user to authUrl
window.location.href = authUrl;

// 3. Handle callback (in your callback route)
const originalState = sessionStorage.getItem('oauth_state');
sessionStorage.removeItem('oauth_state'); // Clean up

const tokenResponse = await zuth.oauth.handleCallback(
  window.location.href,
  'your-client-id',
  undefined, // legacy root client: browsers must pass undefined. Use @zuth/auth/tenant instead.
  'https://yourapp.com/callback',
  originalState || undefined // Validate state for CSRF protection
);

// Token is automatically stored
```

#### Using Helper Method (Browser Only)

```typescript
// Redirect user to authorization
// Store the returned state for validation
const state = zuth.oauth.redirectToAuthorization({
  clientId: 'your-client-id',
  redirectUri: 'https://yourapp.com/callback',
  scope: 'openid profile email',
}, ['https://yourapp.com']); // Optional: validate redirect URI

// Store state for validation
sessionStorage.setItem('oauth_state', state);
```

### Multi-Factor Authentication (MFA)

#### Setup TOTP MFA

```typescript
// 1. Setup MFA
const mfaSetup = await zuth.auth.setupMfa();
console.log('QR Code:', mfaSetup.qrCode);
console.log('Manual Entry Key:', mfaSetup.manualEntryKey);

// 2. User scans QR code with authenticator app
// 3. Verify the code
await zuth.auth.verifyMfa({
  code: '123456', // Code from authenticator app
});
```

#### Email MFA

```typescript
// 1. Setup Email MFA
await zuth.auth.setupEmailMfa();

// 2. Send code
await zuth.auth.sendEmailMfaCode();

// 3. Verify code
await zuth.auth.verifyEmailMfaCode('123456');
```

### Session Management

```typescript
// Get all active sessions
const sessions = await zuth.auth.getActiveSessions();
console.log('Active sessions:', sessions);

// Revoke a specific session
await zuth.auth.revokeSession('session-id');
```

### Token Management

```typescript
// Set a token the app already holds in memory. Do not read it from localStorage.
zuth.setAccessToken('your-token-here');

// Check if authenticated
if (zuth.isAuthenticated()) {
  console.log('User is authenticated');
}

// Clear authentication
zuth.clearAuth();
```

### Error Handling

```typescript
import { ZuthSDKError } from '@zuth/auth';

try {
  await zuth.auth.login({
    email: 'user@example.com',
    password: 'wrong-password',
  });
} catch (error) {
  if (error instanceof ZuthSDKError) {
    console.error('Error:', error.message);
    console.error('Status Code:', error.statusCode);
    console.error('Error Type:', error.error);
  }
}
```

## Multi-tenant sign-in

`@zuth/auth/tenant` is the browser (and React Native / Node) client used by every multi-tenant app. `@zuth/auth/verify` is the server-side token and webhook check. The root `@zuth/auth` class is the legacy password, MFA, and session client. New sign-in does not use it, and it must not be given a client secret in a browser.

The full adoption steps are in [docs/INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md). Moving off discover, redeem, start, and callback-client is [docs/ROUTER_MIGRATION.md](docs/ROUTER_MIGRATION.md). Inserting the router row is [docs/ZUTH_MANAGER.md](docs/ZUTH_MANAGER.md).

The browser sends one public router client id plus a `loginTicket` from the product backend. It does not call discover. After the code exchange, `audienceClientId` is the access token `aud`. Refresh sends that value as `client_id`. The API still verifies the access token with `@zuth/auth/verify` (RS256, pinned issuer, `aud` / `azp`). It does not trust `audienceClientId` from the browser, and the browser `id_token` decode is not a signature check.

### Web

```typescript
import { handleCallback, startSignIn } from '@zuth/auth/tenant';

const issuer = 'https://zuth-dev.example'; // this environment only
const started = await startSignIn({
  tenantKey,
  clientId: routerClientId,
  loginTicket,
  issuer,
  redirectUri: `${location.origin}/auth/callback`,
  authorizeUrl: `${issuer}/oauth/authorize`,
  tokenUrl: `${issuer}/oauth/token`,
});
location.assign(started.url);
```

The product server creates that ticket with `issueLoginTicket` from `@zuth/auth/router` and `ZUTH_ISSUANCE_KEY`. Do not point a dev app at the production issuer.

Callback route. `tenantKey` and `clientId` are the router client and the tenant key you stored, not values from a discover body or from the `state` query parameter.

```typescript
import { handleCallback } from '@zuth/auth/tenant';

const tokens = await handleCallback({
  callbackUrl: location.href,
  tenantKey,
  clientId: routerClientId,
  issuer,
});
// tokens.audienceClientId is the tenant client (the access token aud).
// Send tokens.accessToken to your API. Keep it in memory.
```

`startSignIn` creates an S256 PKCE verifier, `state`, and `nonce`, and stores them bound to that tenant, the router client id, and the issuer. The code exchange sends the router client id and no client secret. `refreshAccessToken` sends `client_id` equal to the access token `aud`.

### Orbit backend (NestJS guard)

Install the package on the API and import the server entry only. `ZUTH_ISSUER` is the pinned issuer. JWKS is always `{issuer}/oauth/jwks`. The guard asks Orbit which client id belongs to the token's organization.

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
    const token = header.startsWith('Bearer ') ? header.slice('Bearer '.length) : '';
    if (!token) {
      throw new UnauthorizedException();
    }
    try {
      request.user = await verifyAccessToken(token, {
        issuer: process.env.ZUTH_ISSUER!,
        resolveAudience: async (claims) => this.tenants.clientIdsFor(claims.organizationId),
      });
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

`resolveAudience` returns the tenant's current client id, plus the previous id while a rotation overlap is open. `aud` must equal one of those ids. Tokens with a foreign `iss`, an `HS256` or `none` algorithm, a missing `organizationId`, or a bad `exp` / `nbf` are rejected. `organizationId` may also be supplied as `tenantId` or `organization.id` when those values agree.

### Zuth webhooks

The default scheme is `zuth-v1`: HMAC-SHA256 over `{timestamp}.{rawBody}`, header `X-Zuth-Signature: v1={hex}`, header `X-Zuth-Timestamp` (unix seconds), 300 second replay window. The event type and delivery id are read from the signed body, not from `X-Zuth-Event` or `X-Zuth-Delivery`. Pass the raw body bytes and a shared `replayStore` when more than one instance is running. The in-memory default is single-process only.

The current zuth-backend sender still uses `X-Webhook-Signature` over the raw body and no timestamp. That path is opt-in (`scheme: 'legacy'`, `allowLegacyScheme: true`), has no replay protection unless the body contains an id, and will be removed in `@zuth/auth` 1.3.0 on 2026-06-30. Do not try both schemes on the same request.

```typescript
import { verifyWebhook } from '@zuth/auth/verify';

async function zuthWebhook(rawBody: string, headers: Record<string, string>) {
  const event = await verifyWebhook(rawBody, headers, {
    secret: process.env.ZUTH_WEBHOOK_SECRET!,
    replayStore, // redisReplayStore(...) outside a single local process
  });
  if (event.eventType === 'user.deactivated' || event.eventType === 'membership.removed') {
    // suspend the membership named in event.data
  }
}
```

## Configuration

### Full Configuration Options

```typescript
const zuth = new Zuth({
  baseUrl: 'https://api.zuth.example.com', // Required
  clientId: 'your-client-id', // Optional, for the legacy OAuth helper
  clientSecret: 'your-client-secret', // Server only. Never set this in a browser.
  redirectUri: 'https://yourapp.com/callback', // Optional, default OAuth redirect
  timeout: 30000, // Optional, request timeout in ms (default: 30000)
  headers: { // Optional, custom headers
    'X-Custom-Header': 'value',
  },
});
```

## Security Features

The SDK includes built-in security features:

- ✅ **HTTPS Enforcement** - Automatically validates HTTPS in production
- ✅ **CSRF Protection** - Auto-generates and validates OAuth state parameters
- ✅ **Input Validation** - Validates email and password before sending
- ✅ **Input Sanitization** - Sanitizes user inputs to prevent XSS
- ✅ **Redirect URI Validation** - Validates OAuth redirect URIs
- ✅ **Secure Random State** - Uses cryptographically secure random for OAuth state

## Security Best Practices

The root `Zuth` class below is legacy. Do not put a `clientSecret` in browser code. New apps use `@zuth/auth/tenant` with a public PKCE client and no secret parameter.

### 1. Never Store Client Secret in Client-Side Code

A browser or mobile app sends `client_id` and a PKCE verifier. It does not have a client secret to configure.

### 2. Secure Token Storage

Keep the access token in memory. Prefer an HttpOnly, Secure cookie, set by your API, for the refresh token. Do not write access tokens or refresh tokens to `localStorage`. The legacy snippets that did that are not part of the tenant flow. See [docs/INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md).

### 3. Handle Token Refresh

```typescript
// Implement token refresh logic
async function refreshTokenIfNeeded() {
  try {
    await zuth.auth.getCurrentUser();
  } catch (error) {
    if (error instanceof ZuthSDKError && error.statusCode === 401) {
      // Token expired, redirect to login
      zuth.clearAuth();
      // Redirect to login page
    }
  }
}
```

### 4. Use HTTPS in Production

Always use HTTPS when communicating with the Zuth API in production:

```typescript
const zuth = new Zuth({
  baseUrl: 'https://api.zuth.example.com', // ✅ HTTPS
  // Never use http:// in production
});
```

### 5. Validate Redirect URIs

Always validate redirect URIs to prevent open redirect vulnerabilities:

```typescript
const allowedRedirectUris = [
  'https://yourapp.com/callback',
  'https://yourapp.com/auth/callback',
];

function isValidRedirectUri(uri: string): boolean {
  return allowedRedirectUris.includes(uri);
}

// Use validated URI
if (isValidRedirectUri(redirectUri)) {
  zuth.oauth.redirectToAuthorization({
    clientId: 'your-client-id',
    redirectUri,
  });
}
```

## React Integration Example

This uses the legacy root client. Multi-tenant apps should follow the web example above and keep tokens in memory.

```typescript
import { useState } from 'react';
import { Zuth, User } from '@zuth/auth';

const zuth = new Zuth({
  baseUrl: process.env.REACT_APP_ZUTH_API_URL!,
});

function App() {
  const [user, setUser] = useState<User | null>(null);

  const handleLogin = async (email: string, password: string) => {
    const response = await zuth.auth.login({ email, password });
    // The SDK keeps the access token in memory. Do not copy it to localStorage.
    setUser(response.user);
  };

  const handleLogout = async () => {
    await zuth.auth.logout();
    setUser(null);
  };

  return (
    <div>
      {user ? (
        <div>
          <p>Welcome, {user.name}!</p>
          <button onClick={handleLogout}>Logout</button>
        </div>
      ) : (
        <LoginForm onLogin={handleLogin} />
      )}
    </div>
  );
}
```

## Node.js Integration Example

```typescript
import { Zuth } from '@zuth/auth';

const zuth = new Zuth({
  baseUrl: process.env.ZUTH_API_URL!,
  clientId: process.env.ZUTH_CLIENT_ID!,
  clientSecret: process.env.ZUTH_CLIENT_SECRET!, // OK in server-side
});

// Server-side authentication
async function authenticateUser(email: string, password: string) {
  try {
    const response = await zuth.auth.login({ email, password });
    return response.user;
  } catch (error) {
    console.error('Authentication failed:', error);
    throw error;
  }
}
```

## API Reference

### Zuth Class

Main SDK class that provides access to all authentication features.

#### Constructor

```typescript
new Zuth(config: ZuthConfig)
```

#### Methods

- `setAccessToken(token: string): void` - Set access token manually
- `isAuthenticated(): boolean` - Check if user is authenticated
- `clearAuth(): void` - Clear authentication state

### ZuthAuth Class

Authentication methods.

#### Methods

- `register(data: RegisterRequest): Promise<User>`
- `login(data: LoginRequest): Promise<LoginResponse>`
- `getCurrentUser(): Promise<User>`
- `checkSession(): Promise<{ valid: boolean; user?: User }>`
- `logout(): Promise<void>`
- `getActiveSessions(): Promise<Session[]>`
- `revokeSession(sessionId: string): Promise<void>`
- `setupMfa(): Promise<MfaSetupResponse>`
- `verifyMfa(data: MfaVerifyRequest): Promise<void>`
- `setupEmailMfa(): Promise<void>`
- `sendEmailMfaCode(): Promise<void>`
- `verifyEmailMfaCode(code: string): Promise<void>`

### ZuthOAuth Class

OAuth and OIDC methods.

#### Methods

- `getAuthorizationUrl(params: OAuthAuthorizeParams): string`
- `exchangeCodeForToken(data: OAuthTokenRequest): Promise<OAuthTokenResponse>`
- `refreshToken(refreshToken: string, accessToken: string): Promise<OAuthTokenResponse>` (`client_id` is the access token `aud`)
- `getOidcConfiguration(): Promise<any>`
- `redirectToAuthorization(params: OAuthAuthorizeParams): void`
- `handleCallback(url: string, clientId: string, clientSecret?: string, redirectUri?: string): Promise<OAuthTokenResponse>`

## Type Definitions

All TypeScript types are exported from the package:

```typescript
import {
  ZuthConfig,
  User,
  LoginResponse,
  RegisterRequest,
  LoginRequest,
  Session,
  MfaSetupResponse,
  OAuthAuthorizeParams,
  OAuthTokenResponse,
  ZuthSDKError,
} from '@zuth/auth';
```

## Error Handling

The SDK throws `ZuthSDKError` for all API errors:

```typescript
import { ZuthSDKError } from '@zuth/auth';

try {
  await zuth.auth.login({ email: 'user@example.com', password: 'wrong' });
} catch (error) {
  if (error instanceof ZuthSDKError) {
    console.error('Status:', error.statusCode);
    console.error('Error:', error.error);
    console.error('Message:', error.message);
    console.error('Details:', error.details);
  }
}
```

## Contributing

Contributions are welcome! Please read our contributing guidelines first.

## License

MIT

## Support

- Documentation: [GitHub Repository](https://github.com/xclaimdev/zuth-ts-package)
- Issues: [GitHub Issues](https://github.com/xclaimdev/zuth-ts-package/issues)
- Email: support@zuth.example.com

## Changelog

See [CHANGELOG.md](CHANGELOG.md).

### 2.0.0

- Server `issueLoginTicket` sends `X-Zuth-Issuance-Key` only to the configured issuer. Boot fails closed outside development and test when `ZUTH_ISSUANCE_KEY` is missing.
- Discover, redeem, start, and callback-client calls are removed. See [docs/ROUTER_MIGRATION.md](docs/ROUTER_MIGRATION.md) and [docs/ZUTH_MANAGER.md](docs/ZUTH_MANAGER.md).
- Refresh sends `client_id` equal to the access token `aud`.

### 1.1.0

- `@zuth/auth/tenant`: opaque discovery ticket, PKCE S256, callback checks for state, nonce, tenant, issuer, and audience. Public client only.
- `@zuth/auth/verify`: pinned-issuer RS256 checks, stale JWKS for up to one hour, and webhook verification that trusts the signed body.
- Consumer docs: [docs/INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md), [docs/MIGRATION_CHECKLIST.md](docs/MIGRATION_CHECKLIST.md), and [docs/DISCOVERY_CONTRACT.md](docs/DISCOVERY_CONTRACT.md).
- Root `@zuth/auth` exports are unchanged. That client is legacy.

### 1.0.0

- Initial release
- Authentication (register, login, logout)
- OAuth/OIDC support
- MFA support (TOTP and Email)
- Session management
- Full TypeScript support

