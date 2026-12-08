# @adamblansett/auth-session-hardener-check

Zero-dependency security posture auditor and CLI (`auth-hardener`) for JWT, session cookie, CORS, OAuth/OIDC, endpoint rate-limiting, and refresh token configurations.

## 60-Second Quickstart

### CLI Usage

```bash
# Audit an auth configuration file in Markdown format
npx @adamblansett/auth-session-hardener-check check fixtures/hardened-auth.json --fail-on high

# Output JSON for CI pipelines
npx @adamblansett/auth-session-hardener-check check fixtures/insecure-auth.json --format json --fail-on critical
```

Exit codes:
- `0`: Audit completed and no findings met or exceeded `--fail-on` (or `--fail-on` was omitted).
- `1`: One or more findings met or exceeded `--fail-on` (`critical`, `high`, or `medium`).
- `2`: Invalid CLI arguments, missing file, or invalid JSON config.

### Programmatic API

```ts
import {
  auditAuthConfig,
  formatAuthAuditMarkdown,
  formatAuthAuditJson,
} from '@adamblansett/auth-session-hardener-check';

const report = auditAuthConfig({
  environment: 'production',
  httpsEnforced: true,
  jwt: {
    algorithm: 'ES256',
    accessTokenTtlSeconds: 900,
    requireExp: true,
    issuer: 'https://auth.example.com',
    audience: 'https://api.example.com',
  },
  cookie: {
    httpOnly: true,
    secure: true,
    sameSite: 'Lax',
  },
  cors: {
    allowedOrigins: ['https://app.example.com'],
    allowCredentials: true,
    reflectOrigin: false,
  },
  oauth: {
    requirePkce: true,
    allowImplicitFlow: false,
    requireState: true,
    redirectUris: ['https://app.example.com/auth/callback'],
  },
  rateLimit: {
    enabled: true,
    login: { enabled: true, maxRequests: 10, windowSeconds: 60 },
    token: { enabled: true, maxRequests: 30, windowSeconds: 60 },
    refresh: { enabled: true, maxRequests: 20, windowSeconds: 60 },
  },
  refreshToken: {
    enabled: true,
    rotationEnabled: true,
    jtiReplayProtection: true,
  },
});

console.log(report.postureScore, report.grade); // 100 'A'
console.log(formatAuthAuditMarkdown(report));
```

## Security Rules (`AUTH-001` .. `AUTH-012`)

| Rule ID | Severity | Category | Check |
| :--- | :--- | :--- | :--- |
| `AUTH-001` | Critical | JWT | Rejects `none` algorithm and symmetric HMAC (`HS256`/`HS384`/`HS512`) with weak or short (`< 32` chars) secrets |
| `AUTH-002` | High | JWT | Flags excessive access token TTL (`> 3600s`) or missing/disabled `exp` claim |
| `AUTH-003` | Medium | JWT | Requires explicit `iss` (issuer) and `aud` (audience) validation |
| `AUTH-004` | High | Cookie | Requires `HttpOnly: true` on session cookies |
| `AUTH-005` | High | Cookie | Requires `Secure: true` and HTTPS enforcement in non-development environments |
| `AUTH-006` | High | Cookie | Requires valid `SameSite` attribute and forbids `SameSite=None` without `Secure` |
| `AUTH-007` | Critical | CORS | Forbids wildcard `*` origin combined with `allowCredentials: true` |
| `AUTH-008` | High | CORS | Forbids unsafe origin reflection (`reflectOrigin: true`) without an explicit non-wildcard allowlist |
| `AUTH-009` | High | OAuth/OIDC | Enforces PKCE (`requirePkce: true`) and rejects deprecated `implicit` flow |
| `AUTH-010` | High | OAuth/OIDC | Enforces `state` CSRF parameter and HTTPS-only redirect URIs |
| `AUTH-011` | High | Rate Limit | Requires active rate limiting on `login`, `token`, and `refresh` endpoints |
| `AUTH-012` | High | Refresh Token | Requires refresh token rotation (`rotationEnabled: true`) and JTI replay protection (`jtiReplayProtection: true`) |

## Related Packages

- [auth-session-shield](https://github.com/adamblansett/auth-session-shield) — Zero-dependency client auth session state machine, single-flight & cross-tab refresh deduplication, 401 fetch wrapper, and React/Vue/Angular adapters.
- [laravel-auth-surface-check](https://github.com/adamblansett/laravel-auth-surface-check) — Security posture & surface auditor for Laravel authentication, Sanctum/Passport, session cookies, and CORS configuration.

## License

MIT — Copyright (c) 2026 Adam Blansett
