# @adamblansett/auth-session-hardener-check

Zero-dependency security posture auditor and CLI (`auth-hardener`) for JWT, session cookie, CORS, OAuth/OIDC, endpoint rate-limiting, and refresh token configurations.

> **Important Auth Security Disclaimer (Not a Security Audit or Compliance Certification):**
> `auth-session-hardener-check` is an automated configuration auditing aid provided **"as is"**, without warranty of any kind, under the MIT License. Checks for JWT, cookie, CORS, OAuth/OIDC, and rate-limiting settings **do not guarantee complete vulnerability detection, regulatory compliance, or production readiness**; validate auth architecture with qualified security engineers before deployment.
> **AI & Automated Output Notice:** AI models and automated tools can make mistakes—outputs may be inaccurate, incomplete, outdated, or hallucinated and do not constitute financial, investment, accounting, tax, legal, or other professional advice. Always verify results independently with a qualified professional before acting or relying on them.
> **No Liability (Use at Your Own Risk):** Neither the author nor any contributors shall be held liable for any direct, indirect, incidental, consequential, financial, or other damages, losses, penalties, or decisions arising from the use of or reliance on this software or its outputs.

## 60-Second Quickstart

### CLI Usage

```bash
# Audit a JSON auth configuration file in Markdown format
npx @adamblansett/auth-session-hardener-check check fixtures/hardened-auth.json --fail-on high

# Output JSON for CI pipelines
npx @adamblansett/auth-session-hardener-check check fixtures/insecure-auth.json --format json --fail-on critical

# Audit a .env file directly
npx @adamblansett/auth-session-hardener-check check-env fixtures/.env.hardened --fail-on high

# Output SARIF 2.1.0 for GitHub Code Scanning
npx @adamblansett/auth-session-hardener-check check-env fixtures/.env.insecure --format sarif > auth-audit.sarif
```

Exit codes:
- `0`: Audit completed and no findings met or exceeded `--fail-on` (or `--fail-on` was omitted).
- `1`: One or more findings met or exceeded `--fail-on` (`critical`, `high`, or `medium`).
- `2`: Invalid CLI arguments, missing file, or invalid JSON config.

### GitHub Code Scanning (SARIF 2.1.0)

Upload SARIF findings directly to GitHub Security -> Code Scanning alerts:

```yaml
name: Auth Hardening Audit

on: [push, pull_request]

permissions:
  security-events: write

jobs:
  auth-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - name: Run auth-hardener SARIF scan
        run: |
          npx @adamblansett/auth-session-hardener-check check-env .env.production \
            --format sarif > auth-hardener.sarif
      - name: Upload SARIF to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: auth-hardener.sarif
```

### Programmatic API

```ts
import {
  auditAuthConfig,
  formatAuthAuditJson,
  formatAuthAuditMarkdown,
  formatAuthAuditSarif,
  parseEnvToAuthConfig,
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
console.log(formatAuthAuditSarif(report, { targetUri: 'config/auth.json' }));

// Or parse a .env snippet directly:
const envConfig = parseEnvToAuthConfig(`
NODE_ENV=production
HTTPS_ENFORCED=true
JWT_ALG=ES256
JWT_TTL_SECONDS=900
JWT_ISSUER=https://auth.example.com
JWT_AUDIENCE=https://api.example.com
SESSION_HTTP_ONLY=true
SESSION_SECURE_COOKIE=true
SESSION_SAME_SITE=Lax
CORS_ALLOWED_ORIGINS=https://app.example.com
CORS_ALLOW_CREDENTIALS=true
OAUTH_REQUIRE_PKCE=true
OAUTH_REQUIRE_STATE=true
OAUTH_REDIRECT_URIS=https://app.example.com/auth/callback
AUTH_RATE_LIMIT_ENABLED=true
REFRESH_ROTATION_ENABLED=true
REFRESH_JTI_REPLAY_PROTECTION=true
`);
const envReport = auditAuthConfig(envConfig);
console.log(envReport.grade); // 'A'
```

## Supported `.env` Keys (`check-env` / `parseEnvToAuthConfig`)

| Env Key | Mapped `AuthSecurityConfig` Field |
| :--- | :--- |
| `NODE_ENV` / `APP_ENV` / `AUTH_ENV` | `environment` |
| `HTTPS_ENFORCED` | `httpsEnforced` |
| `JWT_ALG` | `jwt.algorithm` |
| `JWT_SECRET` / `JWT_SECRET_LENGTH` | `jwt.secret` / `jwt.secretLength` |
| `JWT_TTL_SECONDS` | `jwt.accessTokenTtlSeconds` |
| `JWT_REQUIRE_EXP` | `jwt.requireExp` |
| `JWT_ISSUER` / `JWT_AUDIENCE` | `jwt.issuer` / `jwt.audience` |
| `JWT_VALIDATE_ISSUER` / `JWT_VALIDATE_AUDIENCE` | `jwt.validateIssuer` / `jwt.validateAudience` |
| `SESSION_HTTP_ONLY` | `cookie.httpOnly` |
| `SESSION_SECURE_COOKIE` | `cookie.secure` |
| `SESSION_SAME_SITE` | `cookie.sameSite` |
| `CORS_ALLOWED_ORIGINS` | `cors.allowedOrigins` (comma-separated) |
| `CORS_ALLOW_CREDENTIALS` / `CORS_REFLECT_ORIGIN` | `cors.allowCredentials` / `cors.reflectOrigin` |
| `OAUTH_REQUIRE_PKCE` / `OAUTH_ALLOW_IMPLICIT_FLOW` | `oauth.requirePkce` / `oauth.allowImplicitFlow` |
| `OAUTH_GRANT_TYPES` / `OAUTH_RESPONSE_TYPES` | `oauth.grantTypes` / `oauth.responseTypes` |
| `OAUTH_REQUIRE_STATE` / `OAUTH_REDIRECT_URIS` | `oauth.requireState` / `oauth.redirectUris` |
| `AUTH_RATE_LIMIT_ENABLED` | `rateLimit.enabled` (+ `login`, `token`, `refresh`) |
| `REFRESH_ROTATION_ENABLED` / `REFRESH_JTI_REPLAY_PROTECTION` | `refreshToken.rotationEnabled` / `refreshToken.jtiReplayProtection` |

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
