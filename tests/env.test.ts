import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { AUTH_RULES, auditAuthConfig, parseEnvToAuthConfig } from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');

function loadEnvFixture(name: string): string {
  return readFileSync(path.join(repoRoot, 'fixtures', name), 'utf8');
}

describe('parseEnvToAuthConfig', () => {
  it('parses fixtures/.env.hardened into a 100/100 Grade A audit report', () => {
    const config = parseEnvToAuthConfig(loadEnvFixture('.env.hardened'));
    const report = auditAuthConfig(config);

    expect(report.postureScore).toBe(100);
    expect(report.grade).toBe('A');
    expect(report.passed).toBe(true);
    expect(report.totalFindings).toBe(0);
  });

  it('parses fixtures/.env.insecure and flags all 12 rules AUTH-001 through AUTH-012', () => {
    const config = parseEnvToAuthConfig(loadEnvFixture('.env.insecure'));
    const report = auditAuthConfig(config);

    expect(report.findings.map((f) => f.ruleId)).toEqual(AUTH_RULES.map((r) => r.id));
    expect(report.totalFindings).toBe(12);
    expect(report.postureScore).toBe(0);
    expect(report.grade).toBe('F');
    expect(report.counts).toEqual({ critical: 2, high: 9, medium: 1, low: 0 });
  });

  it('maps all core documented .env keys accurately', () => {
    const config = parseEnvToAuthConfig(`
      JWT_ALG=HS256
      JWT_SECRET=a-strong-32-character-plus-secret-value!
      JWT_TTL_SECONDS=600
      SESSION_HTTP_ONLY=true
      SESSION_SECURE_COOKIE=true
      SESSION_SAME_SITE=Strict
      CORS_ALLOWED_ORIGINS=https://app.example.com,https://admin.example.com
      CORS_ALLOW_CREDENTIALS=true
      OAUTH_REQUIRE_PKCE=true
      OAUTH_REDIRECT_URIS=https://app.example.com/cb
      AUTH_RATE_LIMIT_ENABLED=true
      REFRESH_ROTATION_ENABLED=true
    `);

    expect(config.jwt).toEqual({
      algorithm: 'HS256',
      secret: 'a-strong-32-character-plus-secret-value!',
      accessTokenTtlSeconds: 600,
    });
    expect(config.cookie).toEqual({
      httpOnly: true,
      secure: true,
      sameSite: 'Strict',
    });
    expect(config.cors).toEqual({
      allowedOrigins: ['https://app.example.com', 'https://admin.example.com'],
      allowCredentials: true,
    });
    expect(config.oauth).toEqual({
      requirePkce: true,
      redirectUris: ['https://app.example.com/cb'],
    });
    expect(config.rateLimit).toEqual({
      enabled: true,
      login: true,
      token: true,
      refresh: true,
    });
    expect(config.refreshToken).toEqual({
      rotationEnabled: true,
    });
  });

  it('handles comments, export prefixes, CRLF, quotes with #, and boolean variants', () => {
    const config = parseEnvToAuthConfig(
      [
        '# Leading comment',
        '',
        'export NODE_ENV=prod',
        'HTTPS_ENFORCED=yes',
        'JWT_ALG=HS256 # inline comment',
        'JWT_SECRET="sec#ret_with_hash_and_32_plus_chars!!"',
        "JWT_ISSUER='https://issuer.example.com'",
        'JWT_AUDIENCE=https://api.example.com',
        'JWT_TTL_SECONDS=900',
        'SESSION_HTTP_ONLY=1',
        'SESSION_SECURE_COOKIE=on',
        'SESSION_SAME_SITE=Lax',
        'AUTH_RATE_LIMIT_ENABLED=true',
        'AUTH_RATE_LIMIT_MAX_REQUESTS=15',
        'AUTH_RATE_LIMIT_WINDOW_SECONDS=60',
        'AUTH_RATE_LIMIT_REFRESH=off',
      ].join('\r\n'),
    );

    expect(config.environment).toBe('production');
    expect(config.httpsEnforced).toBe(true);
    expect(config.jwt?.algorithm).toBe('HS256');
    expect(config.jwt?.secret).toBe('sec#ret_with_hash_and_32_plus_chars!!');
    expect(config.jwt?.issuer).toBe('https://issuer.example.com');
    expect(config.cookie).toEqual({
      httpOnly: true,
      secure: true,
      sameSite: 'Lax',
    });
    expect(config.rateLimit).toEqual({
      enabled: true,
      login: { enabled: true, maxRequests: 15, windowSeconds: 60 },
      token: { enabled: true, maxRequests: 15, windowSeconds: 60 },
      refresh: false,
    });
  });

  it('handles empty env content and non-numeric TTL values safely', () => {
    expect(parseEnvToAuthConfig('')).toEqual({});
    expect(parseEnvToAuthConfig('   \n# only comments\nmalformed_line')).toEqual({});

    const badTtl = parseEnvToAuthConfig(`
      JWT_ALG=ES256
      JWT_TTL_SECONDS=not-a-number
      JWT_ISSUER=https://auth.example.com
      JWT_AUDIENCE=https://api.example.com
    `);
    expect(badTtl.jwt?.accessTokenTtlSeconds).toBeUndefined();
    const report = auditAuthConfig(badTtl);
    expect(report.findings.some((f) => f.ruleId === 'AUTH-002')).toBe(true);
  });

  it('supports development environment overrides and CORS/OAuth list edge cases', () => {
    const devConfig = parseEnvToAuthConfig(`
      NODE_ENV=development
      HTTPS_ENFORCED=false
      JWT_ALG=ES256
      JWT_TTL_SECONDS=900
      JWT_ISSUER=https://auth.local
      JWT_AUDIENCE=https://api.local
      SESSION_HTTP_ONLY=true
      SESSION_SECURE_COOKIE=false
      SESSION_SAME_SITE=Lax
      CORS_ALLOW_ORIGIN=http://localhost:3000
      CORS_ALLOW_CREDENTIALS=true
      CORS_REFLECT_ORIGIN=false
      OAUTH_REQUIRE_PKCE=true
      OAUTH_REQUIRE_STATE=true
      OAUTH_REDIRECT_URIS=http://localhost:3000/callback, http://127.0.0.1:3000/callback
      AUTH_RATE_LIMIT_ENABLED=true
      REFRESH_ROTATION_ENABLED=true
      REFRESH_JTI_REPLAY_PROTECTION=true
    `);

    const report = auditAuthConfig(devConfig);
    expect(report.passed).toBe(true);
    expect(report.totalFindings).toBe(0);
    expect(devConfig.oauth?.redirectUris).toEqual([
      'http://localhost:3000/callback',
      'http://127.0.0.1:3000/callback',
    ]);
  });

  it('supports JWT_SECRET_LENGTH without raw secret and explicit JWT_ENABLED=false', () => {
    const secretLenConfig = parseEnvToAuthConfig(`
      JWT_ALG=HS256
      JWT_SECRET_LENGTH=48
      JWT_TTL_SECONDS=600
      JWT_ISSUER=https://auth.example.com
      JWT_AUDIENCE=https://api.example.com
      AUTH_RATE_LIMIT_ENABLED=true
      REFRESH_ROTATION_ENABLED=true
      REFRESH_JTI_REPLAY_PROTECTION=true
    `);
    expect(auditAuthConfig(secretLenConfig).passed).toBe(true);

    const disabledJwtConfig = parseEnvToAuthConfig(`
      JWT_ENABLED=false
      JWT_ALG=none
      AUTH_RATE_LIMIT_ENABLED=true
      REFRESH_ROTATION_ENABLED=true
      REFRESH_JTI_REPLAY_PROTECTION=true
    `);
    expect(auditAuthConfig(disabledJwtConfig).passed).toBe(true);
  });
});
