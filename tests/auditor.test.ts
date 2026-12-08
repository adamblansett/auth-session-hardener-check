import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  AUTH_RULES,
  auditAuthConfig,
  formatAuthAuditJson,
  formatAuthAuditMarkdown,
  type AuthSecurityConfig,
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');

function loadFixture(name: string): AuthSecurityConfig {
  const raw = readFileSync(path.join(repoRoot, 'fixtures', name), 'utf8');
  return JSON.parse(raw) as AuthSecurityConfig;
}

function createHardenedBase(): AuthSecurityConfig {
  return loadFixture('hardened-auth.json');
}

describe('auditAuthConfig', () => {
  it('scores hardened-auth.json as 100 / grade A with zero findings', () => {
    const config = loadFixture('hardened-auth.json');
    const report = auditAuthConfig(config);

    expect(report.postureScore).toBe(100);
    expect(report.grade).toBe('A');
    expect(report.passed).toBe(true);
    expect(report.totalFindings).toBe(0);
    expect(report.rulesChecked).toBe(12);
    expect(report.counts).toEqual({ critical: 0, high: 0, medium: 0, low: 0 });
    expect(report.findings).toEqual([]);
  });

  it('flags all 12 rules AUTH-001 through AUTH-012 on insecure-auth.json', () => {
    const config = loadFixture('insecure-auth.json');
    const report = auditAuthConfig(config);

    const expectedIds = AUTH_RULES.map((rule) => rule.id);
    const actualIds = report.findings.map((finding) => finding.ruleId);

    expect(actualIds).toEqual(expectedIds);
    expect(report.totalFindings).toBe(12);
    expect(report.passed).toBe(false);
    expect(report.postureScore).toBe(0);
    expect(report.grade).toBe('F');
    expect(report.counts).toEqual({ critical: 2, high: 9, medium: 1, low: 0 });
  });

  it('AUTH-001: flags JWT "none" algorithm and short/weak HS256 secrets, allows strong >=32 char secrets', () => {
    const noneAlg = createHardenedBase();
    noneAlg.jwt = { ...noneAlg.jwt, algorithm: 'none' };
    expect(auditAuthConfig(noneAlg).findings.map((f) => f.ruleId)).toEqual(['AUTH-001']);

    const shortSecret = createHardenedBase();
    shortSecret.jwt = { ...shortSecret.jwt, algorithm: 'HS256', secret: 'too-short' };
    expect(auditAuthConfig(shortSecret).findings.map((f) => f.ruleId)).toEqual(['AUTH-001']);

    const repeatedSecret = createHardenedBase();
    repeatedSecret.jwt = {
      ...repeatedSecret.jwt,
      algorithm: 'HS256',
      secret: 'a'.repeat(40),
    };
    expect(auditAuthConfig(repeatedSecret).findings.map((f) => f.ruleId)).toEqual(['AUTH-001']);

    const strongHs256 = createHardenedBase();
    strongHs256.jwt = {
      ...strongHs256.jwt,
      algorithm: 'HS256',
      secretLength: 64,
    };
    expect(auditAuthConfig(strongHs256).findings).toEqual([]);
  });

  it('AUTH-002: flags JWT TTL > 3600s or missing expiration', () => {
    const longTtl = createHardenedBase();
    longTtl.jwt = { ...longTtl.jwt, accessTokenTtlSeconds: 7200 };
    expect(auditAuthConfig(longTtl).findings.map((f) => f.ruleId)).toEqual(['AUTH-002']);

    const noExp = createHardenedBase();
    noExp.jwt = { ...noExp.jwt, requireExp: false };
    expect(auditAuthConfig(noExp).findings.map((f) => f.ruleId)).toEqual(['AUTH-002']);

    const missingTtl = createHardenedBase();
    delete missingTtl.jwt?.accessTokenTtlSeconds;
    expect(auditAuthConfig(missingTtl).findings.map((f) => f.ruleId)).toEqual(['AUTH-002']);
  });

  it('AUTH-003: flags missing JWT issuer (iss) or audience (aud) validation', () => {
    const noIssuer = createHardenedBase();
    if (noIssuer.jwt) {
      noIssuer.jwt.issuer = '';
    }
    expect(auditAuthConfig(noIssuer).findings.map((f) => f.ruleId)).toEqual(['AUTH-003']);

    const disabledAud = createHardenedBase();
    if (disabledAud.jwt) {
      disabledAud.jwt.validateAudience = false;
    }
    expect(auditAuthConfig(disabledAud).findings.map((f) => f.ruleId)).toEqual(['AUTH-003']);
  });

  it('AUTH-004: flags session cookie missing HttpOnly', () => {
    const config = createHardenedBase();
    if (config.cookie) {
      config.cookie.httpOnly = false;
    }
    const report = auditAuthConfig(config);
    expect(report.findings.map((f) => f.ruleId)).toEqual(['AUTH-004']);
    expect(report.postureScore).toBe(85);
    expect(report.grade).toBe('B');
  });

  it('AUTH-005: flags session cookie missing Secure in production, allows dev HTTP', () => {
    const prodInsecure = createHardenedBase();
    if (prodInsecure.cookie) {
      prodInsecure.cookie.secure = false;
    }
    expect(auditAuthConfig(prodInsecure).findings.map((f) => f.ruleId)).toEqual(['AUTH-005']);

    const devHttp = createHardenedBase();
    devHttp.environment = 'development';
    if (devHttp.cookie) {
      devHttp.cookie.secure = false;
    }
    expect(auditAuthConfig(devHttp).findings).toEqual([]);
  });

  it('AUTH-006: flags missing SameSite or SameSite=None without Secure', () => {
    const missingSameSite = createHardenedBase();
    delete missingSameSite.cookie?.sameSite;
    expect(auditAuthConfig(missingSameSite).findings.map((f) => f.ruleId)).toEqual(['AUTH-006']);

    const noneWithoutSecure = createHardenedBase();
    noneWithoutSecure.environment = 'development';
    if (noneWithoutSecure.cookie) {
      noneWithoutSecure.cookie.sameSite = 'None';
      noneWithoutSecure.cookie.secure = false;
    }
    expect(auditAuthConfig(noneWithoutSecure).findings.map((f) => f.ruleId)).toEqual(['AUTH-006']);
  });

  it('AUTH-007: flags CORS wildcard "*" combined with allowCredentials: true', () => {
    const config = createHardenedBase();
    config.cors = {
      allowedOrigins: ['*'],
      allowCredentials: true,
    };
    const report = auditAuthConfig(config);
    expect(report.findings.map((f) => f.ruleId)).toEqual(['AUTH-007']);
    expect(report.postureScore).toBe(75);
    expect(report.grade).toBe('C');
  });

  it('AUTH-008: flags CORS reflectOrigin: true without explicit allowlist', () => {
    const config = createHardenedBase();
    config.cors = {
      reflectOrigin: true,
      allowedOrigins: [],
      allowCredentials: false,
    };
    expect(auditAuthConfig(config).findings.map((f) => f.ruleId)).toEqual(['AUTH-008']);
  });

  it('AUTH-009: flags OAuth/OIDC missing PKCE or deprecated implicit flow', () => {
    const noPkce = createHardenedBase();
    if (noPkce.oauth) {
      noPkce.oauth.requirePkce = false;
    }
    expect(auditAuthConfig(noPkce).findings.map((f) => f.ruleId)).toEqual(['AUTH-009']);

    const implicitFlow = createHardenedBase();
    if (implicitFlow.oauth) {
      implicitFlow.oauth.responseTypes = ['id_token token'];
    }
    expect(auditAuthConfig(implicitFlow).findings.map((f) => f.ruleId)).toEqual(['AUTH-009']);
  });

  it('AUTH-010: flags OAuth/OIDC missing state enforcement or non-HTTPS redirect URI', () => {
    const noState = createHardenedBase();
    if (noState.oauth) {
      noState.oauth.requireState = false;
    }
    expect(auditAuthConfig(noState).findings.map((f) => f.ruleId)).toEqual(['AUTH-010']);

    const httpRedirect = createHardenedBase();
    if (httpRedirect.oauth) {
      httpRedirect.oauth.redirectUris = ['http://app.example.com/callback'];
    }
    expect(auditAuthConfig(httpRedirect).findings.map((f) => f.ruleId)).toEqual(['AUTH-010']);
  });

  it('AUTH-011: flags missing rate limiting on login, token, or refresh endpoints', () => {
    const missingRefreshLimit = createHardenedBase();
    if (missingRefreshLimit.rateLimit) {
      delete missingRefreshLimit.rateLimit.refresh;
    }
    expect(auditAuthConfig(missingRefreshLimit).findings.map((f) => f.ruleId)).toEqual([
      'AUTH-011',
    ]);

    const disabledRateLimit = createHardenedBase();
    disabledRateLimit.rateLimit = { enabled: false };
    expect(auditAuthConfig(disabledRateLimit).findings.map((f) => f.ruleId)).toEqual(['AUTH-011']);
  });

  it('AUTH-012: flags disabled refresh token rotation or JTI replay protection', () => {
    const noRotation = createHardenedBase();
    if (noRotation.refreshToken) {
      noRotation.refreshToken.rotationEnabled = false;
    }
    expect(auditAuthConfig(noRotation).findings.map((f) => f.ruleId)).toEqual(['AUTH-012']);

    const noJti = createHardenedBase();
    if (noJti.refreshToken) {
      noJti.refreshToken.jtiReplayProtection = false;
    }
    expect(auditAuthConfig(noJti).findings.map((f) => f.ruleId)).toEqual(['AUTH-012']);
  });

  it('formats reports cleanly as both Markdown and JSON', () => {
    const insecure = auditAuthConfig(loadFixture('insecure-auth.json'));
    const md = formatAuthAuditMarkdown(insecure);
    const json = formatAuthAuditJson(insecure);

    expect(md).toContain('# Auth & Session Hardening Audit');
    expect(md).toContain('| AUTH-001 | CRITICAL |');
    expect(md).toContain('| AUTH-012 | HIGH |');

    const parsed = JSON.parse(json) as { postureScore: number; totalFindings: number };
    expect(parsed.postureScore).toBe(0);
    expect(parsed.totalFindings).toBe(12);

    const hardenedMd = formatAuthAuditMarkdown(auditAuthConfig(createHardenedBase()));
    expect(hardenedMd).toContain('100/100');
    expect(hardenedMd).toContain('No findings detected');
  });
});
