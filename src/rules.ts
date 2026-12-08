import type {
  AuthFinding,
  AuthSecurityConfig,
  CorsSecurityConfig,
  RateLimitEndpointRule,
  RuleDefinition,
  RuleId,
} from './types.js';

export const MAX_JWT_ACCESS_TTL_SECONDS = 3600;
export const MIN_HMAC_SECRET_LENGTH = 32;

const KNOWN_WEAK_SECRETS = new Set([
  'secret',
  'changeme',
  'change-me',
  'password',
  '123456',
  '12345678',
  'jwt-secret',
  'my-secret',
  'supersecret',
  'default',
  'test',
  'test-secret',
  'dev-secret',
  'development',
]);

export const AUTH_RULES: readonly RuleDefinition[] = [
  {
    id: 'AUTH-001',
    title: 'Weak or None JWT Signing Algorithm',
    severity: 'critical',
    category: 'jwt',
    description:
      'Detects JWT configurations allowing the "none" algorithm or symmetric HMAC algorithms (HS256/HS384/HS512) backed by weak or short (< 32 chars) secrets.',
    remediation:
      'Use an asymmetric signing algorithm (RS256, ES256, or EdDSA) or an HMAC key with at least 32 high-entropy characters, and reject "none".',
  },
  {
    id: 'AUTH-002',
    title: 'Excessive or Missing JWT Access Token Expiration',
    severity: 'high',
    category: 'jwt',
    description:
      'Detects JWT access tokens without an expiration (exp) claim or with a TTL exceeding 3600 seconds.',
    remediation:
      'Require the "exp" claim and set accessTokenTtlSeconds to 3600 seconds or less (recommended: 300-900 seconds).',
  },
  {
    id: 'AUTH-003',
    title: 'Missing JWT Issuer or Audience Validation',
    severity: 'medium',
    category: 'jwt',
    description:
      'Detects JWT verification configs that do not enforce both issuer (iss) and audience (aud) validation.',
    remediation:
      'Configure explicit non-empty jwt.issuer and jwt.audience values and keep validateIssuer and validateAudience enabled.',
  },
  {
    id: 'AUTH-004',
    title: 'Session Cookie Missing HttpOnly Flag',
    severity: 'high',
    category: 'cookie',
    description:
      'Detects session cookies that omit HttpOnly, leaving session identifiers readable by client-side scripts during XSS.',
    remediation: 'Set cookie.httpOnly to true on all session cookies.',
  },
  {
    id: 'AUTH-005',
    title: 'Session Cookie Missing Secure Flag or HTTPS Enforcement',
    severity: 'high',
    category: 'cookie',
    description:
      'Detects session cookies in non-development environments without the Secure attribute or with HTTPS enforcement disabled.',
    remediation:
      'Set cookie.secure to true and enforce HTTPS across all production and staging endpoints.',
  },
  {
    id: 'AUTH-006',
    title: 'Unsafe or Missing Cookie SameSite Attribute',
    severity: 'high',
    category: 'cookie',
    description:
      'Detects session cookies missing a SameSite attribute or configured with SameSite=None without the Secure flag.',
    remediation:
      'Set cookie.sameSite to "Strict" or "Lax" (or "None" only when cookie.secure is true).',
  },
  {
    id: 'AUTH-007',
    title: 'CORS Wildcard Origin with Credentials Enabled',
    severity: 'critical',
    category: 'cors',
    description:
      'Detects CORS configurations combining a wildcard (*) origin with allowCredentials: true.',
    remediation:
      'Replace wildcard "*" origins with an explicit allowlist of trusted origins when allowCredentials is enabled.',
  },
  {
    id: 'AUTH-008',
    title: 'CORS Unsafe Origin Reflection Without Allowlist',
    severity: 'high',
    category: 'cors',
    description:
      'Detects CORS configurations that reflect the request Origin header without validating against an explicit non-wildcard allowlist.',
    remediation:
      'Disable cors.reflectOrigin or constrain it with a strict non-empty cors.allowedOrigins allowlist.',
  },
  {
    id: 'AUTH-009',
    title: 'OAuth/OIDC Missing PKCE or Implicit Flow Enabled',
    severity: 'high',
    category: 'oauth',
    description:
      'Detects OAuth/OIDC configurations that do not require PKCE or allow the deprecated implicit grant flow.',
    remediation:
      'Enforce oauth.requirePkce: true, disable allowImplicitFlow, and use Authorization Code flow with PKCE.',
  },
  {
    id: 'AUTH-010',
    title: 'OAuth/OIDC Missing State Parameter or Non-HTTPS Redirect URI',
    severity: 'high',
    category: 'oauth',
    description:
      'Detects OAuth/OIDC configurations missing CSRF state enforcement or permitting non-HTTPS or wildcard redirect URIs.',
    remediation:
      'Set oauth.requireState: true and restrict oauth.redirectUris to exact HTTPS URLs.',
  },
  {
    id: 'AUTH-011',
    title: 'Missing Rate Limiting on Auth Endpoints',
    severity: 'high',
    category: 'rate-limit',
    description:
      'Detects missing or disabled rate limiting across login, token, and refresh endpoints.',
    remediation:
      'Enable rate limiting with positive maxRequests and windowSeconds on login, token, and refresh endpoints.',
  },
  {
    id: 'AUTH-012',
    title: 'Refresh Token Rotation or JTI Replay Protection Disabled',
    severity: 'high',
    category: 'refresh-token',
    description:
      'Detects refresh token configurations that disable single-use token rotation or JTI replay protection.',
    remediation:
      'Enable both refreshToken.rotationEnabled and refreshToken.jtiReplayProtection to detect and block token replay.',
  },
];

const RULES_BY_ID = new Map<RuleId, RuleDefinition>(
  AUTH_RULES.map((rule) => [rule.id, rule]),
);

function makeFinding(
  ruleId: RuleId,
  message: string,
  path?: string,
): AuthFinding {
  const rule = RULES_BY_ID.get(ruleId);
  if (!rule) {
    throw new Error(`Unknown rule ID: ${ruleId}`);
  }
  const finding: AuthFinding = {
    ruleId: rule.id,
    title: rule.title,
    severity: rule.severity,
    category: rule.category,
    message,
    remediation: rule.remediation,
  };
  if (path !== undefined) {
    finding.path = path;
  }
  return finding;
}

function isWeakSecret(secret: string): boolean {
  const trimmed = secret.trim();
  if (trimmed.length < MIN_HMAC_SECRET_LENGTH) {
    return true;
  }
  if (KNOWN_WEAK_SECRETS.has(trimmed.toLowerCase())) {
    return true;
  }
  const uniqueChars = new Set(trimmed).size;
  return uniqueChars < 8;
}

function collectCorsOrigins(cors: CorsSecurityConfig): string[] {
  const collected: string[] = [];
  if (typeof cors.allowOrigin === 'string') {
    collected.push(cors.allowOrigin);
  }
  if (Array.isArray(cors.allowedOrigins)) {
    for (const origin of cors.allowedOrigins) {
      if (typeof origin === 'string') {
        collected.push(origin);
      }
    }
  }
  return collected;
}

function isEndpointRateLimited(
  value: boolean | RateLimitEndpointRule | undefined,
): boolean {
  if (value === true) {
    return true;
  }
  if (!value || typeof value !== 'object') {
    return false;
  }
  if (value.enabled === false) {
    return false;
  }
  if (
    value.maxRequests !== undefined &&
    (!Number.isFinite(value.maxRequests) || value.maxRequests <= 0)
  ) {
    return false;
  }
  if (
    value.windowSeconds !== undefined &&
    (!Number.isFinite(value.windowSeconds) || value.windowSeconds <= 0)
  ) {
    return false;
  }
  return true;
}

function isSafeRedirectUri(
  uri: string,
  environment: AuthSecurityConfig['environment'],
): boolean {
  if (uri.includes('*')) {
    return false;
  }
  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return false;
  }
  if (parsed.protocol === 'https:') {
    return true;
  }
  if (
    environment === 'development' &&
    parsed.protocol === 'http:' &&
    (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1')
  ) {
    return true;
  }
  return false;
}

function evaluateJwtRules(config: AuthSecurityConfig): AuthFinding[] {
  const jwt = config.jwt;
  if (!jwt || jwt.enabled === false) {
    return [];
  }

  const findings: AuthFinding[] = [];
  const algorithms: string[] = [];
  if (typeof jwt.algorithm === 'string' && jwt.algorithm.trim().length > 0) {
    algorithms.push(jwt.algorithm.trim());
  }
  if (Array.isArray(jwt.allowedAlgorithms)) {
    for (const alg of jwt.allowedAlgorithms) {
      if (typeof alg === 'string' && alg.trim().length > 0) {
        algorithms.push(alg.trim());
      }
    }
  }

  const hasNoneAlg = algorithms.some((alg) => alg.toLowerCase() === 'none');
  const hmacAlgs = algorithms.filter((alg) => /^HS\d+$/i.test(alg));

  if (hasNoneAlg) {
    findings.push(
      makeFinding(
        'AUTH-001',
        'JWT configuration permits the unsigned "none" algorithm.',
        'jwt.algorithm',
      ),
    );
  } else if (hmacAlgs.length > 0) {
    if (jwt.secret !== undefined) {
      if (isWeakSecret(jwt.secret)) {
        findings.push(
          makeFinding(
            'AUTH-001',
            `Symmetric JWT algorithm (${hmacAlgs.join(', ')}) uses a weak or short (< ${MIN_HMAC_SECRET_LENGTH} chars) signing secret.`,
            'jwt.secret',
          ),
        );
      }
    } else if (jwt.secretLength !== undefined) {
      if (!Number.isFinite(jwt.secretLength) || jwt.secretLength < MIN_HMAC_SECRET_LENGTH) {
        findings.push(
          makeFinding(
            'AUTH-001',
            `Symmetric JWT algorithm (${hmacAlgs.join(', ')}) secretLength (${String(jwt.secretLength)}) is below ${MIN_HMAC_SECRET_LENGTH} characters.`,
            'jwt.secretLength',
          ),
        );
      }
    } else {
      findings.push(
        makeFinding(
          'AUTH-001',
          `Symmetric JWT algorithm (${hmacAlgs.join(', ')}) is configured without secret or secretLength verification metadata (>= ${MIN_HMAC_SECRET_LENGTH} chars).`,
          'jwt.algorithm',
        ),
      );
    }
  }

  const ttl = jwt.accessTokenTtlSeconds;
  if (jwt.requireExp === false) {
    findings.push(
      makeFinding(
        'AUTH-002',
        'JWT expiration (exp) requirement is explicitly disabled.',
        'jwt.requireExp',
      ),
    );
  } else if (ttl === undefined || !Number.isFinite(ttl) || ttl <= 0) {
    findings.push(
      makeFinding(
        'AUTH-002',
        'JWT access token TTL is missing or non-positive, leaving token lifetime unbounded.',
        'jwt.accessTokenTtlSeconds',
      ),
    );
  } else if (ttl > MAX_JWT_ACCESS_TTL_SECONDS) {
    findings.push(
      makeFinding(
        'AUTH-002',
        `JWT access token TTL (${ttl}s) exceeds the maximum recommended ${MAX_JWT_ACCESS_TTL_SECONDS}s.`,
        'jwt.accessTokenTtlSeconds',
      ),
    );
  }

  const missingIssuer =
    jwt.validateIssuer === false ||
    typeof jwt.issuer !== 'string' ||
    jwt.issuer.trim().length === 0;
  const missingAudience =
    jwt.validateAudience === false ||
    typeof jwt.audience !== 'string' ||
    jwt.audience.trim().length === 0;

  if (missingIssuer || missingAudience) {
    const missingParts: string[] = [];
    if (missingIssuer) {
      missingParts.push('issuer (iss)');
    }
    if (missingAudience) {
      missingParts.push('audience (aud)');
    }
    findings.push(
      makeFinding(
        'AUTH-003',
        `JWT validation is missing ${missingParts.join(' and ')} enforcement.`,
        'jwt',
      ),
    );
  }

  return findings;
}

function evaluateCookieRules(config: AuthSecurityConfig): AuthFinding[] {
  const cookie = config.cookie;
  if (!cookie || cookie.enabled === false) {
    return [];
  }

  const findings: AuthFinding[] = [];
  const isProdLike = config.environment !== 'development';

  if (cookie.httpOnly !== true) {
    findings.push(
      makeFinding(
        'AUTH-004',
        'Session cookie is missing HttpOnly: true and is exposed to document.cookie.',
        'cookie.httpOnly',
      ),
    );
  }

  if (
    isProdLike &&
    (cookie.secure !== true ||
      config.httpsEnforced === false ||
      cookie.httpsEnforced === false)
  ) {
    findings.push(
      makeFinding(
        'AUTH-005',
        'Session cookie lacks Secure: true or HTTPS enforcement in a non-development environment.',
        'cookie.secure',
      ),
    );
  }

  const sameSite =
    typeof cookie.sameSite === 'string' ? cookie.sameSite.trim().toLowerCase() : '';
  if (sameSite.length === 0) {
    findings.push(
      makeFinding(
        'AUTH-006',
        'Session cookie is missing an explicit SameSite attribute.',
        'cookie.sameSite',
      ),
    );
  } else if (sameSite !== 'strict' && sameSite !== 'lax' && sameSite !== 'none') {
    findings.push(
      makeFinding(
        'AUTH-006',
        `Session cookie has an invalid SameSite value ("${cookie.sameSite ?? ''}").`,
        'cookie.sameSite',
      ),
    );
  } else if (sameSite === 'none' && cookie.secure !== true) {
    findings.push(
      makeFinding(
        'AUTH-006',
        'Session cookie sets SameSite=None without Secure: true.',
        'cookie.sameSite',
      ),
    );
  }

  return findings;
}

function evaluateCorsRules(config: AuthSecurityConfig): AuthFinding[] {
  const cors = config.cors;
  if (!cors || cors.enabled === false) {
    return [];
  }

  const findings: AuthFinding[] = [];
  const origins = collectCorsOrigins(cors).map((o) => o.trim());
  const hasWildcard = origins.some((o) => o === '*');
  const explicitOrigins = origins.filter((o) => o.length > 0 && o !== '*');

  if (cors.allowCredentials === true && hasWildcard) {
    findings.push(
      makeFinding(
        'AUTH-007',
        'CORS combines wildcard origin "*" with allowCredentials: true.',
        'cors.allowedOrigins',
      ),
    );
  }

  if (cors.reflectOrigin === true && explicitOrigins.length === 0) {
    findings.push(
      makeFinding(
        'AUTH-008',
        'CORS enables reflectOrigin: true without a non-wildcard origin allowlist.',
        'cors.reflectOrigin',
      ),
    );
  }

  return findings;
}

function evaluateOAuthRules(config: AuthSecurityConfig): AuthFinding[] {
  const oauth = config.oauth;
  if (!oauth || oauth.enabled === false) {
    return [];
  }

  const findings: AuthFinding[] = [];
  const hasImplicitGrant = (oauth.grantTypes ?? []).some(
    (grant) => typeof grant === 'string' && grant.trim().toLowerCase() === 'implicit',
  );
  const hasImplicitResponse = (oauth.responseTypes ?? []).some((resp) => {
    if (typeof resp !== 'string') {
      return false;
    }
    const parts = resp.trim().toLowerCase().split(/\s+/);
    return parts.includes('token');
  });

  if (
    oauth.requirePkce !== true ||
    oauth.allowImplicitFlow === true ||
    hasImplicitGrant ||
    hasImplicitResponse
  ) {
    const reasons: string[] = [];
    if (oauth.requirePkce !== true) {
      reasons.push('PKCE is not enforced (requirePkce !== true)');
    }
    if (oauth.allowImplicitFlow === true || hasImplicitGrant || hasImplicitResponse) {
      reasons.push('deprecated implicit flow is enabled');
    }
    findings.push(
      makeFinding(
        'AUTH-009',
        `OAuth/OIDC configuration is vulnerable: ${reasons.join('; ')}.`,
        'oauth',
      ),
    );
  }

  const invalidRedirectUris = (oauth.redirectUris ?? []).filter(
    (uri) => typeof uri !== 'string' || !isSafeRedirectUri(uri, config.environment),
  );
  const missingState = oauth.requireState !== true;

  if (missingState || invalidRedirectUris.length > 0) {
    const reasons: string[] = [];
    if (missingState) {
      reasons.push('state parameter enforcement is disabled');
    }
    if (invalidRedirectUris.length > 0) {
      reasons.push(
        `unsafe/non-HTTPS redirect URI(s): ${invalidRedirectUris.join(', ')}`,
      );
    }
    findings.push(
      makeFinding(
        'AUTH-010',
        `OAuth/OIDC validation failed: ${reasons.join('; ')}.`,
        'oauth',
      ),
    );
  }

  return findings;
}

function evaluateRateLimitRules(config: AuthSecurityConfig): AuthFinding[] {
  const rateLimit = config.rateLimit;
  if (!rateLimit || rateLimit.enabled === false) {
    return [
      makeFinding(
        'AUTH-011',
        'Rate limiting is missing or disabled for login, token, and refresh endpoints.',
        'rateLimit',
      ),
    ];
  }

  const missingEndpoints: Array<'login' | 'token' | 'refresh'> = [];
  if (!isEndpointRateLimited(rateLimit.login)) {
    missingEndpoints.push('login');
  }
  if (!isEndpointRateLimited(rateLimit.token)) {
    missingEndpoints.push('token');
  }
  if (!isEndpointRateLimited(rateLimit.refresh)) {
    missingEndpoints.push('refresh');
  }

  if (missingEndpoints.length > 0) {
    return [
      makeFinding(
        'AUTH-011',
        `Rate limiting is missing or invalid on endpoint(s): ${missingEndpoints.join(', ')}.`,
        'rateLimit',
      ),
    ];
  }

  return [];
}

function evaluateRefreshTokenRules(config: AuthSecurityConfig): AuthFinding[] {
  const refreshToken = config.refreshToken;
  if (refreshToken?.enabled === false) {
    return [];
  }

  if (!refreshToken) {
    return [
      makeFinding(
        'AUTH-012',
        'Refresh token rotation and JTI replay protection are not configured.',
        'refreshToken',
      ),
    ];
  }

  const missingControls: string[] = [];
  if (refreshToken.rotationEnabled !== true) {
    missingControls.push('rotationEnabled');
  }
  if (refreshToken.jtiReplayProtection !== true) {
    missingControls.push('jtiReplayProtection');
  }

  if (missingControls.length > 0) {
    return [
      makeFinding(
        'AUTH-012',
        `Refresh token protection is missing: ${missingControls.join(', ')}.`,
        'refreshToken',
      ),
    ];
  }

  return [];
}

export function evaluateAllAuthRules(config: AuthSecurityConfig): AuthFinding[] {
  return [
    ...evaluateJwtRules(config),
    ...evaluateCookieRules(config),
    ...evaluateCorsRules(config),
    ...evaluateOAuthRules(config),
    ...evaluateRateLimitRules(config),
    ...evaluateRefreshTokenRules(config),
  ];
}
