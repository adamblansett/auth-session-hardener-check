import type {
  AuthSecurityConfig,
  CorsSecurityConfig,
  JwtSecurityConfig,
  OAuthSecurityConfig,
  RateLimitEndpointRule,
  RateLimitSecurityConfig,
  RefreshTokenSecurityConfig,
  SessionCookieSecurityConfig,
} from './types.js';

function parseEnvEntries(envContent: string): Map<string, string> {
  const entries = new Map<string, string>();
  const lines = envContent.split(/\r?\n/);

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (trimmed.length === 0 || trimmed.startsWith('#')) {
      continue;
    }

    const withoutExport = trimmed.startsWith('export ')
      ? trimmed.slice('export '.length).trimStart()
      : trimmed;

    const eqIndex = withoutExport.indexOf('=');
    if (eqIndex <= 0) {
      continue;
    }

    const key = withoutExport.slice(0, eqIndex).trim().toUpperCase();
    if (key.length === 0) {
      continue;
    }

    const rawValue = withoutExport.slice(eqIndex + 1).trim();
    const value = parseEnvValue(rawValue);
    entries.set(key, value);
  }

  return entries;
}

function parseEnvValue(rawValue: string): string {
  if (rawValue.length === 0) {
    return '';
  }

  const firstChar = rawValue[0];
  if (firstChar === '"' || firstChar === "'") {
    let result = '';
    for (let i = 1; i < rawValue.length; i += 1) {
      const ch = rawValue[i];
      if (firstChar === '"' && ch === '\\' && i + 1 < rawValue.length) {
        const next = rawValue[i + 1];
        if (next === 'n') {
          result += '\n';
        } else if (next === 'r') {
          result += '\r';
        } else if (next === 't') {
          result += '\t';
        } else {
          result += next;
        }
        i += 1;
        continue;
      }
      if (ch === firstChar) {
        return result;
      }
      result += ch;
    }
    return result;
  }

  return rawValue.replace(/\s+#.*$/, '').trim();
}

function parseBoolean(value: string | undefined): boolean | undefined {
  if (value === undefined) {
    return undefined;
  }
  const normalized = value.trim().toLowerCase();
  if (normalized === 'true' || normalized === '1' || normalized === 'yes' || normalized === 'on') {
    return true;
  }
  if (normalized === 'false' || normalized === '0' || normalized === 'no' || normalized === 'off') {
    return false;
  }
  return undefined;
}

function parseNumber(value: string | undefined): number | undefined {
  if (value === undefined) {
    return undefined;
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return undefined;
  }
  const parsed = Number(trimmed);
  return Number.isFinite(parsed) ? parsed : undefined;
}

function parseCsvList(value: string | undefined): string[] | undefined {
  if (value === undefined) {
    return undefined;
  }
  const items = value
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
  return items;
}

function parseEnvironment(
  value: string | undefined,
): AuthSecurityConfig['environment'] | undefined {
  if (value === undefined) {
    return undefined;
  }
  const normalized = value.trim().toLowerCase();
  if (normalized === 'production' || normalized === 'prod') {
    return 'production';
  }
  if (normalized === 'staging' || normalized === 'stage') {
    return 'staging';
  }
  if (
    normalized === 'development' ||
    normalized === 'dev' ||
    normalized === 'local' ||
    normalized === 'test'
  ) {
    return 'development';
  }
  return undefined;
}

function firstPresent(entries: Map<string, string>, keys: readonly string[]): string | undefined {
  for (const key of keys) {
    if (entries.has(key)) {
      return entries.get(key);
    }
  }
  return undefined;
}

function hasAnyKey(entries: Map<string, string>, keys: readonly string[]): boolean {
  return keys.some((key) => entries.has(key));
}

function buildJwtConfig(entries: Map<string, string>): JwtSecurityConfig | undefined {
  const jwtKeys = [
    'JWT_ENABLED',
    'JWT_ALG',
    'JWT_ALGORITHM',
    'JWT_ALLOWED_ALGS',
    'JWT_ALLOWED_ALGORITHMS',
    'JWT_SECRET',
    'JWT_SECRET_LENGTH',
    'JWT_TTL_SECONDS',
    'JWT_ACCESS_TOKEN_TTL_SECONDS',
    'JWT_REQUIRE_EXP',
    'JWT_ISSUER',
    'JWT_AUDIENCE',
    'JWT_VALIDATE_ISSUER',
    'JWT_VALIDATE_AUDIENCE',
  ];
  if (!hasAnyKey(entries, jwtKeys)) {
    return undefined;
  }

  const jwt: JwtSecurityConfig = {};
  const enabled = parseBoolean(entries.get('JWT_ENABLED'));
  if (enabled !== undefined) {
    jwt.enabled = enabled;
  }

  const algorithm = firstPresent(entries, ['JWT_ALG', 'JWT_ALGORITHM']);
  if (algorithm !== undefined) {
    jwt.algorithm = algorithm;
  }

  const allowedAlgorithms = parseCsvList(
    firstPresent(entries, ['JWT_ALLOWED_ALGS', 'JWT_ALLOWED_ALGORITHMS']),
  );
  if (allowedAlgorithms !== undefined) {
    jwt.allowedAlgorithms = allowedAlgorithms;
  }

  if (entries.has('JWT_SECRET')) {
    jwt.secret = entries.get('JWT_SECRET');
  }

  const secretLength = parseNumber(entries.get('JWT_SECRET_LENGTH'));
  if (secretLength !== undefined) {
    jwt.secretLength = secretLength;
  }

  const ttl = parseNumber(firstPresent(entries, ['JWT_TTL_SECONDS', 'JWT_ACCESS_TOKEN_TTL_SECONDS']));
  if (ttl !== undefined) {
    jwt.accessTokenTtlSeconds = ttl;
  }

  const requireExp = parseBoolean(entries.get('JWT_REQUIRE_EXP'));
  if (requireExp !== undefined) {
    jwt.requireExp = requireExp;
  }

  if (entries.has('JWT_ISSUER')) {
    jwt.issuer = entries.get('JWT_ISSUER');
  }

  if (entries.has('JWT_AUDIENCE')) {
    jwt.audience = entries.get('JWT_AUDIENCE');
  }

  const validateIssuer = parseBoolean(entries.get('JWT_VALIDATE_ISSUER'));
  if (validateIssuer !== undefined) {
    jwt.validateIssuer = validateIssuer;
  }

  const validateAudience = parseBoolean(entries.get('JWT_VALIDATE_AUDIENCE'));
  if (validateAudience !== undefined) {
    jwt.validateAudience = validateAudience;
  }

  return jwt;
}

function buildCookieConfig(entries: Map<string, string>): SessionCookieSecurityConfig | undefined {
  const cookieKeys = [
    'SESSION_COOKIE_ENABLED',
    'SESSION_HTTP_ONLY',
    'SESSION_SECURE_COOKIE',
    'SESSION_SECURE',
    'SESSION_SAME_SITE',
    'SESSION_HTTPS_ENFORCED',
  ];
  if (!hasAnyKey(entries, cookieKeys)) {
    return undefined;
  }

  const cookie: SessionCookieSecurityConfig = {};
  const enabled = parseBoolean(entries.get('SESSION_COOKIE_ENABLED'));
  if (enabled !== undefined) {
    cookie.enabled = enabled;
  }

  const httpOnly = parseBoolean(entries.get('SESSION_HTTP_ONLY'));
  if (httpOnly !== undefined) {
    cookie.httpOnly = httpOnly;
  }

  const secure = parseBoolean(firstPresent(entries, ['SESSION_SECURE_COOKIE', 'SESSION_SECURE']));
  if (secure !== undefined) {
    cookie.secure = secure;
  }

  if (entries.has('SESSION_SAME_SITE')) {
    cookie.sameSite = entries.get('SESSION_SAME_SITE');
  }

  const httpsEnforced = parseBoolean(entries.get('SESSION_HTTPS_ENFORCED'));
  if (httpsEnforced !== undefined) {
    cookie.httpsEnforced = httpsEnforced;
  }

  return cookie;
}

function buildCorsConfig(entries: Map<string, string>): CorsSecurityConfig | undefined {
  const corsKeys = [
    'CORS_ENABLED',
    'CORS_ALLOWED_ORIGINS',
    'CORS_ALLOW_ORIGIN',
    'CORS_ALLOW_CREDENTIALS',
    'CORS_REFLECT_ORIGIN',
  ];
  if (!hasAnyKey(entries, corsKeys)) {
    return undefined;
  }

  const cors: CorsSecurityConfig = {};
  const enabled = parseBoolean(entries.get('CORS_ENABLED'));
  if (enabled !== undefined) {
    cors.enabled = enabled;
  }

  const allowedOrigins = parseCsvList(entries.get('CORS_ALLOWED_ORIGINS'));
  if (allowedOrigins !== undefined) {
    cors.allowedOrigins = allowedOrigins;
  }

  if (entries.has('CORS_ALLOW_ORIGIN')) {
    cors.allowOrigin = entries.get('CORS_ALLOW_ORIGIN');
  }

  const allowCredentials = parseBoolean(entries.get('CORS_ALLOW_CREDENTIALS'));
  if (allowCredentials !== undefined) {
    cors.allowCredentials = allowCredentials;
  }

  const reflectOrigin = parseBoolean(entries.get('CORS_REFLECT_ORIGIN'));
  if (reflectOrigin !== undefined) {
    cors.reflectOrigin = reflectOrigin;
  }

  return cors;
}

function buildOAuthConfig(entries: Map<string, string>): OAuthSecurityConfig | undefined {
  const oauthKeys = [
    'OAUTH_ENABLED',
    'OAUTH_REQUIRE_PKCE',
    'OAUTH_ALLOW_IMPLICIT_FLOW',
    'OAUTH_GRANT_TYPES',
    'OAUTH_RESPONSE_TYPES',
    'OAUTH_REQUIRE_STATE',
    'OAUTH_REDIRECT_URIS',
  ];
  if (!hasAnyKey(entries, oauthKeys)) {
    return undefined;
  }

  const oauth: OAuthSecurityConfig = {};
  const enabled = parseBoolean(entries.get('OAUTH_ENABLED'));
  if (enabled !== undefined) {
    oauth.enabled = enabled;
  }

  const requirePkce = parseBoolean(entries.get('OAUTH_REQUIRE_PKCE'));
  if (requirePkce !== undefined) {
    oauth.requirePkce = requirePkce;
  }

  const allowImplicitFlow = parseBoolean(entries.get('OAUTH_ALLOW_IMPLICIT_FLOW'));
  if (allowImplicitFlow !== undefined) {
    oauth.allowImplicitFlow = allowImplicitFlow;
  }

  const grantTypes = parseCsvList(entries.get('OAUTH_GRANT_TYPES'));
  if (grantTypes !== undefined) {
    oauth.grantTypes = grantTypes;
  }

  const responseTypes = parseCsvList(entries.get('OAUTH_RESPONSE_TYPES'));
  if (responseTypes !== undefined) {
    oauth.responseTypes = responseTypes;
  }

  const requireState = parseBoolean(entries.get('OAUTH_REQUIRE_STATE'));
  if (requireState !== undefined) {
    oauth.requireState = requireState;
  }

  const redirectUris = parseCsvList(entries.get('OAUTH_REDIRECT_URIS'));
  if (redirectUris !== undefined) {
    oauth.redirectUris = redirectUris;
  }

  return oauth;
}

function buildRateLimitEndpoint(
  endpointFlag: boolean | undefined,
  defaultEnabled: boolean | undefined,
  maxRequests: number | undefined,
  windowSeconds: number | undefined,
): boolean | RateLimitEndpointRule | undefined {
  const effective = endpointFlag ?? defaultEnabled;
  if (effective === undefined) {
    return undefined;
  }
  if (!effective) {
    return false;
  }
  if (maxRequests !== undefined || windowSeconds !== undefined) {
    const rule: RateLimitEndpointRule = { enabled: true };
    if (maxRequests !== undefined) {
      rule.maxRequests = maxRequests;
    }
    if (windowSeconds !== undefined) {
      rule.windowSeconds = windowSeconds;
    }
    return rule;
  }
  return true;
}

function buildRateLimitConfig(entries: Map<string, string>): RateLimitSecurityConfig | undefined {
  const rateLimitKeys = [
    'AUTH_RATE_LIMIT_ENABLED',
    'AUTH_RATE_LIMIT_LOGIN',
    'AUTH_RATE_LIMIT_TOKEN',
    'AUTH_RATE_LIMIT_REFRESH',
    'AUTH_RATE_LIMIT_MAX_REQUESTS',
    'AUTH_RATE_LIMIT_WINDOW_SECONDS',
  ];
  if (!hasAnyKey(entries, rateLimitKeys)) {
    return undefined;
  }

  const enabled = parseBoolean(entries.get('AUTH_RATE_LIMIT_ENABLED'));
  if (enabled === false) {
    return { enabled: false };
  }

  const maxRequests = parseNumber(entries.get('AUTH_RATE_LIMIT_MAX_REQUESTS'));
  const windowSeconds = parseNumber(entries.get('AUTH_RATE_LIMIT_WINDOW_SECONDS'));
  const defaultEndpointEnabled = enabled === true ? true : undefined;

  const rateLimit: RateLimitSecurityConfig = {
    enabled: enabled ?? true,
  };

  const login = buildRateLimitEndpoint(
    parseBoolean(entries.get('AUTH_RATE_LIMIT_LOGIN')),
    defaultEndpointEnabled,
    maxRequests,
    windowSeconds,
  );
  if (login !== undefined) {
    rateLimit.login = login;
  }

  const token = buildRateLimitEndpoint(
    parseBoolean(entries.get('AUTH_RATE_LIMIT_TOKEN')),
    defaultEndpointEnabled,
    maxRequests,
    windowSeconds,
  );
  if (token !== undefined) {
    rateLimit.token = token;
  }

  const refresh = buildRateLimitEndpoint(
    parseBoolean(entries.get('AUTH_RATE_LIMIT_REFRESH')),
    defaultEndpointEnabled,
    maxRequests,
    windowSeconds,
  );
  if (refresh !== undefined) {
    rateLimit.refresh = refresh;
  }

  return rateLimit;
}

function buildRefreshTokenConfig(
  entries: Map<string, string>,
): RefreshTokenSecurityConfig | undefined {
  const refreshKeys = [
    'REFRESH_TOKEN_ENABLED',
    'REFRESH_ROTATION_ENABLED',
    'REFRESH_JTI_REPLAY_PROTECTION',
    'REFRESH_TOKEN_JTI_REPLAY_PROTECTION',
    'REFRESH_REUSE_DETECTION',
    'REFRESH_MAX_TTL_SECONDS',
  ];
  if (!hasAnyKey(entries, refreshKeys)) {
    return undefined;
  }

  const refreshToken: RefreshTokenSecurityConfig = {};
  const enabled = parseBoolean(entries.get('REFRESH_TOKEN_ENABLED'));
  if (enabled !== undefined) {
    refreshToken.enabled = enabled;
  }

  const rotationEnabled = parseBoolean(entries.get('REFRESH_ROTATION_ENABLED'));
  if (rotationEnabled !== undefined) {
    refreshToken.rotationEnabled = rotationEnabled;
  }

  const jtiReplayProtection = parseBoolean(
    firstPresent(entries, ['REFRESH_JTI_REPLAY_PROTECTION', 'REFRESH_TOKEN_JTI_REPLAY_PROTECTION']),
  );
  if (jtiReplayProtection !== undefined) {
    refreshToken.jtiReplayProtection = jtiReplayProtection;
  }

  const reuseDetection = parseBoolean(entries.get('REFRESH_REUSE_DETECTION'));
  if (reuseDetection !== undefined) {
    refreshToken.reuseDetection = reuseDetection;
  }

  const maxTtlSeconds = parseNumber(entries.get('REFRESH_MAX_TTL_SECONDS'));
  if (maxTtlSeconds !== undefined) {
    refreshToken.maxTtlSeconds = maxTtlSeconds;
  }

  return refreshToken;
}

/**
 * Parses `.env` file content into an {@link AuthSecurityConfig} suitable for {@link auditAuthConfig}.
 */
export function parseEnvToAuthConfig(envContent: string): AuthSecurityConfig {
  const entries = parseEnvEntries(envContent);
  const config: AuthSecurityConfig = {};

  const environment = parseEnvironment(
    firstPresent(entries, ['NODE_ENV', 'APP_ENV', 'AUTH_ENV']),
  );
  if (environment !== undefined) {
    config.environment = environment;
  }

  const httpsEnforced = parseBoolean(
    firstPresent(entries, ['HTTPS_ENFORCED', 'FORCE_HTTPS', 'APP_HTTPS_ENFORCED']),
  );
  if (httpsEnforced !== undefined) {
    config.httpsEnforced = httpsEnforced;
  }

  const jwt = buildJwtConfig(entries);
  if (jwt !== undefined) {
    config.jwt = jwt;
  }

  const cookie = buildCookieConfig(entries);
  if (cookie !== undefined) {
    config.cookie = cookie;
  }

  const cors = buildCorsConfig(entries);
  if (cors !== undefined) {
    config.cors = cors;
  }

  const oauth = buildOAuthConfig(entries);
  if (oauth !== undefined) {
    config.oauth = oauth;
  }

  const rateLimit = buildRateLimitConfig(entries);
  if (rateLimit !== undefined) {
    config.rateLimit = rateLimit;
  }

  const refreshToken = buildRefreshTokenConfig(entries);
  if (refreshToken !== undefined) {
    config.refreshToken = refreshToken;
  }

  return config;
}
