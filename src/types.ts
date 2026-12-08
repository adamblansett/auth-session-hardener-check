export type Severity = 'critical' | 'high' | 'medium' | 'low';

export type Grade = 'A' | 'B' | 'C' | 'D' | 'F';

export type RuleId =
  | 'AUTH-001'
  | 'AUTH-002'
  | 'AUTH-003'
  | 'AUTH-004'
  | 'AUTH-005'
  | 'AUTH-006'
  | 'AUTH-007'
  | 'AUTH-008'
  | 'AUTH-009'
  | 'AUTH-010'
  | 'AUTH-011'
  | 'AUTH-012';

export type RuleCategory =
  | 'jwt'
  | 'cookie'
  | 'cors'
  | 'oauth'
  | 'rate-limit'
  | 'refresh-token';

export interface JwtSecurityConfig {
  enabled?: boolean;
  algorithm?: string;
  allowedAlgorithms?: readonly string[];
  secret?: string;
  secretLength?: number;
  accessTokenTtlSeconds?: number;
  requireExp?: boolean;
  issuer?: string;
  audience?: string;
  validateIssuer?: boolean;
  validateAudience?: boolean;
}

export interface SessionCookieSecurityConfig {
  enabled?: boolean;
  httpOnly?: boolean;
  secure?: boolean;
  sameSite?: 'Strict' | 'Lax' | 'None' | 'strict' | 'lax' | 'none' | string;
  httpsEnforced?: boolean;
}

export interface CorsSecurityConfig {
  enabled?: boolean;
  allowedOrigins?: readonly string[];
  allowOrigin?: string;
  allowCredentials?: boolean;
  reflectOrigin?: boolean;
}

export interface OAuthSecurityConfig {
  enabled?: boolean;
  requirePkce?: boolean;
  allowImplicitFlow?: boolean;
  grantTypes?: readonly string[];
  responseTypes?: readonly string[];
  requireState?: boolean;
  redirectUris?: readonly string[];
}

export interface RateLimitEndpointRule {
  enabled?: boolean;
  maxRequests?: number;
  windowSeconds?: number;
}

export interface RateLimitSecurityConfig {
  enabled?: boolean;
  login?: boolean | RateLimitEndpointRule;
  token?: boolean | RateLimitEndpointRule;
  refresh?: boolean | RateLimitEndpointRule;
}

export interface RefreshTokenSecurityConfig {
  enabled?: boolean;
  rotationEnabled?: boolean;
  jtiReplayProtection?: boolean;
  reuseDetection?: boolean;
  maxTtlSeconds?: number;
}

export interface AuthSecurityConfig {
  environment?: 'production' | 'staging' | 'development';
  httpsEnforced?: boolean;
  jwt?: JwtSecurityConfig;
  cookie?: SessionCookieSecurityConfig;
  cors?: CorsSecurityConfig;
  oauth?: OAuthSecurityConfig;
  rateLimit?: RateLimitSecurityConfig;
  refreshToken?: RefreshTokenSecurityConfig;
}

export interface RuleDefinition {
  id: RuleId;
  title: string;
  severity: Severity;
  category: RuleCategory;
  description: string;
  remediation: string;
}

export interface AuthFinding {
  ruleId: RuleId;
  title: string;
  severity: Severity;
  category: RuleCategory;
  message: string;
  remediation: string;
  path?: string;
}

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface AuthAuditReport {
  postureScore: number;
  grade: Grade;
  passed: boolean;
  counts: SeverityCounts;
  totalFindings: number;
  rulesChecked: number;
  findings: AuthFinding[];
}
