# Changelog

All notable changes to `@adamblansett/auth-session-hardener-check` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-08

### Added

- Security posture auditor (`auditAuthConfig`) and 12 built-in hardening rules (`AUTH-001` through `AUTH-012`) covering JWT, session cookies, CORS, OAuth/OIDC, endpoint rate limiting, and refresh token replay protection.
- Posture scoring (`0-100`) and letter grading (`A`-`F`) with severity counts (`critical`, `high`, `medium`, `low`).
- Output formatters: `formatAuthAuditMarkdown`, `formatAuthAuditJson`, and `formatAuthAuditSarif` (SARIF 2.1.0 for GitHub Code Scanning).
- `.env` configuration parser `parseEnvToAuthConfig(envContent)` supporting standard auth, session, CORS, OAuth, rate-limit, and refresh-token environment variables.
- CLI (`auth-hardener`) with `check <config.json>` and `check-env <envFile>` subcommands, `--format markdown|json|sarif`, and `--fail-on critical|high|medium` CI exit-code thresholds.
- Sample fixtures in `fixtures/` (`hardened-auth.json`, `insecure-auth.json`, `.env.hardened`, `.env.insecure`).
