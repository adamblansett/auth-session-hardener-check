# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in `@adamblansett/auth-session-hardener-check` (such as a false negative in a security rule, parser bypass, or CLI safety issue), please **do not** report it via a public GitHub issue.

Instead:

1. Use [GitHub Private Vulnerability Reporting](https://github.com/adamblansett/auth-session-hardener-check/security/advisories/new) if enabled on the repository, or contact the maintainer directly via GitHub (`@adamblansett`).
2. Include a minimal reproduction (JSON or `.env` fixture, expected rule ID, and observed output).
3. Allow reasonable time for a fix and coordinated disclosure before sharing details publicly.

## Scope Notes

- This package audits configuration objects and `.env` files **locally and offline** without making network requests or logging secrets.
- Never commit real production secrets (`JWT_SECRET`, OAuth client secrets, or live session keys) into fixtures or bug reports; use synthetic placeholders instead.
