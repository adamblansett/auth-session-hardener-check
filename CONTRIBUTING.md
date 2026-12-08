# Contributing

Thank you for your interest in contributing to `@adamblansett/auth-session-hardener-check`!

## Development Setup

Requirements:

- Node.js `>=20.0.0`
- npm

Clone the repository and install dev dependencies:

```bash
git clone https://github.com/adamblansett/auth-session-hardener-check.git
cd auth-session-hardener-check
npm install
```

## Verification Checks

Before opening a pull request, ensure all checks pass locally:

```bash
npm run lint
npm run typecheck
npm run build
npm test
```

## Guidelines

- **Zero runtime dependencies:** Keep `dependencies` empty in `package.json`. All parsing, auditing, and SARIF/Markdown/JSON formatting should stay self-contained.
- **Strict TypeScript & ESLint:** Avoid `any` and follow inline type-import conventions enforced by ESLint.
- **Add tests for every rule or parser change:** Put unit tests in `tests/` and verify both hardened and insecure scenarios.
- **Security issues:** Do not open public issues for security vulnerabilities. Follow [SECURITY.md](./SECURITY.md).
