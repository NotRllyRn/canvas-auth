# canvas-auth

Headless Canvas LMS OAuth2 token broker, CLI, and library for environments where student Personal Access Tokens are disabled.

## Commands

- Build / test / run: TBD once language stack (Go vs TypeScript) is finalized.

## Security invariants

- Never log, commit, or transmit OAuth `client_secret`, `access_token`, `refresh_token`, or Canvas cookies.
- Never forward Canvas auth headers or cookies to redirected file-storage origins (e.g., S3 / Instructure CDN).
- Keep code and docs school-agnostic (no hardcoded university domains).

## Done check

- TBD (will cover unit tests, lint/typecheck, and live token refresh smoke check).
