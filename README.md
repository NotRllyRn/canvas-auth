# canvas-auth

Headless Canvas LMS authentication and API client for institutions that disable student Personal Access Tokens.

## Status

Scaffolding stage. Planned capabilities:

- **Mobile OAuth2 token bootstrap**: one-time login via browser link to obtain a long-lived Canvas `refresh_token` without storing SSO passwords.
- **Pure-HTTP token refresh**: automatic `access_token` renewal for local scripts, library imports, and CI workflows with zero browser overhead.
- **Full Canvas API & file transfers**: REST, GraphQL, safe file downloads (no credential leaks to storage CDNs), and 3-step file uploads/submissions.

## Getting Started

Language runtime (Go vs TypeScript) and CLI/library entry points are being finalized.
