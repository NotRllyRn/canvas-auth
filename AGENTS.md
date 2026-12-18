# canvas-auth

Headless Canvas LMS OAuth2 token broker, CLI, and library (`github.com/NotRllyRn/canvas-auth`, Go 1.25+, zero external dependencies) for environments where student Personal Access Tokens are disabled.

## Commands

- Vet: `go vet ./...`
- Test: `go test -race -count=1 ./...`
- Build: `go build ./...`
- Static Linux build: `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...`

## Security invariants

- Never log, commit, or transmit OAuth `client_secret`, `access_token`, `refresh_token`, or Canvas cookies.
- Never forward Canvas auth headers or cookies to redirected file-storage origins (e.g., S3 / Instructure CDN).
- Keep code and docs school-agnostic (no hardcoded university domains).

## Done check

- `go vet ./... && go test -race -count=1 ./... && go build ./...`
