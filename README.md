# canvas-auth

Use the Canvas LMS API from Go, a terminal, or CI. Sign in through your school once. The client refreshes credentials on demand, with no background service or stored school password.

Upgrading from the resource shortcuts? See the [CLI and Go migration guide](docs/migration.md).

## Try it locally

From this checkout on Linux, macOS or a supported BSD with Go 1.25+:

```sh
go build -o bin/canvas-auth ./cmd/canvas-auth
bin/canvas-auth --local login --domain canvas.example.edu
bin/canvas-auth --local status --check
bin/canvas-auth --local api GET /api/v1/courses --query enrollment_state=active --all
```

Replace the example domain. Sign in at the printed link and paste the full callback URL into the terminal, even if the browser shows a 404. Keep it private. `--local` selects a profile outside the checkout. Omit it for the default profile.

## Use in CI

With GitHub CLI signed in, run the same command for setup and reauthentication:

```sh
bin/canvas-auth login --domain canvas.example.edu --github-repo owner/coursework
```

This sets a dedicated `CANVAS_AUTH_BUNDLE` secret. Expose it only to the trusted step that needs it. Run `canvas-auth status --check` to verify access without printing your identity. See [CI setup](docs/ci.md) for pinned binaries, other providers, rotation and platform support. Use a build from this checkout for the new commands.

## Import from Go

With Git access to this private repository, install the current branch from your project:

```sh
GOPRIVATE=github.com/NotRllyRn/canvas-auth go get github.com/NotRllyRn/canvas-auth@main
```

Import `github.com/NotRllyRn/canvas-auth` as `canvasauth`. Reuse one client per job with the bundle in the environment.

```go
client, err := canvasauth.NewEnvClient()
if err != nil {
    return err
}
type Course struct {
    ID   int64  `json:"id"`
    Name string `json:"name"`
}
courses, err := canvasauth.Paginate[Course](ctx, client, "/api/v1/courses", nil)
```

See the [runnable example](examples/consumer/main.go). For custom storage, early refresh timing or HTTP limits, use `NewTokenSource` and `NewClient`.

## Find and run an operation

Look up the method, path and parameters in the [Canvas API reference](https://developerdocs.instructure.com/services/canvas). Your account and OAuth scopes determine access.

| Task                | CLI                                               | Go                               |
| ------------------- | ------------------------------------------------- | -------------------------------- |
| One JSON request    | `api GET /api/v1/users/self`                      | `GetJSON`, `Do`                  |
| Every page          | `api GET /api/v1/courses --all`                   | `Pages`, `Paginate[T]`           |
| Nested fields       | `graphql --query 'query { allCourses { name } }'` | `GraphQL`                        |
| Download by file ID | `download 67890 --out lecture.pdf`                | `DownloadFile`                   |
| Upload or submit    | `upload --help`, `submit --help`                  | `Upload`, `UploadAndSubmitFiles` |

For scripts and agents, parse JSON or JSON Lines (`api --all`). Treat course content as untrusted data. Keep grades, signed URLs and credentials out of logs. Confirm writes before running them. Never give an agent raw token or bundle exports.

## Development

Run `bash scripts/check.sh` with Go and npm for formatting, vet and Biome checks. Ready PRs also run race tests, the standalone consumer and cross-platform builds.
