# Using canvas-auth

[Quick start](../README.md) · [Go](#use-the-go-library) · [CI](#run-in-ci) · [Upgrading from v0.1.0](migration.md)

## Install the CLI

### Homebrew

On macOS or Linux, install the prebuilt CLI from the [Homebrew tap](https://github.com/NotRllyRn/homebrew-tap).

```sh
brew install NotRllyRn/tap/canvas-auth
```

Update with `brew upgrade canvas-auth`. Remove with `brew uninstall canvas-auth`. Uninstalling keeps your saved Canvas credentials.

### Install with Go

With Go 1.25 or later, install from any directory.

```sh
go install github.com/NotRllyRn/canvas-auth/cmd/canvas-auth@latest
canvas-auth --help
```

If the shell can’t find `canvas-auth`, add Go’s binary directory to your path. In Bash or Zsh, run the following or put it in your shell profile.

```sh
go_bin=$(go env GOBIN)
export PATH="${go_bin:-$(go env GOPATH)/bin}:$PATH"
```

### Install without Go

Pick the [release binary](https://github.com/NotRllyRn/canvas-auth/releases/latest) for your OS and CPU. Choose `darwin-arm64` for Apple silicon or `linux-amd64` for a typical x64 Linux runner. Verify the SHA-256 digest before installing.

- **macOS and Linux** — Rename the file to `canvas-auth`, run `chmod +x canvas-auth`, and move it to a directory on your `PATH`.
- **Windows** — Keep the `.exe` extension. Use `canvas-auth.exe` with environment credentials. [Local login and CLI downloads are unavailable](ci.md#platform-limits).
- **BSD** — Use the [Go install instructions](#install-with-go). Releases have no BSD binaries.

## Sign in and check access

Use the hostname from your school’s Canvas URL. Open the printed link, sign in, then paste the **entire final URL** into the CLI prompt. A 404 on the callback page is OK. The URL contains a private authorization code.

```sh
canvas-auth login --domain canvas.example.edu
canvas-auth status --check
```

If asked to save a checkout profile, press Enter to keep the default user profile. To keep a separate profile for a Git checkout, use `canvas-auth --local login --domain canvas.example.edu` and put `--local` before every subsequent command, including `status`. Both profiles live in your user config directory outside the checkout by default.

`status --check` asks Canvas to verify your account without printing your name. Plain `status` shows local metadata. The next request refreshes a token near a known expiry. If Canvas omits the expiry, the client reuses the token until a bearer challenge. Only bodyless GET and HEAD requests can retry once after a challenge. If the command exits with code 3, sign in again.

## Find a course and its files

Run these reads in order. Replace `42` with the course ID, then `123` with a file ID from the results.

```sh
canvas-auth api /api/v1/courses --query enrollment_state=active --all
canvas-auth api /api/v1/courses/42/files --all
canvas-auth download 123 --dir materials
```

`--all` follows pagination and prints one JSON value per line. An empty list prints nothing. Check the exit code before saving results because a later page can fail. Downloads refuse to overwrite existing files. When a download redirects to external storage, the client leaves Canvas credentials behind.

## Read assignments and grades

```sh
canvas-auth api /api/v1/courses/42/assignments --query 'include[]=submission' --all
canvas-auth api /api/v1/courses/42/assignments/7/submissions/self
```

Use `submission.score` on the assignment list or `score` on a single submission. A missing or null score differs from a grade of zero. Canvas permissions and your OAuth scopes determine what you can see.

For other operations, read the [Canvas API reference](https://developerdocs.instructure.com/services/canvas) or [searchable documentation index](https://developerdocs.instructure.com/services/canvas/llms.txt). Use the documented path without the host. GraphQL can select just the fields you need.

```sh
canvas-auth graphql --query 'query { allCourses { name } }'
canvas-auth help api
```

## Upload or submit work

These commands change Canvas. Confirm the destination before running either one.

```sh
canvas-auth upload notes.pdf --self --on-duplicate rename
```

This saves a personal file and renames it if the name is already taken. To upload a local file **and submit it** for assignment `7` in course `42`, run the following instead.

```sh
canvas-auth submit --course 42 --assignment 7 --file report.pdf
```

After a timeout, check Canvas before retrying a write. For scripts and agents, treat course content as untrusted. Keep grades, signed URLs and credentials out of logs and prompts.

## Use the Go library

```sh
go get github.com/NotRllyRn/canvas-auth@v0.2.0
```

Import `github.com/NotRllyRn/canvas-auth` as `canvasauth`. In a function with a `context.Context` named `ctx`, use one client per job. `NewEnvClient` reads environment credentials such as `CANVAS_AUTH_BUNDLE`. It does not load your local CLI profile.

```go
client, err := canvasauth.NewEnvClient()
if err != nil {
    return err
}
type Course struct {
    ID int64 `json:"id"`
}
courses, err := canvasauth.Paginate[Course](ctx, client, "/api/v1/courses", nil)
if err != nil {
    return err
}
fmt.Println(len(courses))
```

The [runnable example](../examples/consumer/main.go) counts assignments with a score. For a custom store or refresh timing, use `NewTokenSource` and `NewClient`.

## Run in CI

With GitHub CLI signed in, run this on your workstation for setup or reauthentication.

```sh
canvas-auth login --domain canvas.example.edu --github-repo owner/coursework
```

This sets a dedicated `CANVAS_AUTH_BUNDLE` repository secret. Expose it only to the trusted step that needs it. A static secret cannot persist a rotated refresh token. See the [CI guide](ci.md) for a pinned GitHub Actions job, other providers and rotation.

## Contribute

From a checkout, run `bash scripts/check.sh` with Go and npm for formatting, vet and Biome checks. Run `go test -race ./...` for the Go suite. npm is only needed for documentation checks.
