# canvas-auth

Go library and CLI for the Canvas LMS API. Sign in through your browser once, then use REST, GraphQL and file workflows from Go or CI. OAuth refresh runs over HTTP until the grant expires or is revoked. No stored school password or browser automation.

## Import from Go

Use Go 1.25+ and Git credentials with read access to this private repository.

```sh
GOPRIVATE=github.com/NotRllyRn/canvas-auth go get github.com/NotRllyRn/canvas-auth@latest
```

Reuse a client across requests. The [runnable consumer](examples/consumer/main.go) creates one from `CANVAS_AUTH_BUNDLE` and requests the fields its application needs.

```go
type Assignment struct {
    Name string     `json:"name"`
    Due  *time.Time `json:"due_at"`
}

items, err := canvasauth.Paginate[Assignment](ctx, client,
    "/api/v1/courses/12345/assignments", url.Values{"bucket": {"upcoming"}})
```

| Need                            | Interface                                                             |
| ------------------------------- | --------------------------------------------------------------------- |
| One JSON response or a write    | `client.GetJSON`, `client.Do`                                         |
| All items or one page at a time | `canvasauth.Paginate[T]`, `client.Pages`                              |
| Unknown or newly added fields   | Use `json.RawMessage` as the result type                              |
| GraphQL and partial errors      | `client.GraphQL`, `client.GraphQLRaw`                                 |
| File transfers and submissions  | `client.DownloadFile`, `client.Upload`, `client.UploadAndSubmitFiles` |

The built-in `List*` and `Get*` resource helpers decode only the fields in their Go structs. Use your own result type for additional `include[]` fields such as `submission`. See the [Canvas API reference](https://developerdocs.instructure.com/services/canvas).

## Use the CLI

For CI, [install a pinned release binary](docs/ci.md#github-actions-example) without a Go toolchain. Run `canvas-auth --version` to check the installed version. Source builds print `dev`.

To build from a checkout and sign in on Linux, macOS or a supported BSD, run

```sh
go build -o ./canvas-auth ./cmd/canvas-auth
./canvas-auth login --domain canvas.example.edu
```

Open the printed link and sign in through your school. Paste the full callback URL into the CLI, even if the callback page displays a 404. Keep this URL private.

Inside a Git checkout, interactive login offers a private profile outside the working tree. If you accept, use `./canvas-auth --local status` and put `--local` before other commands too. See [repository login](docs/ci.md#repository-login) for one-command CI setup and reauthentication.

```sh
./canvas-auth status --verify
./canvas-auth api GET /api/v1/courses --all
./canvas-auth assignments --course 12345 --include submission
./canvas-auth graphql --query 'query { allCourses { name } }'
./canvas-auth download 67890 --out ./lecture.pdf
```

`api` and `graphql` emit compact JSON. `api --all` emits one JSON record per line. The `courses`, `assignments`, `modules` and `files` shortcuts return a single array across pages. These commands and `whoami` preserve the fields Canvas sends. Treat their output as private, including grades and signed file URLs.

See [CI setup](docs/ci.md) for GitHub Actions, credential storage, rotation and platform limits. Windows and illumos require environment credentials and lack local CLI file output.

## Development

Run `bash scripts/check.sh` with Go and npm. It checks Go formatting and vet results, then runs pinned Biome checks on Markdown and workflow YAML. Draft PRs and pushes to `main` run this quick check. Ready PRs also run race tests, consumer builds and cross-platform release checks.
