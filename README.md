# canvas-auth

Use Canvas LMS from your terminal, Go app, or CI job. Sign in through your school. Tokens refresh on demand without storing your password.

## Quick start

On macOS or Linux, use Go 1.25+ with [Go’s bin directory on your PATH](docs/guide.md#install-the-cli). Or [download the CLI](docs/guide.md#install-without-go) and skip the first line.

```sh
go install github.com/NotRllyRn/canvas-auth/cmd/canvas-auth@latest
canvas-auth login --domain canvas.example.edu
canvas-auth api /api/v1/courses --all
```

Run each line separately. Replace `canvas.example.edu` with your Canvas host. Press Enter if asked about a checkout. After signing in, paste the final URL **only into the CLI**. It contains a private code, even on a 404 page.

[**More in-depth details →**](docs/guide.md) · [Go example](examples/consumer/main.go) · [CI setup](docs/ci.md)

![Your CLI, Go app or CI job uses canvas-auth to access Canvas courses, grades, files and submissions.](docs/architecture.svg)
