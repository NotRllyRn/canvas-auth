# canvas-auth

Zero-dependency Go library and CLI for headless Canvas LMS authentication and full API access (REST, GraphQL, file downloads, 3-step file uploads, and assignment submissions) at institutions that disable student Personal Access Tokens.

## What It Does

- **One-time browser-link OAuth2 bootstrap** (`mobile_verify` or custom OAuth client): sign in once on any device without storing SSO passwords or running a headless browser.
- **Pure-HTTP token refresh**: single-flight in-process and cross-process locked (`FileStore` `0600` + `flock`) refresh with versioned `CANVAS_AUTH_BUNDLE` support for CI.
- **Full Canvas API**: origin-bound REST (`while(1);` stripping, RFC 8288 `Link` pagination), GraphQL, credential-isolated streaming downloads, 3-step streaming uploads, and assignment submissions.

## Quick Start

### Platform support

Build with Go 1.25+. Linux, macOS, FreeBSD, NetBSD, OpenBSD and DragonFly BSD support local login, `FileStore`, `download` and `bundle --out`. On macOS and BSD, use trusted local paths.

On Windows and illumos, use `CANVAS_AUTH_BUNDLE` for API commands such as `courses` and `assignments`. Local credential storage and CLI file output are unavailable. See [platform limits](docs/ci.md#platform-limits).

### Install / Build

```bash
go install github.com/NotRllyRn/canvas-auth/cmd/canvas-auth@latest
# or static binary for CI:
CGO_ENABLED=0 go build -o canvas-auth ./cmd/canvas-auth
```

### 1. Authenticate Once

```bash
canvas-auth login --domain canvas.example.edu
```

Open the printed URL in any browser, sign in through your school's SSO/MFA, then paste the final callback URL (`https://sso.canvaslms.com/canvas/login?code=...`, which displays an expected 404 page).

### 2. Use the CLI

```bash
canvas-auth status --verify
canvas-auth courses
canvas-auth assignments --course 12345
canvas-auth modules --course 12345
canvas-auth files --course 12345
canvas-auth download 67890 --out ./lecture.pdf
canvas-auth upload --course 12345 ./notes.pdf
canvas-auth submit --course 12345 --assignment 54321 --file ./hw1.pdf
canvas-auth api GET /api/v1/courses --all
canvas-auth graphql --query 'query { allCourses { name } }'
```

### 3. Import as a Go Library

```go
package main

import (
	"context"
	"fmt"
	"log"

	canvasauth "github.com/NotRllyRn/canvas-auth"
)

func main() {
	ctx := context.Background()
	store := canvasauth.NewEnvStore(nil) // reads CANVAS_AUTH_BUNDLE or CANVAS_* env vars
	ts, err := canvasauth.NewTokenSource(canvasauth.TokenSourceConfig{Store: store})
	if err != nil {
		log.Fatal(err)
	}
	client, err := canvasauth.NewClient(canvasauth.ClientConfig{TokenSource: ts})
	if err != nil {
		log.Fatal(err)
	}
	courses, err := client.ListCourses(ctx, canvasauth.CoursesOptions{EnrollmentState: "active"})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("loaded %d courses\n", len(courses))
}
```

## CI Usage

See [docs/ci.md](docs/ci.md) for GitHub Actions examples, `CANVAS_AUTH_BUNDLE` setup, and token-rotation caveats.
