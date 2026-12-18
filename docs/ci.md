# CI & Automation Guide

## Platform limits

- **Linux** supports local login and `FileStore`. For `download --out`, `download --dir` and `bundle --out`, the CLI holds open directory handles and uses `linkat` to publish a complete file without overwriting an existing entry.
- **macOS, FreeBSD, NetBSD, OpenBSD and DragonFly BSD** support the same commands. The CLI uses Go’s `os.Root` to publish files. Use an output directory you own with no group or other write access. A shared sticky directory is allowed only if you or root own it.
- **Windows and illumos** do not support local login, `FileStore`, `--client-secret-file`, both CLI download modes and `bundle --out`. Create the bundle on a supported host and inject it as `CANVAS_AUTH_BUNDLE` for API commands. Go callers can stream downloads to their own `io.Writer`.

Use private directories for credentials. On macOS, BSD and illumos, use trusted paths for local file operations. If another user can replace a directory component with a named pipe during traversal, Go’s `os.Root.OpenRoot` can block before the CLI verifies the opened directory. On illumos, the same risk applies to the input file itself. Prefer Linux for runners with untrusted local users.

## Exporting a Single CI Secret

After running `canvas-auth login --domain canvas.example.edu` locally, export the versioned bundle directly into your secret store (`--unsafe-stdout` is required explicitly so secrets are never accidentally logged in terminals, files, or CI step logs):

```bash
canvas-auth bundle --unsafe-stdout | gh secret set CANVAS_AUTH_BUNDLE
```

## GitHub Actions Example

```yaml
name: Sync Canvas Coursework

on:
  schedule:
    - cron: "0 */6 * * *"
  workflow_dispatch:

concurrency:
  group: canvas-sync
  cancel-in-progress: false

jobs:
  sync:
    runs-on: ubuntu-latest
    env:
      CANVAS_AUTH_BUNDLE: ${{ secrets.CANVAS_AUTH_BUNDLE }}
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: stable
      - run: go build -o ./canvas-auth ./cmd/canvas-auth
      - run: ./canvas-auth courses > courses.json
```

## Important Rotation & Concurrency Caveats

- **Access-token rotation**: Refreshing a Canvas grant invalidates the previous access token. Serialize concurrent CI jobs sharing one grant (as shown with `concurrency:` above), or issue separate grants per workflow.
- **Per-process `EnvStore` memory**: `EnvStore` caches refreshed tokens only for the lifetime of a **single process** (not across separate CLI shell steps). For a single CLI command (as above) or a Go binary sharing one `RefreshingTokenSource`, `CANVAS_AUTH_BUNDLE` avoids redundant refreshes across calls within that process (note that an HTTP 401 after a proactive refresh can still trigger a retry refresh). If a single CI job must run multiple CLI commands, avoid chaining separate `EnvStore` refreshes (either consolidate into one Go program, or use a persistent `0600` `FileStore`).
- **Rotating refresh tokens**: A static `CANVAS_AUTH_BUNDLE` secret works across runs as long as Canvas keeps the `refresh_token` valid across refreshes. If your institution invalidates old refresh tokens on every refresh, use a persistent writable `FileStore` (POSIX `0600` + `flock`) or update the secret after each run.
- **Exit codes**: `0` ok, `1` runtime/API error, `2` usage/config error (including ambiguous `--store` + env vars), `3` login or reauthentication required.
