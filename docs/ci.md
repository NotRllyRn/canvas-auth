# CI & Automation Guide

## Exporting a Single CI Secret

After running `canvas-auth login --domain canvas.example.edu` locally, pipe the versioned bundle directly into your secret store (stdout refuses interactive terminals by default):

```bash
canvas-auth bundle | gh secret set CANVAS_AUTH_BUNDLE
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
      - run: ./canvas-auth status --verify
      - run: ./canvas-auth courses > courses.json
```

## Important Rotation & Concurrency Caveats

- **Access-token rotation**: Refreshing a Canvas grant invalidates the previous access token. Serialize concurrent CI jobs sharing one grant (as shown with `concurrency:` above), or issue separate grants per workflow.
- **Immutable CI secrets**: `EnvStore` keeps refreshed tokens in process memory for the duration of a single CI job. A static `CANVAS_AUTH_BUNDLE` secret works across runs as long as Canvas keeps the `refresh_token` valid across refreshes. If your institution rotates/invalidates refresh tokens on every refresh, use a persistent writable `FileStore` (POSIX `0600` + `flock`) or update the secret after runs.
- **Exit codes**: `0` ok, `1` runtime/API error, `2` usage/config error (including ambiguous `--store` + env vars), `3` login or reauthentication required.
