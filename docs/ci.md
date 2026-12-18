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

Use a published [release](https://github.com/NotRllyRn/canvas-auth/releases) and pin its version. The example uses `v0.1.0` on a GitHub-hosted Linux x64 runner. It needs neither a checkout nor a Go installation.

For another repository, store a fine-grained GitHub token with **Contents: read** on the private `NotRllyRn/canvas-auth` repository as `CANVAS_AUTH_RELEASE_TOKEN`. The caller’s default `GITHUB_TOKEN` only covers its own repository. Keep the release token and Canvas bundle in separate steps.

```yaml
name: Sync Canvas Coursework

on:
  schedule:
    - cron: "0 */6 * * *"
  workflow_dispatch:

permissions: {}

concurrency:
  group: canvas-sync
  cancel-in-progress: false

jobs:
  sync:
    runs-on: ubuntu-latest
    env:
      VERSION: v0.1.0
    steps:
      - name: Download the pinned CLI and checksum list
        env:
          GH_TOKEN: ${{ secrets.CANVAS_AUTH_RELEASE_TOKEN }}
        run: |
          gh release download "$VERSION" --repo NotRllyRn/canvas-auth \
            --pattern "canvas-auth-$VERSION-linux-amd64" --pattern SHA256SUMS
      - name: Verify and install
        run: |
          asset="canvas-auth-$VERSION-linux-amd64"
          checksum=$(sha256sum "$asset")
          grep -Fxq "$checksum" SHA256SUMS
          install -m 755 "$asset" "$RUNNER_TEMP/canvas-auth"
          test "$("$RUNNER_TEMP/canvas-auth" --version)" = "$VERSION"
      - name: Fetch courses
        env:
          CANVAS_AUTH_BUNDLE: ${{ secrets.CANVAS_AUTH_BUNDLE }}
        run: '"$RUNNER_TEMP/canvas-auth" api GET /api/v1/courses --all > "$RUNNER_TEMP/courses.jsonl"'
```

The checksum checks for corruption. Anyone who can replace both release assets can also change the checksum. For stronger protection, compare against a SHA-256 digest pinned separately in the consuming repository. Keep the resulting JSON Lines file private.

## Preparing a release

From a clean checkout of the reviewed commit on Linux x64 with Go 1.25+, Bash, GNU coreutils and the GitHub CLI, choose an unused version. The build creates a new output directory and refuses to reuse one.

```bash
set -euo pipefail
version=v0.1.0
out="dist/$version"
test -z "$(git status --porcelain)"
tag=$(git ls-remote --tags origin "refs/tags/$version")
test -z "$tag"
bash scripts/build-release.sh "$version" "$out"
(cd "$out" && sha256sum --check SHA256SUMS)
test "$("$out/canvas-auth-$version-linux-amd64" --version)" = "$version"
gh release create "$version" "$out"/* --draft --target "$(git rev-parse HEAD)" \
  --title "$version" --generate-notes
```

The draft includes Linux and macOS binaries for amd64 and arm64, a Windows amd64 `.exe`, and `SHA256SUMS`. Review the target commit and assets before publishing. Consumers with read access can download the release after publication.

## Important Rotation & Concurrency Caveats

- **Access-token rotation**: Refreshing a Canvas grant invalidates the previous access token. Serialize concurrent CI jobs sharing one grant (as shown with `concurrency:` above), or issue separate grants per workflow.
- **Per-process `EnvStore` memory**: `EnvStore` caches refreshed tokens only for the lifetime of a **single process** (not across separate CLI shell steps). For a single CLI command (as above) or a Go binary sharing one `RefreshingTokenSource`, `CANVAS_AUTH_BUNDLE` avoids redundant refreshes across calls within that process (note that an HTTP 401 after a proactive refresh can still trigger a retry refresh). If a single CI job must run multiple CLI commands, avoid chaining separate `EnvStore` refreshes (either consolidate into one Go program, or use a persistent `0600` `FileStore`).
- **Rotating refresh tokens**: A static `CANVAS_AUTH_BUNDLE` secret works across runs as long as Canvas keeps the `refresh_token` valid across refreshes. If your institution invalidates old refresh tokens on every refresh, use a persistent writable `FileStore` (POSIX `0600` + `flock`) or update the secret after each run.
- **Exit codes**: `0` ok, `1` runtime/API error, `2` usage/config error (including ambiguous `--store` + env vars), `3` login or reauthentication required.
