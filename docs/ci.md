# CI & Automation Guide

## Check access

With the current checkout installed, run `canvas-auth status --check` to make one live identity check. This is a diagnostic. A job can run its read directly without a separate check.

```json
{
	"source": "env",
	"verified": true,
	"access_valid": true,
	"expiry_known": false,
	"has_refresh_token": true,
	"refreshed": false,
	"refresh_token_rotated": false
}
```

- Use the exit code for CI. `0` means Canvas confirmed a user, `1` means API or runtime error, `2` means usage or configuration error and `3` means login required.
- `expiry_known: false` means Canvas gave no usable expiry. A successful check can reuse the original token for days. Only `refreshed` proves an OAuth refresh during this invocation. A changed refresh token sets `refresh_token_rotated`. A static secret cannot save the replacement.
- `access_valid` estimates local usability with the default 60-second early refresh margin. A live check can pass inside that margin. Use `verified` for live access. Plain `status` reads local metadata. `status --verify` includes identity. Both retain the legacy zero timestamp for unknown expiry.
- Bodyless GET and HEAD requests retry once on a Canvas 401 Bearer challenge for a missing or invalid token. For a bare 401 or insufficient scope, check permissions, OAuth scopes and whether a proxy stripped the challenge. A 401 never triggers a retry of a write or GraphQL request.

In Go, `TokenSourceConfig.Skew` controls the early refresh margin. `source.RefreshStats()` reports successful refreshes and rotation over that source's lifetime, including successful exchanges followed by a store error. A short-lived runner must still handle a store error.

## Platform limits

- **Linux** supports local login and `FileStore`. For `download --out`, `download --dir` and `bundle --out`, the CLI holds open directory handles and uses `linkat` to publish a complete file without overwriting an existing entry.
- **macOS, FreeBSD, NetBSD, OpenBSD and DragonFly BSD** support the same commands. The CLI uses Go’s `os.Root` to publish files. Use an output directory you own with no group or other write access. A shared sticky directory is allowed only if you or root own it.
- **Windows and illumos** do not support local login, `FileStore`, `--client-secret-file`, both CLI download modes and `bundle --out`. Create the bundle on a supported host and inject it as `CANVAS_AUTH_BUNDLE` for API commands. Go callers can stream downloads to their own `io.Writer`.

Use private directories for credentials. On macOS, BSD and illumos, use trusted paths for local file operations. If another user can replace a directory component with a named pipe during traversal, Go’s `os.Root.OpenRoot` can block before the CLI verifies the opened directory. On illumos, the same risk applies to the input file itself. Prefer Linux for runners with untrusted local users.

## Repository login

These login options require a build from this checkout or a release that includes them. They are absent from `v0.1.0`. Run setup on your trusted workstation. For a static CI secret, choose a client with a reusable refresh token. See [rotation and concurrency](#important-rotation--concurrency-caveats).

### GitHub and Blacksmith

Sign in to the GitHub CLI with permission to set Actions secrets. Run this same command for first login and reauthentication.

```sh
canvas-auth login --domain canvas.example.edu --github-repo owner/coursework
```

Complete the browser sign-in and paste the callback URL when prompted. After the exchange, the CLI requires a refresh token and passes the encoded session directly to `gh secret set CANVAS_AUTH_BUNDLE` over stdin. This creates or replaces the secret for the specified GitHub.com repo, leaving your local credentials alone. GitHub Actions jobs running on Blacksmith use the same GitHub secret.

Run login separately for each repo. The OAuth purpose includes a stable destination ID and a fresh grant label for each CI login. Canvas can [regenerate the access token for a matching purpose](https://github.com/instructure/canvas-lms/blob/master/lib/canvas/oauth/token.rb) without issuing another refresh token. A fresh label keeps a retry from matching the previous grant. If Canvas omits the refresh token, the CLI leaves the CI secret untouched.

**Keep the returned `grant_label`.** Replacing a secret does not revoke the previous Canvas grant. After verifying the new job, review obsolete grants in Canvas Settings → Approved Integrations, including any created by failed uploads. Check which jobs use a grant before revoking it. Canvas controls token reuse and can invalidate other sessions for the same client. Separate bundles still have the permissions of your Canvas account. Trust everyone who can change the receiving workflow and runner.

### Local checkout

When interactive login detects a Git working tree, it offers to save a local profile. Accept to select this checkout, or decline to use the normal user profile. No Git remote is required. To skip the question and explicitly select the checkout, run

```sh
canvas-auth --local login --domain canvas.example.edu
canvas-auth --local status --verify
```

Use an absolute config path outside the checkout. Checkout logins and ordinary local logins request fresh grants by default. A custom `--purpose` on an ordinary login keeps its exact value. If Canvas omits a refresh token, the CLI preserves any existing refreshable profile.

The checkout's absolute path selects a private `0600` JSON file under the user config directory, outside the working tree. Subdirectories share it. Moving the checkout changes the profile, and another checkout at the same path can reuse it. Use a trusted config directory. Ordinary commands without `--local` keep their existing credential selection. The CLI never chooses an upload destination from Git metadata.

### Forgejo and other providers

Use a trusted CLI or helper that upserts one secret from stdin. Pass its executable and literal arguments after `--`. No shell is inserted. The helper receives the entire base64url bundle without a newline. Keep the secret out of command arguments, logs and temp files. The CLI discards helper output, requires exit code zero and waits up to 60 seconds. If it fails, check provider permissions and rerun login. There is no automatic fallback to disk.

```sh
canvas-auth login --domain canvas.example.edu --secret-command -- \
  python3 -I "$HOME/bin/forgejo-secret.py" owner/coursework
```

For example, save this helper outside your checkout, replace the example host with your trusted Forgejo server and supply `FORGEJO_TOKEN` through your local secret manager. The [Forgejo repository secrets API](https://codeberg.org/forgejo/forgejo/src/branch/forgejo/routers/api/v1/repo/action.go) accepts a JSON `data` field over HTTPS.

```python
import http.client, json, os, re, sys

repo = sys.argv[1]
if not re.fullmatch(r"[\w-]+/[\w.-]+", repo) or repo.split("/")[1] in (".", ".."):
    sys.exit(1)
conn = http.client.HTTPSConnection("forge.example.org", timeout=30)
conn.request("PUT", f"/api/v1/repos/{repo}/actions/secrets/CANVAS_AUTH_BUNDLE",
             json.dumps({"data": sys.stdin.read()}),
             {"Authorization": "token " + os.environ["FORGEJO_TOKEN"],
              "Content-Type": "application/json"})
sys.exit(0 if conn.getresponse().status in (201, 204) else 1)
```

Only use helpers you trust with your entire Canvas session. Include a destination in the arguments, or give each destination a unique `--purpose` if your helper selects it from the environment. Configure the CI platform to expose the secret as `CANVAS_AUTH_BUNDLE` only in the step that needs it.

## Exporting an existing session

On `v0.1.0`, or to intentionally share a local grant, pipe the bundle directly into your secret store. The bundle is base64url-encoded and contains plaintext credentials. Never run the export alone.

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
      SHA256: 11e683e804c7886b35680532580fe3986ed9334f162f649a814a8dcc27e7e088
    steps:
      - name: Download the pinned CLI
        env:
          GH_TOKEN: ${{ secrets.CANVAS_AUTH_RELEASE_TOKEN }}
        run: |
          gh release download "$VERSION" --repo NotRllyRn/canvas-auth \
            --pattern "canvas-auth-$VERSION-linux-amd64"
      - name: Verify and install
        run: |
          asset="canvas-auth-$VERSION-linux-amd64"
          printf '%s  %s\n' "$SHA256" "$asset" | sha256sum --check -
          install -m 755 "$asset" "$RUNNER_TEMP/canvas-auth"
          test "$("$RUNNER_TEMP/canvas-auth" --version)" = "$VERSION"
      - name: Fetch courses
        env:
          CANVAS_AUTH_BUNDLE: ${{ secrets.CANVAS_AUTH_BUNDLE }}
        run: '"$RUNNER_TEMP/canvas-auth" api GET /api/v1/courses --all > "$RUNNER_TEMP/courses.jsonl"'
```

Pin the digest in your consuming repo. When updating the version or platform, independently verify the binary against a trusted build and update both values together. Downloading the checksum alongside the binary would let someone replace both. Keep the resulting JSON Lines file private.

## Before scheduling a job

Start with a manual run in a private test repository. Fetch a small resource the account can read and keep the response out of logs. Repeat on fresh runners at your normal interval. With a known expiry, check after two separate expiry windows. With an unknown expiry, report continued access and wait for a natural refresh. Avoid forcing refresh on a shared grant. Test uploads and submissions only in a sandbox course. Check the actual permissions, file sizes and rate limits for your job. The CLI does not automatically back off on throttling or replay failed writes.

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

[Canvas public clients rotate refresh tokens](https://github.com/instructure/canvas-lms/blob/master/lib/canvas/oauth/grant_types/refresh_token.rb) and can have a short refresh window. For those clients use persistent writable storage and check the school's timeout policy. A static secret cannot sustain nightly runs in that configuration.

- **Access-token rotation**: Refreshing a Canvas grant invalidates the previous access token. Serialize concurrent CI jobs sharing one grant (as shown with `concurrency:` above), or issue separate grants per workflow.
- **Per-process `EnvStore` memory**: `EnvStore` caches refreshed tokens only for the lifetime of a **single process** (not across separate CLI shell steps). For a single CLI command (as above) or a Go binary sharing one `RefreshingTokenSource`, `CANVAS_AUTH_BUNDLE` avoids redundant refreshes across calls within that process (note that an HTTP 401 after a proactive refresh can still trigger a retry refresh). If a single CI job must run multiple CLI commands, avoid chaining separate `EnvStore` refreshes (either consolidate into one Go program, or use a persistent `0600` `FileStore`).
- **Rotating refresh tokens**: A static `CANVAS_AUTH_BUNDLE` secret works across runs as long as Canvas keeps the `refresh_token` valid across refreshes. If your institution invalidates old refresh tokens on every refresh, use a persistent writable `FileStore` (POSIX `0600` + `flock`) or update the secret after each run.
