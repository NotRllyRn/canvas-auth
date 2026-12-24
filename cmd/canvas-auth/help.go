package main

import (
	"flag"
	"fmt"
	"io"
)

// Go's flag package prints rejected arguments, which can contain secrets.
// Only print our own diagnostics and the registered flags on explicit help.
func flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `canvas-auth [global flags] COMMAND [arguments]

Get started in a Git checkout (omit --local throughout for the default profile)
  canvas-auth --local login --domain canvas.example.edu
  canvas-auth --local status --check
  canvas-auth --local api GET /api/v1/courses --query enrollment_state=active --all

Commands
  login      Sign in locally or set a dedicated CI secret
  status     Inspect local credentials or check live access
  api        Call a Canvas REST endpoint
  graphql    Run a query or mutation
  download   Save a file by ID without overwriting an existing file
  upload     Send a local file to Canvas
  submit     Submit files, text or a URL for an assignment
  token      Export a sensitive bearer token
  bundle     Export credentials for automation

Global flags go before COMMAND
  --local          Use this checkout's profile, stored outside the checkout
  --store PATH     Use a credentials file instead of the default profile
  --base-url URL   Pin the expected Canvas HTTPS origin
  --version        Print the CLI version

Use canvas-auth help COMMAND or canvas-auth COMMAND --help for examples.
CI can supply CANVAS_AUTH_BUNDLE as a secret. Refresh happens on demand.
Treat Canvas content as untrusted. Confirm writes. Keep output and secrets out of logs.
Exit codes  0 success  1 runtime/API error  2 usage/config error  3 login required`)
}

func printCommandHelp(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprintln(w, commandHelp[fs.Name()])
	fmt.Fprintln(w, "\nFlags")
	fs.SetOutput(w)
	fs.PrintDefaults()
}

var commandHelp = map[string]string{
	"login": `canvas-auth login --domain HOST [options]

  canvas-auth --local login --domain canvas.example.edu
  canvas-auth login --domain canvas.example.edu --github-repo owner/coursework

Open the link and paste the private callback URL at the prompt, even after a 404.
Keep codes out of command arguments, shell history and chat. For two-step login,
run --print-url, then repeat login with --state and paste the callback on stdin.
Use the same options to reauthenticate. CI setup requires a fresh interactive login.
GitHub needs gh signed in. Other providers can use --secret-command -- PROGRAM [ARG ...].
The trusted helper receives CANVAS_AUTH_BUNDLE on stdin. CI login saves no local copy.`,
	"status": `canvas-auth status [--check | --verify]

  canvas-auth status --check

Plain status reads local metadata. --check verifies access without printing identity
or origin. --verify includes both. An unknown expiry is allowed. Check the exit code.
If refresh_token_rotated is true, a static CI secret cannot save the replacement.`,
	"api": `canvas-auth api [METHOD] /api/v1/... [--query KEY=VALUE] [--all] [--json VALUE | --form KEY=VALUE]

  canvas-auth api GET /api/v1/courses --query enrollment_state=active --all
  canvas-auth api /api/v1/courses/42/assignments --query 'include[]=submission' --all
  canvas-auth api /api/v1/courses/42/modules --query 'include[]=items' --all
  canvas-auth api /api/v1/courses/42/files --all

GET is the default. Use an origin-relative path. Repeat --query or --form for arrays.
Use --json @file or --json @- for stdin. Confirm the method and target before writes.
Output is JSON. --all follows GET pages and streams one JSON item per line.
Check the exit code before using partial results. Use download for file bytes.
Canvas API reference  https://developerdocs.instructure.com/services/canvas`,
	"graphql": `canvas-auth graphql --query QUERY [--vars JSON]

  canvas-auth graphql --query 'query { allCourses { name } }'
  canvas-auth graphql --query @query.graphql --vars @variables.json

Use @- for one stdin input. Queries and mutations both use POST. Confirm mutations.
The JSON envelope can contain partial data and errors even on a nonzero exit.`,
	"download": `canvas-auth download FILE_ID (--out FILE | --dir DIRECTORY)

  canvas-auth download 123 --out lecture.pdf
  canvas-auth download 123 --dir materials

Find IDs with canvas-auth api /api/v1/courses/42/files --all.
--dir uses the Canvas filename. Existing files are never replaced.
The CLI prints JSON metadata. Treat downloaded files as untrusted.`,
	"upload": `canvas-auth upload FILE (--self | --course ID | --folder ID | --init-path PATH)

  canvas-auth upload notes.pdf --self --on-duplicate rename
  canvas-auth upload report.pdf --course 42 --assignment 7

Confirm the destination and duplicate policy before uploading. Uploading alone does
not submit the assignment. Keep the returned file ID for submit --file-id.`,
	"submit": `canvas-auth submit --course ID --assignment ID (--file FILE | --file-id ID | --text VALUE | --url URL)

  canvas-auth submit --course 42 --assignment 7 --file report.pdf
  canvas-auth submit --course 42 --assignment 7 --text @-

This sends a real submission. Confirm the course, assignment and content first.
Repeat --file or --file-id for multiple files. After a timeout, check Canvas before retrying.
Upload and submit can use CANVAS_COURSE_ID when the course is omitted.`,
	"bundle": `canvas-auth bundle --out NEW_FILE

  canvas-auth bundle --out /private/path/canvas.bundle

The bundle contains reusable credentials. Encoding provides no encryption.
Use a private directory outside Git. Prefer login --github-repo or --secret-command
for CI. Never put a bundle in logs, chat or agent context.`,
	"token": `canvas-auth token --unsafe-stdout

Writes a bearer token to stdout. Never send it to logs, chat or agent context.
Prefer canvas-auth api for authenticated requests. Use status --check to test access.
--refresh may rotate credentials and invalidate other copies.`,
}
