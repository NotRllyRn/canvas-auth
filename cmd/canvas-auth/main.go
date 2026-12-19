package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	canvasauth "github.com/NotRllyRn/canvas-auth"
)

// Release builds set version with -ldflags.
var version = "dev"

const (
	exitOK      = 0
	exitRuntime = 1
	exitUsage   = 2
	exitAuth    = 3
)

type usageError struct {
	msg     string
	printed bool
}

func (e usageError) Error() string { return e.msg }

type app struct {
	stdin       io.Reader
	stdout      io.Writer
	stderr      io.Writer
	getenv      func(string) string
	interactive bool
	openBrowser func(string)

	// Overridable in tests to point at local TLS httptest servers.
	newOAuth       func() *canvasauth.OAuthClient
	newClient      func(ts canvasauth.SnapshotTokenSource, baseURL string) (*canvasauth.Client, error)
	defaultStoreFn func() (string, error)
}

func newDefaultApp() *app {
	return &app{
		stdin:       os.Stdin,
		stdout:      os.Stdout,
		stderr:      os.Stderr,
		getenv:      os.Getenv,
		interactive: terminal(os.Stdin) && terminal(os.Stderr),
		openBrowser: openSystemBrowser,
		newOAuth:    func() *canvasauth.OAuthClient { return &canvasauth.OAuthClient{} },
		newClient: func(ts canvasauth.SnapshotTokenSource, baseURL string) (*canvasauth.Client, error) {
			return canvasauth.NewClient(canvasauth.ClientConfig{
				TokenSource: ts,
				BaseURL:     baseURL,
			})
		},
		defaultStoreFn: canvasauth.DefaultCredentialsPath,
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(newDefaultApp().run(ctx, os.Args[1:]))
}

type globalOpts struct {
	storePath string
	baseURL   string
	local     bool
}

func (a *app) run(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("canvas-auth", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	var g globalOpts
	showVersion := fs.Bool("version", false, "print the CLI version and exit")
	fs.StringVar(&g.storePath, "store", "", "path to credentials JSON file")
	fs.BoolVar(&g.local, "local", false, "use this Git checkout's private profile")
	fs.StringVar(&g.baseURL, "base-url", "", "optional pinned Canvas origin (https://canvas.example.edu)")
	fs.Usage = func() { a.printUsage() }

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if *showVersion {
		fmt.Fprintln(a.stdout, version)
		return exitOK
	}
	rest := fs.Args()
	if len(rest) == 0 {
		a.printUsage()
		return exitUsage
	}

	g.storePath = strings.TrimSpace(g.storePath)
	if g.local {
		if err := a.selectLocal(ctx, &g); err != nil {
			fmt.Fprintln(a.stderr, "error:", err)
			return exitUsage
		}
	}
	if strings.TrimSpace(g.baseURL) != "" {
		norm, err := normalizeHTTPSOrigin(g.baseURL)
		if err != nil {
			fmt.Fprintf(a.stderr, "error: invalid --base-url: %v\n", err)
			return exitUsage
		}
		g.baseURL = norm
	}

	cmd, cmdArgs := rest[0], rest[1:]
	var err error
	switch cmd {
	case "login":
		err = a.cmdLogin(ctx, g, cmdArgs)
	case "status":
		err = a.cmdStatus(ctx, g, cmdArgs)
	case "bundle":
		err = a.cmdBundle(ctx, g, cmdArgs)
	case "token":
		err = a.cmdToken(ctx, g, cmdArgs)
	case "whoami":
		err = a.cmdWhoAmI(ctx, g, cmdArgs)
	case "api":
		err = a.cmdAPI(ctx, g, cmdArgs)
	case "graphql":
		err = a.cmdGraphQL(ctx, g, cmdArgs)
	case "courses":
		err = a.cmdCourses(ctx, g, cmdArgs)
	case "assignments":
		err = a.cmdAssignments(ctx, g, cmdArgs)
	case "modules":
		err = a.cmdModules(ctx, g, cmdArgs)
	case "files":
		err = a.cmdFiles(ctx, g, cmdArgs)
	case "download":
		err = a.cmdDownload(ctx, g, cmdArgs)
	case "upload":
		err = a.cmdUpload(ctx, g, cmdArgs)
	case "submit":
		err = a.cmdSubmit(ctx, g, cmdArgs)
	case "help", "-h", "--help":
		a.printUsage()
		return exitOK
	default:
		err = usageError{msg: fmt.Sprintf("unknown command %q", cmd)}
	}

	if err == nil {
		return exitOK
	}
	if errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	var ue usageError
	if errors.As(err, &ue) {
		if !ue.printed {
			fmt.Fprintf(a.stderr, "error: %v\n", err)
		}
		return exitUsage
	}
	fmt.Fprintf(a.stderr, "error: %v\n", err)
	if errors.Is(err, canvasauth.ErrNotLoggedIn) || errors.Is(err, canvasauth.ErrReauthRequired) {
		return exitAuth
	}
	return exitRuntime
}

// parseSubcommandFlags allows flags to appear before or after positional arguments while
// respecting "--" as end-of-flags and delegating parsing/validation to flag.FlagSet.
func parseSubcommandFlags(fs *flag.FlagSet, args []string) ([]string, map[string]bool, error) {
	type boolFlag interface {
		IsBoolFlag() bool
	}

	var flagArgs []string
	var posArgs []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			posArgs = append(posArgs, arg)
			continue
		}
		name := strings.TrimPrefix(arg, "--")
		if name == arg {
			name = strings.TrimPrefix(arg, "-")
		}
		flagName, _, hasEq := strings.Cut(name, "=")
		flagArgs = append(flagArgs, arg)
		if hasEq || flagName == "h" || flagName == "help" {
			continue
		}
		f := fs.Lookup(flagName)
		if f == nil {
			continue
		}
		if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
			continue
		}
		if i+1 < len(args) {
			i++
			flagArgs = append(flagArgs, args[i])
		}
	}

	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, nil, err
		}
		return nil, nil, usageError{msg: err.Error(), printed: true}
	}
	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})
	posArgs = append(posArgs, fs.Args()...)
	return posArgs, setFlags, nil
}

func normalizeHTTPSOrigin(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !u.IsAbs() || u.Host == "" {
		return "", errors.New("must be an absolute https:// origin")
	}
	if u.User != nil {
		return "", errors.New("must not contain userinfo")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", errors.New("scheme must be https")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("must be an origin without path, query, or fragment")
	}
	for i := 0; i < len(u.Host); i++ {
		c := u.Host[i]
		if c <= 0x20 || c >= 0x7f {
			return "", errors.New("hostname must be ASCII")
		}
	}
	host := strings.ToLower(u.Host)
	host = strings.TrimSuffix(host, ":443")
	return "https://" + host, nil
}

func verifyPinnedOrigin(pinned, actual string) error {
	if pinned == "" {
		return nil
	}
	normActual, err := normalizeHTTPSOrigin(actual)
	if err != nil {
		return fmt.Errorf("session origin is invalid: %w", err)
	}
	if normActual != pinned {
		return fmt.Errorf("session origin %q does not match pinned --base-url %q", normActual, pinned)
	}
	return nil
}

// pinnedOriginStore enforces --base-url before any TokenSource refresh can send credentials
// to a mismatched Canvas origin.
type pinnedOriginStore struct {
	inner  canvasauth.Store
	pinned string
}

func (p *pinnedOriginStore) Load(ctx context.Context) (canvasauth.Session, error) {
	s, err := p.inner.Load(ctx)
	if err != nil {
		return canvasauth.Session{}, err
	}
	if err := verifyPinnedOrigin(p.pinned, s.BaseURL); err != nil {
		return canvasauth.Session{}, err
	}
	return s, nil
}

func (p *pinnedOriginStore) Update(ctx context.Context, fn func(*canvasauth.Session) error) error {
	return p.inner.Update(ctx, func(s *canvasauth.Session) error {
		if !s.Empty() {
			if err := verifyPinnedOrigin(p.pinned, s.BaseURL); err != nil {
				return err
			}
		}
		return fn(s)
	})
}

func (a *app) printUsage() {
	fmt.Fprintln(a.stderr, `canvas-auth — headless Canvas LMS OAuth2 CLI

Global flags (before subcommand):
  --version         print the CLI version and exit
  --local           select this Git checkout's profile outside the worktree
  --store PATH      credentials file path (mutually exclusive with CANVAS_* env credentials)
  --base-url URL    pin expected Canvas origin (https://canvas.example.edu)

Commands:
  login             authenticate locally or set a CI secret (see login --help)
  status            show configured origin, user, and token expiry (no secrets)
  bundle            export CANVAS_AUTH_BUNDLE for CI secrets (--out PATH or --unsafe-stdout)
  token             print a valid access token for other tools (requires --unsafe-stdout)
  whoami            print authenticated Canvas user JSON
  api               call any Canvas REST endpoint (supports --all pagination)
  graphql           execute a /api/graphql query
  courses           list courses
  assignments       list assignments for a course
  modules           list modules for a course
  files             list files for a course
  download          download a Canvas file atomically
  upload            upload a local file via Canvas 3-step upload
  submit            submit files, text, or a URL to an assignment

Exit codes: 0 ok, 1 runtime/API error, 2 usage/config error, 3 login/reauth required`)
}

func (a *app) hasEnvCreds() bool {
	for _, k := range []string{"CANVAS_AUTH_BUNDLE", "CANVAS_REFRESH_TOKEN", "CANVAS_ACCESS_TOKEN"} {
		if strings.TrimSpace(a.getenv(k)) != "" {
			return true
		}
	}
	return false
}

// openStore resolves the credential store, returning (store, sourceKind, filePathIfFileStore, err).
// When g.baseURL is set, the returned store rejects mismatched origins before any refresh occurs.
func (a *app) openStore(g globalOpts) (canvasauth.Store, string, string, error) {
	hasEnv := a.hasEnvCreds()
	if strings.TrimSpace(g.storePath) != "" && hasEnv {
		return nil, "", "", usageError{msg: "ambiguous credentials: --store cannot be combined with CANVAS_AUTH_BUNDLE / CANVAS_*_TOKEN env vars"}
	}
	var store canvasauth.Store
	var source, filePath string
	switch {
	case strings.TrimSpace(g.storePath) != "":
		filePath = g.storePath
		store = canvasauth.NewFileStore(filePath)
		source = "file"
	case hasEnv:
		store = canvasauth.NewEnvStore(a.getenv)
		source = "env"
	case strings.TrimSpace(a.getenv("CANVAS_CREDENTIALS_FILE")) != "":
		filePath = strings.TrimSpace(a.getenv("CANVAS_CREDENTIALS_FILE"))
		store = canvasauth.NewFileStore(filePath)
		source = "file"
	default:
		p, err := a.defaultStoreFn()
		if err != nil {
			return nil, "", "", err
		}
		filePath = p
		store = canvasauth.NewFileStore(filePath)
		source = "file"
	}
	if g.baseURL != "" {
		store = &pinnedOriginStore{inner: store, pinned: g.baseURL}
	}
	return store, source, filePath, nil
}

func (a *app) openFileStoreForLogin(g globalOpts) (*canvasauth.FileStore, string, error) {
	if a.hasEnvCreds() {
		return nil, "", usageError{msg: "ambiguous credentials: unset CANVAS_AUTH_BUNDLE / CANVAS_*_TOKEN env vars before running login"}
	}
	if !posixPrivateFilesSupported {
		return nil, "", canvasauth.ErrUnsupportedPlatform
	}
	if p := strings.TrimSpace(g.storePath); p != "" {
		return canvasauth.NewFileStore(p), p, nil
	}
	if p := strings.TrimSpace(a.getenv("CANVAS_CREDENTIALS_FILE")); p != "" {
		return canvasauth.NewFileStore(p), p, nil
	}
	p, err := a.defaultStoreFn()
	if err != nil {
		return nil, "", err
	}
	return canvasauth.NewFileStore(p), p, nil
}

func (a *app) openClient(g globalOpts) (*canvasauth.Client, *canvasauth.RefreshingTokenSource, canvasauth.Store, string, string, error) {
	store, source, filePath, err := a.openStore(g)
	if err != nil {
		return nil, nil, nil, "", "", err
	}
	ts, err := canvasauth.NewTokenSource(canvasauth.TokenSourceConfig{
		Store: store,
		OAuth: a.newOAuth(),
	})
	if err != nil {
		return nil, nil, nil, "", "", err
	}
	client, err := a.newClient(ts, g.baseURL)
	if err != nil {
		return nil, nil, nil, "", "", err
	}
	return client, ts, store, source, filePath, nil
}

func (a *app) writeJSON(v any) error {
	enc := json.NewEncoder(a.stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

type int64SliceFlag []int64

func (s *int64SliceFlag) String() string { return fmt.Sprint([]int64(*s)) }
func (s *int64SliceFlag) Set(v string) error {
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n <= 0 {
		return fmt.Errorf("invalid positive integer %q", v)
	}
	*s = append(*s, n)
	return nil
}
