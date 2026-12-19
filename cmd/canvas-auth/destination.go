package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	canvasauth "github.com/NotRllyRn/canvas-auth"
)

func terminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull)
	return err != nil || !os.SameFile(info, null)
}

func profileID(key string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(key)))[:24]
}

// Bind local credentials to the checkout path, never to an untrusted remote
// or a repository-supplied path. Only interactive login offers this choice.
func (a *app) selectLocal(ctx context.Context, g *globalOpts) error {
	if g.storePath != "" || a.hasEnvCreds() || a.getenv("CANVAS_CREDENTIALS_FILE") != "" {
		return usageError{msg: "--local conflicts with --store or Canvas environment credentials"}
	}
	out, err := exec.CommandContext(ctx, "git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		if g.local {
			return usageError{msg: "--local requires a Git working tree and git on PATH"}
		}
		return ctx.Err()
	}
	root, err := filepath.EvalSymlinks(strings.TrimSuffix(string(out), "\n"))
	if err != nil || !filepath.IsAbs(root) {
		return errors.New("invalid Git working tree path")
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	cwd, err = filepath.EvalSymlinks(cwd)
	if err != nil || !inside(root, cwd) {
		return usageError{msg: "Git working tree does not contain the current directory"}
	}
	// core.worktree can point a nested Git repository at a parent checkout.
	// Require Git to agree with the nearest on-disk checkout marker.
	for dir := cwd; ; dir = filepath.Dir(dir) {
		_, err := os.Lstat(filepath.Join(dir, ".git"))
		if dir == root && err == nil {
			break
		}
		if dir == root || !errors.Is(err, os.ErrNotExist) {
			return usageError{msg: "Git working tree conflicts with the nearest .git directory or file"}
		}
	}
	if !g.local {
		fmt.Fprintf(a.stderr, "Save locally for checkout %q in your private config instead of the default profile? [y/N] ", root)
		answer, err := readLineWithContext(ctx, a.stdin)
		if err != nil {
			return err
		}
		switch strings.ToLower(strings.TrimSpace(answer)) {
		case "y", "yes":
		case "", "n", "no":
			return nil
		default:
			return usageError{msg: "expected yes or no"}
		}
	}
	defaultPath, err := a.defaultStoreFn()
	if err != nil {
		return err
	}
	dir := filepath.Join(filepath.Dir(defaultPath), "checkouts", profileID(root))
	resolved, err := resolveConfigDir(dir)
	if err != nil {
		return err
	}
	if inside(root, dir) || inside(root, resolved) {
		return errors.New("private config directory is inside the checkout; move it outside before using --local")
	}
	g.local, g.storePath = true, filepath.Join(resolved, "credentials.json")
	return nil
}

func inside(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && filepath.IsLocal(rel)
}

// Resolve existing ancestors before creating a new profile. A config symlink
// can otherwise put a perfectly private credentials file under version control.
func resolveConfigDir(dir string) (string, error) {
	var suffix string
	for {
		if _, err := os.Lstat(dir); err == nil {
			parent, err := filepath.EvalSymlinks(dir)
			if err != nil {
				return "", err
			}
			return filepath.Join(parent, suffix), nil
		} else if !errors.Is(err, os.ErrNotExist) || filepath.Dir(dir) == dir {
			return "", err
		}
		suffix = filepath.Join(filepath.Base(dir), suffix)
		dir = filepath.Dir(dir)
	}
}

var repoPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]{0,38}/[a-zA-Z0-9_.-]{1,100}$`)

// secretWriter is constructed solely from explicit CLI arguments. Repository
// metadata must never select the recipient of a Canvas grant.
type secretWriter struct {
	argv   []string
	github bool
	label  string
}

func newSecretWriter(repo string, argv []string) (*secretWriter, error) {
	// Canvas can reuse grants by purpose. Distinguish destinations without
	// including local paths, repo names or helper arguments in the login URL.
	key := strings.Join(argv, "\x00")
	if repo != "" {
		_, name, _ := strings.Cut(repo, "/")
		if !repoPattern.MatchString(repo) || name == "." || name == ".." || strings.HasSuffix(strings.ToLower(name), ".git") {
			return nil, usageError{msg: "--github-repo requires OWNER/REPO on github.com"}
		}
		key = "github.com/" + strings.ToLower(repo)
		argv = []string{"gh", "secret", "set", "CANVAS_AUTH_BUNDLE", "--repo", "github.com/" + repo}
	}
	if len(argv) == 0 || argv[0] == "" {
		return nil, usageError{msg: "use --secret-command -- PROGRAM [ARG ...]"}
	}
	if _, err := exec.LookPath(argv[0]); err != nil {
		return nil, usageError{msg: "install the selected CI secret command before login"}
	}
	// Reusing a purpose can rotate the previous access token without issuing
	// a replacement refresh token. Keep a stable repo ID and label each grant.
	label := "ci-" + profileID(key) + "/" + rand.Text()[:12]
	return &secretWriter{argv: argv, github: repo != "", label: label}, nil
}

func (w secretWriter) write(ctx context.Context, sess canvasauth.Session) error {
	if sess.Token.RefreshToken == "" {
		return errors.New("Canvas did not issue a refresh token. Check whether the developer key reuses an active grant. CI secret unchanged")
	}
	bundle, err := canvasauth.EncodeBundle(sess)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, w.argv[0], w.argv[1:]...)
	// The helper receives the bundle only via stdin. Even failure diagnostics
	// can contain secret material, so never forward child output.
	cmd.Stdin = strings.NewReader(bundle)
	if w.github {
		cmd.Env = append(os.Environ(), "GH_HOST=github.com", "GH_PROMPT_DISABLED=1")
	}
	if err := cmd.Run(); err != nil {
		return errors.New("CI secret command failed; check the destination, CLI login and secret write permissions")
	}
	return nil
}
