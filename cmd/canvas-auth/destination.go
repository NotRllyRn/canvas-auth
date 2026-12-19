package main

import (
	"bufio"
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

// Only the nearest .git marker matters. Never execute Git or let repository
// configuration choose another checkout's credentials.
func checkoutRoot() (string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	dir, err := filepath.EvalSymlinks(cwd)
	if err != nil {
		return "", err
	}
	for {
		marker := filepath.Join(dir, ".git")
		info, err := os.Lstat(marker)
		if err == nil {
			if info.IsDir() {
				info, err = os.Lstat(filepath.Join(marker, "HEAD"))
				if errors.Is(err, os.ErrNotExist) {
					return "", nil
				}
				if err != nil {
					return "", err
				}
			}
			// Worktrees and submodules have a .git file. Never follow its target.
			if info.Mode().IsRegular() && info.Size() > 0 {
				return dir, nil
			}
			return "", nil // Unsupported marker. Never fall back to a parent checkout.
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		if filepath.Dir(dir) == dir {
			return "", nil
		}
		dir = filepath.Dir(dir)
	}
}

func (a *app) hasStore(g globalOpts) bool {
	return g.storePath != "" || a.hasEnvCreds() || strings.TrimSpace(a.getenv("CANVAS_CREDENTIALS_FILE")) != ""
}

// A relative HOME would make the default store depend on an untrusted cwd.
func (a *app) defaultStorePath() (string, error) {
	path, err := a.defaultStoreFn()
	if err == nil && !filepath.IsAbs(path) {
		return "", usageError{msg: "the user config directory must be an absolute path"}
	}
	return path, err
}

// A nil prompt means the user explicitly selected --local.
func (a *app) selectLocal(ctx context.Context, g *globalOpts, prompt *bufio.Scanner) error {
	if a.hasStore(*g) {
		return usageError{msg: "--local conflicts with --store or Canvas environment credentials"}
	}
	root, err := checkoutRoot()
	if err != nil {
		return err
	}
	if root == "" {
		if prompt == nil {
			return usageError{msg: "--local requires a Git checkout"}
		}
		return nil
	}
	if prompt != nil {
		fmt.Fprintf(a.stderr, "Save locally for checkout %q in your private config instead of the default profile? [y/N] ", root)
		answer, err := readLineWithContext(ctx, prompt)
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
	defaultPath, err := a.defaultStorePath()
	if err != nil {
		return err
	}
	g.localID = profileID(root)
	dir := filepath.Join(filepath.Dir(defaultPath), "checkouts", g.localID)
	resolved, err := resolveConfigDir(dir)
	if err != nil {
		return err
	}
	checkout, err := os.Stat(root)
	if err != nil {
		return err
	}
	if err := checkOutsideCheckout(checkout, dir); err != nil {
		return err
	}
	if dir != resolved {
		if err := checkOutsideCheckout(checkout, resolved); err != nil {
			return err
		}
	}
	g.storePath = filepath.Join(resolved, "credentials.json")
	return nil
}

// Compare directory identities so case aliases cannot bypass the check.
func checkOutsideCheckout(root os.FileInfo, path string) error {
	for {
		info, err := os.Stat(path)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if err == nil && os.SameFile(root, info) {
			return usageError{msg: "move the private config directory outside the checkout before using --local"}
		}
		if filepath.Dir(path) == path {
			return nil
		}
		path = filepath.Dir(path)
	}
}

// Follow config symlinks even when the checkout profile does not exist yet.
func resolveConfigDir(dir string) (string, error) {
	if _, err := os.Lstat(dir); !os.IsNotExist(err) || filepath.Dir(dir) == dir {
		return filepath.EvalSymlinks(dir)
	}
	parent, err := resolveConfigDir(filepath.Dir(dir))
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(dir)), nil
}

// Reusing a purpose can rotate the previous access token without issuing
// a replacement refresh token. Keep a stable repo ID and label each grant.
func grantLabel(id string) string { return id + "/" + rand.Text()[:12] }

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
	label := grantLabel("ci-" + profileID(key))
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
	cmd.WaitDelay = time.Second // Bound pipes inherited by the helper’s children.
	if w.github {
		cmd.Env = append(os.Environ(), "GH_HOST=github.com", "GH_PROMPT_DISABLED=1")
	}
	if err := cmd.Run(); err != nil {
		return errors.New("CI secret command failed; check the destination, CLI login and secret write permissions")
	}
	return nil
}
