package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	canvasauth "github.com/NotRllyRn/canvas-auth"
)

const destinationFixtureSecret = "destination-fixture-client-secret"

func newDestinationCLI(t *testing.T, defaultStore string) (*app, string, *atomic.Int32) {
	t.Helper()
	var exchanges atomic.Int32
	canvas := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		exchanges.Add(1)
		code := r.PostFormValue("code")
		if r.Method != http.MethodPost || r.URL.Path != "/login/oauth2/token" || code == "" ||
			r.PostFormValue("grant_type") != "authorization_code" || r.PostFormValue("client_id") != "fixture-client" ||
			r.PostFormValue("client_secret") != destinationFixtureSecret {
			t.Error("unexpected OAuth exchange request")
			http.Error(w, "unexpected fixture request", http.StatusBadRequest)
			return
		}
		if code == "no-refresh" {
			_, _ = io.WriteString(w, `{"access_token":"short-lived"}`)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "destination-fixture-access-" + code, "refresh_token": "destination-fixture-refresh-" + code,
			"expires_in": 3600, "user": map[string]any{"id": 12, "name": code},
		})
	}))
	t.Cleanup(canvas.Close)
	a := newDefaultApp()
	a.stdin = strings.NewReader("")
	a.interactive = false
	a.getenv = func(name string) string {
		if name == "DESTINATION_FIXTURE_CLIENT_SECRET" {
			return destinationFixtureSecret
		}
		return ""
	}
	a.newOAuth = func() *canvasauth.OAuthClient { return &canvasauth.OAuthClient{HTTPClient: canvas.Client()} }
	a.defaultStoreFn = func() (string, error) { return defaultStore, nil }
	return a, canvas.URL, &exchanges
}

func destinationCallback(code, state string) string {
	return canvasauth.DefaultRedirectURI + "?" + url.Values{"code": {code}, "state": {state}}.Encode()
}

func destinationGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("Git is required for testing checkout selection")
	}
	cmd := exec.CommandContext(t.Context(), "git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func destinationRead(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// Answer an optional checkout prompt, then return the OAuth callback using
// the state from the URL printed by the CLI.
func loginInput(t *testing.T, a *app, stderr *bytes.Buffer, answer, code string) <-chan string {
	t.Helper()
	reader, writer := io.Pipe()
	t.Cleanup(func() { reader.Close(); writer.Close() })
	purpose := make(chan string, 1)
	a.stdin = io.MultiReader(strings.NewReader(answer), reader)
	a.stderr = &callbackCaptureWriter{buf: stderr, onURL: func(raw string) {
		u, err := url.Parse(raw)
		if err != nil {
			writer.CloseWithError(err)
			return
		}
		purpose <- u.Query().Get("purpose")
		_, _ = io.WriteString(writer, destinationCallback(code, u.Query().Get("state"))+"\n")
	}}
	return purpose
}

func TestCLICheckoutCredentials(t *testing.T) {
	if !posixPrivateFilesSupported {
		t.Skip("private file stores are unavailable on this platform")
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	defaultStore := filepath.Join(t.TempDir(), "credentials.json")
	a, domain, _ := newDestinationCLI(t, defaultStore)
	var out, stderr bytes.Buffer
	a.stdout, a.stderr = &out, &stderr
	run := func(want int, args ...string) {
		t.Helper()
		out.Reset()
		stderr.Reset()
		if got := a.run(t.Context(), args); got != want {
			t.Fatalf("%s exit = %d, want %d, stderr = %s", args[0], got, want, stderr.String())
		}
	}
	first, second := t.TempDir(), t.TempDir()
	for _, repo := range []string{first, second} {
		destinationGit(t, repo, "init", "-q")
	}
	subdir := filepath.Join(first, "nested")
	if err := os.Mkdir(subdir, 0o700); err != nil {
		t.Fatal(err)
	}
	login := func(want int, code string) {
		t.Helper()
		run(want, "--local", "login", "--domain", domain, "--client-id", "fixture-client",
			"--client-secret-env", "DESTINATION_FIXTURE_CLIENT_SECRET", "--state", "fixture-state",
			"--callback", destinationCallback(code, "fixture-state"))
	}
	status := func(wantUser string) {
		t.Helper()
		run(exitOK, "--local", "status")
		var status struct {
			UserName string `json:"user_name"`
		}
		if err := json.Unmarshal(out.Bytes(), &status); err != nil || status.UserName != wantUser {
			t.Fatalf("status user = %q, want %q, err = %v", status.UserName, wantUser, err)
		}
	}
	t.Chdir(subdir)
	login(exitOK, "first-checkout")
	t.Chdir(first)
	status("first-checkout")
	login(exitRuntime, "no-refresh")
	status("first-checkout")
	t.Chdir(second)
	run(exitAuth, "--local", "status")
	login(exitOK, "second-checkout")
	status("second-checkout")
	t.Chdir(subdir)
	status("first-checkout")
	if _, err := os.Stat(defaultStore); !os.IsNotExist(err) {
		t.Fatalf("default store should be absent: stat = %v", err)
	}
	for _, repo := range []string{first, second} {
		if got := destinationGit(t, repo, "status", "--porcelain", "--untracked-files=all"); got != "" {
			t.Errorf("checkout contains files added by login: %s", got)
		}
	}
	// A nested repository cannot use core.worktree to select the parent profile.
	destinationGit(t, subdir, "init", "-q")
	destinationGit(t, subdir, "config", "core.worktree", "../..")
	run(exitAuth, "--local", "status")
	login(exitOK, "nested")
	status("nested")
	t.Chdir(first)
	status("first-checkout")

	t.Chdir(t.TempDir())
	run(exitUsage, "--local", "status")
	if err := os.Mkdir(".git", 0o700); err != nil {
		t.Fatal(err)
	}
	run(exitUsage, "--local", "status")
}

func TestCLIPublishCredentials(t *testing.T) {
	if runtime.GOOS == "windows" || runtime.GOOS == "plan9" {
		t.Skip("the test secret providers require POSIX shell scripts")
	}
	fixtureDir := t.TempDir()
	defaultStore := filepath.Join(t.TempDir(), "credentials.json")
	const localMarker = "existing default store"
	if err := os.WriteFile(defaultStore, []byte(localMarker), 0o600); err != nil {
		t.Fatal(err)
	}
	const provider = `#!/bin/sh
umask 077
printf '%s\n' "$@" > "$0.args"
cat > "$0.stdin"
cat "$0.stdin"
cat "$0.stdin" >&2
exit "${DESTINATION_FIXTURE_EXIT:-0}"
`
	gh := filepath.Join(fixtureDir, "gh")
	secretCommand := filepath.Join(fixtureDir, "trusted writer")
	for _, path := range []string{gh, secretCommand} {
		if err := os.WriteFile(path, []byte(provider), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", fixtureDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("DESTINATION_FIXTURE_EXIT", "0")
	a, domain, exchanges := newDestinationCLI(t, defaultStore)
	var out, stderr bytes.Buffer
	a.stdout, a.stderr = &out, &stderr
	base := []string{"login", "--domain", domain, "--client-id", "fixture-client",
		"--client-secret-env", "DESTINATION_FIXTURE_CLIENT_SECRET"}
	checkProvider := func(path, code string, expectedArgs ...string) {
		t.Helper()
		rawBundle := strings.TrimSpace(destinationRead(t, path+".stdin"))
		args := strings.Split(strings.TrimSuffix(destinationRead(t, path+".args"), "\n"), "\n")
		if output := out.String() + stderr.String(); strings.Contains(output, rawBundle) ||
			strings.Contains(output, destinationFixtureSecret) || strings.Contains(output, "destination-fixture-access-") ||
			strings.Contains(output, "destination-fixture-refresh-") {
			t.Fatal("publish exposed a fixture credential in CLI output")
		}
		if !slices.Equal(args, expectedArgs) {
			t.Fatal("provider argv differed from the expected destination arguments")
		}
		session, err := canvasauth.DecodeBundle(rawBundle)
		if err != nil || session.BaseURL != domain || session.ClientID != "fixture-client" ||
			session.ClientSecret != destinationFixtureSecret || session.Token.AccessToken != "destination-fixture-access-"+code ||
			session.Token.RefreshToken != "destination-fixture-refresh-"+code || !session.Token.Valid(time.Now(), time.Minute) {
			t.Fatalf("provider did not receive the expected refreshable bundle: %v", err)
		}
		if destinationRead(t, defaultStore) != localMarker {
			t.Fatal("publishing modified the local default store")
		}
	}
	run := func(want int, args ...string) {
		t.Helper()
		out.Reset()
		stderr.Reset()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if got := a.run(ctx, args); got != want {
			t.Fatalf("publish exit = %d, want %d", got, want)
		}
	}
	interactive := func(want int, code string, flags ...string) string {
		t.Helper()
		purpose := loginInput(t, a, &stderr, "", code)
		defer func() { a.stdin, a.stderr = strings.NewReader(""), &stderr }()
		run(want, append(slices.Clone(base), flags...)...)
		select {
		case id := <-purpose:
			return id
		default:
			t.Fatal("missing authorization URL")
			return ""
		}
	}
	githubLogin := func(repo, code string) string {
		t.Helper()
		id := interactive(exitOK, code, "--github-repo", repo)
		checkProvider(gh, code, "secret", "set", "CANVAS_AUTH_BUNDLE", "--repo", "github.com/"+repo)
		return id
	}
	firstPurpose := githubLogin("owner/first", "first-grant")
	secondPurpose := githubLogin("owner/second", "second-grant")
	reauthPurpose := githubLogin("owner/first", "reauth-grant")
	if reauthPurpose == firstPurpose {
		t.Fatal("Canvas can regenerate an active token without returning a refresh token for a reused purpose")
	}
	destination := func(purpose string) string {
		t.Helper()
		destination, grant, ok := strings.Cut(purpose, "/")
		if !ok || destination == "" || grant == "" {
			t.Fatal("missing destination or grant identifier")
		}
		return destination
	}
	if destination(firstPurpose) == destination(secondPurpose) {
		t.Fatal("separate GitHub repos should request distinct OAuth purposes")
	}
	if destination(reauthPurpose) != destination(firstPurpose) {
		t.Fatal("reauthentication changed the destination identifier")
	}
	if !strings.Contains(out.String(), strings.TrimPrefix(reauthPurpose, canvasauth.DefaultPurpose+" ")) {
		t.Fatal("the resulting grant should be identifiable for later revocation")
	}

	interactive(exitRuntime, "no-refresh", "--github-repo", "owner/first")
	checkProvider(gh, "reauth-grant", "secret", "set", "CANVAS_AUTH_BUNDLE", "--repo", "github.com/owner/first")

	commandArgs := []string{"--target", "literal with spaces; $HOME"}
	command := append([]string{"--secret-command", "--", secretCommand}, commandArgs...)
	interactive(exitOK, "generic-grant", command...)
	checkProvider(secretCommand, "generic-grant", commandArgs...)
	t.Setenv("DESTINATION_FIXTURE_EXIT", "9")
	interactive(exitRuntime, "failed-grant", command...)
	checkProvider(secretCommand, "failed-grant", commandArgs...)

	before := exchanges.Load()
	for _, invalid := range [][]string{
		{"--github-repo", "owner"},
		{"--github-repo", "owner/repo", "--state", "local", "--callback", destinationCallback("other", "local")},
		{"--secret-command", "--state", "local", "--callback", destinationCallback("other", "local"), "--", secretCommand},
		{"--github-repo", "owner/repo", "--secret-command", "--", secretCommand},
		{"--secret-command"},
		{"--raw-code", "fixture-code", "--github-repo", "owner/repo"},
		{"--raw-code", "fixture-code", "--secret-command", "--", secretCommand},
	} {
		run(exitUsage, append(slices.Clone(base), invalid...)...)
	}
	if exchanges.Load() != before {
		t.Fatal("invalid destination flags performed an OAuth exchange")
	}
}

func TestCheckoutPrompt(t *testing.T) {
	if !posixPrivateFilesSupported {
		t.Skip("private file stores are unavailable on this platform")
	}
	root := t.TempDir()
	destinationGit(t, root, "init", "-q")
	t.Chdir(root)
	defaultStore := filepath.Join(t.TempDir(), "credentials.json")
	a, domain, _ := newDestinationCLI(t, defaultStore)
	a.interactive = true
	for _, answer := range []string{"yes", "no"} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		var output, prompts bytes.Buffer
		a.stdout = &output
		loginInput(t, a, &prompts, answer+"\n", answer)
		if code := a.run(ctx, []string{"login", "--domain", domain, "--client-id", "fixture-client",
			"--client-secret-env", "DESTINATION_FIXTURE_CLIENT_SECRET"}); code != exitOK {
			t.Fatalf("interactive login exit %d", code)
		}
		var result struct{ Store string }
		if !strings.Contains(prompts.String(), filepath.Base(root)) || json.Unmarshal(output.Bytes(), &result) != nil ||
			result.Store == "" || (result.Store == defaultStore) != (answer == "no") {
			t.Fatal("checkout prompt did not select expected profile")
		}
		session, err := canvasauth.NewFileStore(result.Store).Load(ctx)
		if err != nil || session.UserName != answer {
			t.Fatal("wrong local session")
		}
	}
}

func TestLocalRejectsConfigSymlinkIntoCheckout(t *testing.T) {
	if !posixPrivateFilesSupported {
		t.Skip("private file stores are unavailable on this platform")
	}
	root := t.TempDir()
	destinationGit(t, root, "init", "-q")
	t.Chdir(root)
	config := filepath.Join(t.TempDir(), "config")
	if err := os.Symlink(root, config); err != nil {
		t.Fatal(err)
	}
	a, domain, exchanges := newDestinationCLI(t, filepath.Join(config, "canvas-auth", "credentials.json"))
	a.stdout, a.stderr = io.Discard, io.Discard
	if got := a.run(t.Context(), []string{"--local", "login", "--domain", domain, "--client-id", "fixture-client",
		"--client-secret-env", "DESTINATION_FIXTURE_CLIENT_SECRET", "--state", "fixture-state",
		"--callback", destinationCallback("fixture", "fixture-state")}); got != exitUsage || exchanges.Load() != 0 {
		t.Fatalf("accepted a profile in the checkout, exit %d", got)
	}
}

func TestLoginInputPreservesNextLine(t *testing.T) {
	input := bufio.NewScanner(strings.NewReader("y\ncallback\n"))
	for _, want := range []string{"y", "callback"} {
		line, err := readLineWithContext(t.Context(), input)
		if err != nil || strings.TrimSpace(line) != want {
			t.Fatalf("missing buffered line %q", want)
		}
	}
}

func TestLocalRejectsRelativeHomeInCheckout(t *testing.T) {
	if !posixPrivateFilesSupported {
		t.Skip("private file stores are unavailable on this platform")
	}
	root := t.TempDir()
	destinationGit(t, root, "init", "-q")
	t.Chdir(root)
	t.Setenv("HOME", ".config-fixture")
	t.Setenv("XDG_CONFIG_HOME", "")
	a, domain, exchanges := newDestinationCLI(t, "")
	a.defaultStoreFn = canvasauth.DefaultCredentialsPath
	a.stdout, a.stderr = io.Discard, io.Discard
	args := []string{"--local", "login", "--domain", domain, "--client-id", "fixture-client",
		"--client-secret-env", "DESTINATION_FIXTURE_CLIENT_SECRET", "--state", "fixture-state",
		"--callback", destinationCallback("fixture", "fixture-state")}
	if got := a.run(t.Context(), args); got != exitUsage || exchanges.Load() != 0 {
		t.Fatalf("accepted an in-checkout profile through a relative home: exit %d, exchanges %d", got, exchanges.Load())
	}
}
