package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	canvasauth "github.com/NotRllyRn/canvas-auth"
)

func TestCLIProtectsCredentialFileInputs(t *testing.T) {
	if !posixPrivateFilesSupported {
		t.Skip("FileStore requires POSIX permissions")
	}
	t.Parallel()

	const (
		clientSecret = "fixture-client-secret"
		accessToken  = "fixture-access-token"
		refreshToken = "fixture-refresh-token"
		allowedJSON  = `{"allowed":"ordinary payload"}`
	)
	containsCredential := func(s string) bool {
		return strings.Contains(s, clientSecret) || strings.Contains(s, accessToken) || strings.Contains(s, refreshToken)
	}
	var requests, credentialBodies, allowedBodies atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error("could not read local request body")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if containsCredential(string(body)) {
			credentialBodies.Add(1)
		}
		if string(body) == allowedJSON {
			allowedBodies.Add(1)
		}
		switch r.URL.Path {
		case "/api/v1/users/self/files", "/api/v1/courses/1/assignments/2/submissions/self/files":
			_, _ = fmt.Fprintf(w, `{"upload_url":%q,"upload_params":{}}`, "https://"+r.Host+"/storage")
		case "/login/oauth2/token":
			w.WriteHeader(http.StatusBadRequest)
		default:
			_, _ = io.WriteString(w, `{"id":42,"data":{}}`)
		}
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	storePath := filepath.Join(dir, "creds.json")
	if err := canvasauth.NewFileStore(storePath).Update(t.Context(), func(s *canvasauth.Session) error {
		*s = canvasauth.Session{
			BaseURL: srv.URL, ClientID: "fixture-id", ClientSecret: clientSecret,
			Token: canvasauth.Token{AccessToken: accessToken, RefreshToken: refreshToken},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias.json")
	if err := os.Link(storePath, alias); err != nil {
		t.Fatal(err)
	}
	inactive := filepath.Join(dir, "other.json")
	inactiveStore := canvasauth.NewFileStore(inactive)
	if err := inactiveStore.Update(t.Context(), func(s *canvasauth.Session) error {
		*s = canvasauth.Session{BaseURL: srv.URL, Token: canvasauth.Token{AccessToken: "other-" + accessToken}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	session, err := inactiveStore.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := canvasauth.EncodeBundle(session)
	if err != nil {
		t.Fatal(err)
	}
	exported := filepath.Join(dir, "bundle.txt")
	if err := os.WriteFile(exported, []byte(bundle+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	allowedPath := filepath.Join(dir, "payload.json")
	if err := os.WriteFile(allowedPath, []byte(allowedJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	a := &app{
		stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr,
		getenv:         func(string) string { return "" },
		defaultStoreFn: func() (string, error) { return storePath, nil },
		newOAuth:       func() *canvasauth.OAuthClient { return &canvasauth.OAuthClient{HTTPClient: srv.Client()} },
		newClient: func(ts canvasauth.SnapshotTokenSource, baseURL string) (*canvasauth.Client, error) {
			return canvasauth.NewClient(canvasauth.ClientConfig{
				TokenSource: ts, BaseURL: baseURL, HTTPClient: srv.Client(),
				StorageHTTPClient: srv.Client(), AllowPrivateStorage: true,
			})
		},
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"inactive profile JSON", []string{"api", "POST", "/api/v1/test", "--json", "@" + inactive}},
		{"inactive profile upload", []string{"upload", "--self", inactive}},
		{"bundle attachment", []string{"submit", "--course", "1", "--assignment", "2", "--file", exported}},
		{"bundle on stdin", []string{"submit", "--course", "1", "--assignment", "2", "--text", "@-"}},
		{"bundle in form", []string{"api", "POST", "/api/v1/test", "--form", "body=" + bundle}},
		{"bundle in comment", []string{"submit", "--course", "1", "--assignment", "2", "--text", "ordinary", "--comment", bundle}},
		{"inline bundle", []string{"graphql", "--query", bundle}},
		{"api JSON", []string{"--store", storePath, "api", "POST", "/api/v1/test", "--json", "@" + storePath}},
		{"GraphQL query from default store", []string{"graphql", "--query", "@" + storePath}},
		{"GraphQL vars via hardlink", []string{"--store", storePath, "graphql", "--query", "{ viewer { id } }", "--vars", "@" + alias}},
		{"submission text", []string{"--store", storePath, "submit", "--course", "1", "--assignment", "2", "--text", "@" + storePath}},
		{"upload", []string{"--store", storePath, "upload", "--self", storePath}},
		{"submission files", []string{"--store", storePath, "submit", "--course", "1", "--assignment", "2", "--file", allowedPath, "--file", storePath}},
		{"OAuth client secret", []string{"--store", storePath, "login", "--domain", srv.URL, "--client-id", "custom-id", "--client-secret-file", storePath, "--raw-code", "synthetic-code"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a.stdin = strings.NewReader(bundle + "\n")
			stdout.Reset()
			stderr.Reset()
			beforeRequests, beforeCredentialBodies := requests.Load(), credentialBodies.Load()
			if got := a.run(t.Context(), tc.args); got != exitUsage {
				t.Errorf("exit code = %d, want %d", got, exitUsage)
			}
			if got := requests.Load() - beforeRequests; got != 0 {
				t.Errorf("made %d outbound requests, %d carrying credential file contents", got, credentialBodies.Load()-beforeCredentialBodies)
			}
			if stdout.Len() != 0 || stderr.Len() == 0 || containsCredential(stderr.String()) || strings.Contains(stderr.String(), bundle) {
				t.Error("expected no stdout and a diagnostic without credential contents")
			}
		})
	}

	t.Run("redirected stdin", func(t *testing.T) {
		input, err := os.Open(alias)
		if err != nil {
			t.Fatal(err)
		}
		defer input.Close()
		a.stdin = input
		defer func() { a.stdin = strings.NewReader("") }()
		before := requests.Load()
		if got := a.run(t.Context(), []string{"api", "POST", "/api/v1/test", "--json", "@-"}); got != exitUsage || requests.Load() != before {
			t.Errorf("expected refusal before network, exit %d", got)
		}
	})

	t.Run("ordinary JSON file", func(t *testing.T) {
		stdout.Reset()
		stderr.Reset()
		before := requests.Load()
		if got := a.run(t.Context(), []string{"--store", storePath, "api", "POST", "/api/v1/test", "--json", "@" + allowedPath}); got != exitOK {
			t.Errorf("exit code = %d, want %d", got, exitOK)
		}
		if got := requests.Load() - before; got != 1 || allowedBodies.Load() != 1 {
			t.Errorf("expected exactly one outbound JSON request, got %d requests and %d with the expected JSON", got, allowedBodies.Load())
		}
	})
}

func TestUploadCheckPreservesContent(t *testing.T) {
	for name, data := range map[string]string{
		"JSON":   `{"v":1,"session":{"base_url":"https://canvas.example.edu"}}`,
		"binary": "\x00\xff\x01payload",
		"large":  strings.Repeat("a", maxBundleInput+1),
	} {
		t.Run(name, func(t *testing.T) {
			r := strings.NewReader(data)
			if err := checkUploadPayload(r, r.Size()); err != nil {
				t.Fatal(err)
			}
			if r.Len() != len(data) {
				t.Error("upload check consumed content")
			}
		})
	}
}
