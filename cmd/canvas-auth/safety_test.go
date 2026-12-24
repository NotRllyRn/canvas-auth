package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	canvasauth "github.com/NotRllyRn/canvas-auth"
)

func TestUsageDoesNotEchoArguments(t *testing.T) {
	const marker = "synthetic-private-value"
	for name, args := range map[string][]string{
		"global flag":     {"--local=" + marker},
		"unknown command": {marker},
		"flag value":      {"submit", "--assignment", marker},
		"unknown flag":    {"api", "--" + marker},
		"query":           {"api", "GET", "/api/v1/courses", "--query", marker},
		"method":          {"api", marker, "/api/v1/courses"},
		"expanded secret": {"login", "--domain", "canvas.example.edu", "--client-id", "id", "--client-secret-env", marker, "--print-url"},
	} {
		t.Run(name, func(t *testing.T) {
			a := newDefaultApp()
			var output bytes.Buffer
			a.interactive = false
			a.getenv = func(string) string { return "" }
			a.stdout, a.stderr = &output, &output
			if code := a.run(t.Context(), args); code != exitUsage || output.Len() == 0 || strings.Contains(strings.ToLower(output.String()), marker) {
				t.Errorf("expected a safe usage error, exit %d", code)
			}
		})
	}
}

func TestStatusRejectsInvalidOrigin(t *testing.T) {
	a := newDefaultApp()
	var out, stderr bytes.Buffer
	a.stdout, a.stderr = &out, &stderr
	env := map[string]string{"CANVAS_BASE_URL": "https://canvas.example.edu/?access_token=private-marker", "CANVAS_ACCESS_TOKEN": "fixture"}
	a.getenv = func(k string) string { return env[k] }
	if code := a.run(t.Context(), []string{"status"}); code != exitRuntime || out.Len() != 0 || strings.Contains(stderr.String(), "private-marker") {
		t.Fatalf("invalid origin shown or accepted, exit %d", code)
	}
}

func TestStatusVerifiesSameIdentity(t *testing.T) {
	if !posixPrivateFilesSupported {
		t.Skip("requires file-backed credentials")
	}
	for _, tc := range []struct {
		name, flag         string
		user               int
		replace, anonymous bool
	}{
		{"conflicting user", "--check", 8, false, false},
		{"concurrent login", "--verify", 7, true, false},
		{"login without a stored ID", "--check", 7, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "credentials.json")
			store := canvasauth.NewFileStore(path)
			save := func(ctx context.Context, base, token string) error {
				return store.Update(ctx, func(s *canvasauth.Session) error {
					*s = canvasauth.Session{BaseURL: base, ClientID: "fixture", UserID: 7, Token: canvasauth.Token{AccessToken: token}}
					if tc.anonymous {
						s.UserID = 0
					}
					return nil
				})
			}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.replace {
					base := "https://other.example.edu"
					if tc.anonymous {
						base = "https://" + r.Host
					}
					if err := save(r.Context(), base, "replacement"); err != nil {
						t.Error(err)
					}
				}
				fmt.Fprintf(w, `{"id":%d,"name":"Private"}`, tc.user)
			}))
			defer srv.Close()
			if err := save(t.Context(), srv.URL, "initial"); err != nil {
				t.Fatal(err)
			}
			a := newDefaultApp()
			a.getenv = func(string) string { return "" }
			a.newClient = func(ts canvasauth.SnapshotTokenSource, base string) (*canvasauth.Client, error) {
				return canvasauth.NewClient(canvasauth.ClientConfig{HTTPClient: srv.Client(), TokenSource: ts, BaseURL: base})
			}
			var out, stderr bytes.Buffer
			a.stdout, a.stderr = &out, &stderr
			if code := a.run(t.Context(), []string{"--store", path, "status", tc.flag}); code != exitRuntime || out.Len() != 0 || strings.Contains(stderr.String(), "Private") {
				t.Errorf("expected safe refusal, exit %d", code)
			}
		})
	}
}

func TestLoginDoesNotEchoSecretFileArgument(t *testing.T) {
	t.Chdir(t.TempDir())
	a := newDefaultApp()
	var out bytes.Buffer
	a.stdout, a.stderr = &out, &out
	a.interactive = false
	a.getenv = func(string) string { return "" }
	const marker = "private-marker"
	if err := os.WriteFile(marker, nil, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"login", "--domain", "canvas.example.edu", "--client-id", "id", "--client-secret-file", marker, "--print-url"}
	if code := a.run(t.Context(), args); code == exitOK || strings.Contains(out.String(), marker) {
		t.Errorf("expected safe secret file error, exit %d", code)
	}
}

func TestBundleIsNotAPath(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	bundle, err := canvasauth.EncodeBundle(canvasauth.Session{BaseURL: "https://canvas.example.edu", Token: canvasauth.Token{AccessToken: strings.Repeat("fixture", 50)}})
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"--store", bundle, "status", "--check"},
		{"--store=" + bundle, "status"},
		{"status", "--check"},
		{"bundle", "--out", bundle},
		{"graphql", "--query=@" + bundle},
	} {
		a := newDefaultApp()
		a.defaultStoreFn = func() (string, error) { return filepath.Join(dir, "unused"), nil }
		a.getenv = func(k string) string {
			if args[0] == "status" && k == "CANVAS_CREDENTIALS_FILE" {
				return bundle
			}
			return ""
		}
		var out, stderr bytes.Buffer
		a.stdout, a.stderr = &out, &stderr
		if code := a.run(t.Context(), args); code != exitUsage || out.Len() != 0 || stderr.Len() == 0 || strings.Contains(stderr.String(), bundle) {
			t.Errorf("bundle used as a filename or shown in diagnostics, exit %d", code)
		}
	}
}
