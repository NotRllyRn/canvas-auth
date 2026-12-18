package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	canvasauth "github.com/NotRllyRn/canvas-auth"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCLIEndToEndLoginBundleAPIGraphQLDownloadUploadSubmit(t *testing.T) {
	t.Parallel()

	var failSubmit atomic.Bool
	var canvasSrv *httptest.Server
	storageSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/signed/lecture.pdf":
			_, _ = w.Write([]byte("PDF-CONTENT-OK"))
		case "/upload-put":
			_, _ = io.Copy(io.Discard, r.Body)
			http.Redirect(w, r, canvasSrv.URL+"/api/v1/files/700/create_success", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer storageSrv.Close()

	canvasSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login/oauth2/token":
			_ = r.ParseForm()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "SECRET_ACCESS_TOK",
				"refresh_token": "SECRET_REFRESH_TOK",
				"token_type":    "Bearer",
				"expires_in":    3600,
				"user":          map[string]any{"id": 7, "name": "Ada"},
			})
		case "/api/v1/users/self":
			_, _ = w.Write([]byte(`{"id":7,"name":"Ada"}`))
		case "/api/v1/courses":
			if r.URL.Query().Get("page") == "" {
				w.Header().Set("Link", fmt.Sprintf("<%s/api/v1/courses?page=2>; rel=\"next\"", canvasSrv.URL))
				// Pretty-printed JSON with embedded newlines to verify NDJSON compaction.
				_, _ = w.Write([]byte("[\n  {\n    \"id\": 10,\n    \"name\": \"CS 101\"\n  }\n]"))
			} else {
				_, _ = w.Write([]byte(`[{"id":20,"name":"CS 102"}]`))
			}
		case "/api/graphql":
			var body struct {
				Query     string         `json:"query"`
				Variables map[string]any `json:"variables"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if strings.Contains(body.Query, "fail") {
				_, _ = w.Write([]byte(`{"data":null,"errors":[{"message":"denied"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"data":{"viewer":{"name":"Ada"}}}`))
		case "/api/v1/files/55":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":           55,
				"display_name": "lecture.pdf",
				"size":         len("PDF-CONTENT-OK"),
				"url":          storageSrv.URL + "/signed/lecture.pdf",
			})
		case "/api/v1/files/56":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":           56,
				"display_name": "../escape.pdf",
				"size":         len("PDF-CONTENT-OK"),
				"url":          storageSrv.URL + "/signed/lecture.pdf",
			})
		case "/api/v1/courses/10/assignments/20/submissions/self/files":
			_, _ = w.Write([]byte(`{"upload_url":"` + storageSrv.URL + `/upload-put","upload_params":{"k":"v"}}`))
		case "/api/v1/files/700/create_success":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 700, "display_name": "hw.txt"})
		case "/api/v1/courses/10/assignments/20/submissions":
			if failSubmit.Load() {
				http.Error(w, `{"errors":[{"message":"locked"}]}`, http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 900, "workflow_state": "submitted"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer canvasSrv.Close()

	ssoSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"authorized":    true,
			"result":        0,
			"base_url":      canvasSrv.URL,
			"client_id":     "cid-1",
			"client_secret": "SECRET_CLIENT_VAL",
		})
	}))
	defer ssoSrv.Close()

	muxClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch "https://" + req.URL.Host {
			case ssoSrv.URL:
				return ssoSrv.Client().Transport.RoundTrip(req)
			case canvasSrv.URL:
				return canvasSrv.Client().Transport.RoundTrip(req)
			default:
				return storageSrv.Client().Transport.RoundTrip(req)
			}
		}),
	}

	tmpDir := t.TempDir()
	storePath := filepath.Join(tmpDir, "creds.json")
	env := map[string]string{}

	makeApp := func(stdin io.Reader, tty bool) (*app, *bytes.Buffer, *bytes.Buffer) {
		var out, errBuf bytes.Buffer
		return &app{
			stdin:       stdin,
			stdout:      &out,
			stderr:      &errBuf,
			stdoutIsTTY: tty,
			getenv:      func(k string) string { return env[k] },
			newOAuth: func() *canvasauth.OAuthClient {
				return &canvasauth.OAuthClient{
					HTTPClient: muxClient,
					SSOURL:     ssoSrv.URL,
				}
			},
			newClient: func(ts canvasauth.SnapshotTokenSource, baseURL string) (*canvasauth.Client, error) {
				return canvasauth.NewClient(canvasauth.ClientConfig{
					TokenSource:         ts,
					BaseURL:             baseURL,
					HTTPClient:          canvasSrv.Client(),
					StorageHTTPClient:   storageSrv.Client(),
					AllowPrivateStorage: true,
				})
			},
			defaultStoreFn: func() (string, error) { return storePath, nil },
		}, &out, &errBuf
	}

	// 1) Unauthenticated status exits 3.
	a, _, _ := makeApp(strings.NewReader(""), false)
	if code := a.run(context.Background(), []string{"status"}); code != exitAuth {
		t.Fatalf("unauthenticated status exit=%d, want %d", code, exitAuth)
	}

	// 2) Unknown subcommand flag exits 2 (usage), not 1 (runtime).
	a, _, _ = makeApp(strings.NewReader(""), false)
	if code := a.run(context.Background(), []string{"courses", "--bogus-flag"}); code != exitUsage {
		t.Fatalf("unknown subcommand flag exit=%d, want %d", code, exitUsage)
	}

	// 3) Login via mobile_verify + --raw-code saves 0600 file and leaks ZERO secrets.
	a, out, errBuf := makeApp(strings.NewReader(""), false)
	if code := a.run(context.Background(), []string{"login", "--domain", "canvas.example.edu", "--raw-code", "code-1"}); code != exitOK {
		t.Fatalf("login exit=%d stderr=%s", code, errBuf.String())
	}
	for _, secret := range []string{"SECRET_CLIENT_VAL", "SECRET_ACCESS_TOK", "SECRET_REFRESH_TOK"} {
		if strings.Contains(out.String(), secret) || strings.Contains(errBuf.String(), secret) {
			t.Fatalf("login leaked %s", secret)
		}
	}

	// 4) TTY guard refuses bundle & token on interactive terminal.
	a, _, _ = makeApp(strings.NewReader(""), true)
	if code := a.run(context.Background(), []string{"bundle"}); code != exitUsage {
		t.Fatalf("bundle TTY exit=%d, want %d", code, exitUsage)
	}
	a, _, _ = makeApp(strings.NewReader(""), true)
	if code := a.run(context.Background(), []string{"token"}); code != exitUsage {
		t.Fatalf("token TTY exit=%d, want %d", code, exitUsage)
	}

	// 5) Export bundle via --out creates 0600 file and refuses symlink overwrite.
	bundleOut := filepath.Join(tmpDir, "secrets", "ci.bundle")
	a, _, errBuf = makeApp(strings.NewReader(""), false)
	if code := a.run(context.Background(), []string{"bundle", "--out", bundleOut}); code != exitOK {
		t.Fatalf("bundle --out exit=%d stderr=%s", code, errBuf.String())
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(bundleOut)
		if err != nil {
			t.Fatalf("stat bundle: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("bundle perm=%o, want 0600", fi.Mode().Perm())
		}
		symPath := filepath.Join(tmpDir, "sym.bundle")
		if err := os.Symlink(bundleOut, symPath); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		a, _, _ = makeApp(strings.NewReader(""), false)
		if code := a.run(context.Background(), []string{"bundle", "--out", symPath}); code != exitRuntime {
			t.Fatalf("bundle symlink overwrite exit=%d, want %d", code, exitRuntime)
		}
	}

	// 6) Export bundle when piped -> feed into CI env CANVAS_AUTH_BUNDLE.
	a, out, errBuf = makeApp(strings.NewReader(""), false)
	if code := a.run(context.Background(), []string{"bundle"}); code != exitOK {
		t.Fatalf("bundle piped exit=%d stderr=%s", code, errBuf.String())
	}
	bundle := strings.TrimSpace(out.String())
	env["CANVAS_AUTH_BUNDLE"] = bundle

	// 7) Ambiguous --store + CANVAS_AUTH_BUNDLE must exit 2.
	a, _, _ = makeApp(strings.NewReader(""), false)
	if code := a.run(context.Background(), []string{"--store", storePath, "status"}); code != exitUsage {
		t.Fatalf("ambiguous store+env exit=%d, want %d", code, exitUsage)
	}

	// 8) --base-url mismatch must be rejected on status, bundle, and token.
	for _, sub := range [][]string{{"status"}, {"bundle"}, {"token"}} {
		args := append([]string{"--base-url", "https://wrong.example.edu"}, sub...)
		a, out, _ = makeApp(strings.NewReader(""), false)
		if code := a.run(context.Background(), args); code != exitRuntime {
			t.Fatalf("--base-url mismatch for %v exit=%d, want %d", sub, code, exitRuntime)
		}
		if strings.Contains(out.String(), "SECRET_") {
			t.Fatalf("leaked secret on --base-url mismatch for %v", sub)
		}
	}

	// 9) Non-interactive CI commands using CANVAS_AUTH_BUNDLE (env store).
	a, out, errBuf = makeApp(strings.NewReader(""), false)
	if code := a.run(context.Background(), []string{"status", "--verify"}); code != exitOK {
		t.Fatalf("status --verify exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"verified": true`) || strings.Contains(out.String(), "SECRET_") {
		t.Fatalf("unexpected status output: %s", out.String())
	}

	// 10) Paginated api --all (flag after positional args) emits compacted NDJSON across both pages.
	a, out, errBuf = makeApp(strings.NewReader(""), false)
	if code := a.run(context.Background(), []string{"api", "GET", "/api/v1/courses", "--all"}); code != exitOK {
		t.Fatalf("api --all exit=%d stderr=%s", code, errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 NDJSON lines, got %d: %s", len(lines), out.String())
	}

	// 11) GraphQL via stdin @- succeeds; GraphQL HTTP 200 with errors prints envelope and exits 1.
	a, out, errBuf = makeApp(strings.NewReader("query { viewer { name } }"), false)
	if code := a.run(context.Background(), []string{"graphql", "--query", "@-"}); code != exitOK {
		t.Fatalf("graphql @- exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"Ada"`) {
		t.Fatalf("unexpected graphql @- output: %s", out.String())
	}
	a, out, _ = makeApp(strings.NewReader(""), false)
	if code := a.run(context.Background(), []string{"graphql", "--query", "query fail { x }"}); code != exitRuntime {
		t.Fatalf("graphql error exit=%d, want %d", code, exitRuntime)
	}
	if !strings.Contains(out.String(), `"errors"`) {
		t.Fatalf("expected GraphQL envelope on stdout, got: %s", out.String())
	}

	// 12) Atomic download (flag after positional ID) writes full file cleanly, and --dir rejects unsafe filename.
	dlOut := filepath.Join(tmpDir, "downloads", "lecture.pdf")
	a, out, errBuf = makeApp(strings.NewReader(""), false)
	if code := a.run(context.Background(), []string{"download", "55", "--out", dlOut}); code != exitOK {
		t.Fatalf("download exit=%d stderr=%s", code, errBuf.String())
	}
	gotBytes, err := os.ReadFile(dlOut)
	if err != nil || string(gotBytes) != "PDF-CONTENT-OK" {
		t.Fatalf("downloaded file = %q (err=%v)", string(gotBytes), err)
	}
	a, _, _ = makeApp(strings.NewReader(""), false)
	if code := a.run(context.Background(), []string{"download", "56", "--dir", filepath.Join(tmpDir, "dir-out")}); code != exitRuntime {
		t.Fatalf("unsafe filename download --dir exit=%d, want %d", code, exitRuntime)
	}

	// 13) Upload & submit local file end-to-end, plus partial-upload reusable file-ID hint on submit failure.
	hwFile := filepath.Join(tmpDir, "hw.txt")
	if err := os.WriteFile(hwFile, []byte("my homework"), 0o600); err != nil {
		t.Fatalf("write hw.txt: %v", err)
	}
	a, out, errBuf = makeApp(strings.NewReader(""), false)
	if code := a.run(context.Background(), []string{"submit", "--course", "10", "--assignment", "20", "--file", hwFile}); code != exitOK {
		t.Fatalf("submit exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"workflow_state": "submitted"`) {
		t.Fatalf("unexpected submit output: %s", out.String())
	}

	failSubmit.Store(true)
	a, _, errBuf = makeApp(strings.NewReader(""), false)
	if code := a.run(context.Background(), []string{"submit", "--course", "10", "--assignment", "20", "--file", hwFile}); code != exitRuntime {
		t.Fatalf("failed submit exit=%d, want %d", code, exitRuntime)
	}
	if !strings.Contains(errBuf.String(), "reusable with --file-id: 700") {
		t.Fatalf("expected reusable file-id hint on stderr, got: %s", errBuf.String())
	}
	failSubmit.Store(false)

	// 14) Invalid --file-id suffix must be rejected as usage error.
	a, _, _ = makeApp(strings.NewReader(""), false)
	if code := a.run(context.Background(), []string{"submit", "--course", "10", "--assignment", "20", "--file-id", "700abc"}); code != exitUsage {
		t.Fatalf("malformed --file-id exit=%d, want %d", code, exitUsage)
	}

	// 15) Interactive stdin login: valid state succeeds; mismatched state fails.
	pr, pw := io.Pipe()
	var stderrBuf bytes.Buffer
	var stdoutBuf bytes.Buffer
	interStore := filepath.Join(tmpDir, "interactive-creds.json")
	interApp := &app{
		stdin:       pr,
		stdout:      &stdoutBuf,
		stderr:      &stderrBuf,
		stdoutIsTTY: false,
		getenv:      func(string) string { return "" },
		newOAuth: func() *canvasauth.OAuthClient {
			return &canvasauth.OAuthClient{
				HTTPClient: muxClient,
				SSOURL:     ssoSrv.URL,
			}
		},
		newClient: func(ts canvasauth.SnapshotTokenSource, baseURL string) (*canvasauth.Client, error) {
			return canvasauth.NewClient(canvasauth.ClientConfig{
				TokenSource:         ts,
				BaseURL:             baseURL,
				HTTPClient:          canvasSrv.Client(),
				StorageHTTPClient:   storageSrv.Client(),
				AllowPrivateStorage: true,
			})
		},
		defaultStoreFn: func() (string, error) { return interStore, nil },
	}
	// Intercept printed URL as soon as prompt is written and feed back matching state.
	errW := &callbackCaptureWriter{
		buf: &stderrBuf,
		onURL: func(rawAuthURL string) {
			u, err := url.Parse(rawAuthURL)
			if err != nil {
				_ = pw.CloseWithError(err)
				return
			}
			state := u.Query().Get("state")
			cb := "https://sso.canvaslms.com/canvas/login?code=inter-code&state=" + url.QueryEscape(state) + "\n"
			_, _ = io.WriteString(pw, cb)
			_ = pw.Close()
		},
	}
	interApp.stderr = errW
	if code := interApp.run(context.Background(), []string{"login", "--domain", "canvas.example.edu"}); code != exitOK {
		t.Fatalf("interactive login exit=%d stderr=%s", code, stderrBuf.String())
	}

	a, _, _ = makeApp(strings.NewReader("https://evil.example/canvas/login?code=abc&state=bad\n"), false)
	if code := a.run(context.Background(), []string{"login", "--domain", "canvas.example.edu"}); code != exitRuntime {
		t.Fatalf("bad callback URL exit=%d, want %d", code, exitRuntime)
	}
}

type callbackCaptureWriter struct {
	buf   *bytes.Buffer
	fired bool
	onURL func(string)
}

func (c *callbackCaptureWriter) Write(p []byte) (int, error) {
	n, err := c.buf.Write(p)
	if !c.fired {
		for _, line := range strings.Split(c.buf.String(), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "https://") && strings.Contains(trimmed, "/login/oauth2/auth?") {
				c.fired = true
				go c.onURL(trimmed)
				break
			}
		}
	}
	return n, err
}
