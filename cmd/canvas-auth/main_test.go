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
	"time"

	canvasauth "github.com/NotRllyRn/canvas-auth"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCLIEndToEndLoginBundleAPIGraphQLDownloadUploadSubmit(t *testing.T) {
	t.Parallel()

	var failSubmit atomic.Bool
	var tokenExchanges atomic.Int32
	var badPaginatedJSON atomic.Bool
	var file55MetaCalls atomic.Int32
	var lastGraphQLBody atomic.Value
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
			tokenExchanges.Add(1)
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
			if badPaginatedJSON.Load() {
				_, _ = w.Write([]byte("NOT-JSON-AT-ALL"))
				return
			}
			if r.URL.Query().Get("page") == "" {
				w.Header().Set("Link", fmt.Sprintf("<%s/api/v1/courses?page=2>; rel=\"next\"", canvasSrv.URL))
				_, _ = w.Write([]byte("[\n  {\n    \"id\": 10,\n    \"name\": \"CS 101\"\n  }\n]"))
			} else {
				_, _ = w.Write([]byte(`[{"id":20,"name":"CS 102"}]`))
			}
		case "/api/graphql":
			raw, _ := io.ReadAll(r.Body)
			lastGraphQLBody.Store(string(raw))
			var body struct {
				Query     string         `json:"query"`
				Variables map[string]any `json:"variables"`
			}
			_ = json.Unmarshal(raw, &body)
			if strings.Contains(body.Query, "fail") {
				_, _ = w.Write([]byte(`{"data":null,"errors":[{"message":"denied"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"data":{"viewer":{"name":"Ada"}}}`))
		case "/api/v1/files/55":
			file55MetaCalls.Add(1)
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
		case "/api/v1/files/57":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":           57,
				"display_name": "creds.json",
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

	makeApp := func(stdin io.Reader) (*app, *bytes.Buffer, *bytes.Buffer) {
		var out, errBuf bytes.Buffer
		return &app{
			stdin:  stdin,
			stdout: &out,
			stderr: &errBuf,
			getenv: func(k string) string { return env[k] },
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
	a, _, _ := makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"status"}); code != exitAuth {
		t.Fatalf("unauthenticated status exit=%d, want %d", code, exitAuth)
	}

	// 2) Unknown subcommand flag exits 2 (usage), not 1 (runtime).
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"courses", "--bogus-flag"}); code != exitUsage {
		t.Fatalf("unknown subcommand flag exit=%d, want %d", code, exitUsage)
	}

	// 3) Origin pinning on login rejects BEFORE exchanging the OAuth code.
	beforeExchanges := tokenExchanges.Load()
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"--base-url", "https://wrong.example.edu", "login", "--domain", "canvas.example.edu", "--raw-code", "code-never-sent"}); code != exitRuntime {
		t.Fatalf("mismatched login --base-url exit=%d, want %d", code, exitRuntime)
	}
	if tokenExchanges.Load() != beforeExchanges {
		t.Fatalf("login sent token exchange despite --base-url mismatch")
	}

	// 4) Two-step login (--print-url then --state + --callback) works cleanly.
	a, out, errBuf := makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"login", "--domain", "canvas.example.edu", "--print-url"}); code != exitOK {
		t.Fatalf("login --print-url exit=%d stderr=%s", code, errBuf.String())
	}
	var printResp struct {
		BaseURL string `json:"base_url"`
		AuthURL string `json:"auth_url"`
		State   string `json:"state"`
	}
	if err := json.Unmarshal(out.Bytes(), &printResp); err != nil || printResp.State == "" || printResp.AuthURL == "" {
		t.Fatalf("invalid --print-url JSON: %s (err=%v)", out.String(), err)
	}
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"login", "--domain", "canvas.example.edu", "--callback", "https://sso.canvaslms.com/canvas/login?code=c1&state=" + printResp.State}); code != exitUsage {
		t.Fatalf("--callback without --state exit=%d, want %d", code, exitUsage)
	}
	cbURL := "https://sso.canvaslms.com/canvas/login?code=code-1&state=" + url.QueryEscape(printResp.State)
	a, out, errBuf = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"login", "--domain", "canvas.example.edu", "--state", printResp.State, "--callback", cbURL}); code != exitOK {
		t.Fatalf("login --state --callback exit=%d stderr=%s", code, errBuf.String())
	}
	for _, secret := range []string{"SECRET_CLIENT_VAL", "SECRET_ACCESS_TOK", "SECRET_REFRESH_TOK"} {
		if strings.Contains(out.String(), secret) || strings.Contains(errBuf.String(), secret) {
			t.Fatalf("login leaked %s", secret)
		}
	}

	// 5) Custom OAuth client secret via --client-secret-file (0600 enforced, no argv secret).
	secFile := filepath.Join(tmpDir, "client.secret")
	if err := os.WriteFile(secFile, []byte("custom-sec\n"), 0o600); err != nil {
		t.Fatalf("write secFile: %v", err)
	}
	customStore := filepath.Join(tmpDir, "custom-creds.json")
	a, _, errBuf = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"--store", customStore, "login", "--domain", canvasSrv.URL, "--client-id", "custom-cid", "--client-secret-file", secFile, "--raw-code", "c2"}); code != exitOK {
		t.Fatalf("custom login --client-secret-file exit=%d stderr=%s", code, errBuf.String())
	}
	if runtime.GOOS != "windows" {
		badSecFile := filepath.Join(tmpDir, "world.secret")
		_ = os.WriteFile(badSecFile, []byte("x\n"), 0o644)
		_ = os.Chmod(badSecFile, 0o644)
		a, _, _ = makeApp(strings.NewReader(""))
		if code := a.run(context.Background(), []string{"--store", customStore, "login", "--domain", canvasSrv.URL, "--client-id", "custom-cid", "--client-secret-file", badSecFile, "--raw-code", "c2"}); code != exitRuntime {
			t.Fatalf("permissive --client-secret-file exit=%d, want %d", code, exitRuntime)
		}
	}

	// 6) Secret stdout guard ALWAYS refuses bundle & token without explicit --unsafe-stdout (even in pipes/CI).
	a, out, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"bundle"}); code != exitUsage || out.Len() != 0 {
		t.Fatalf("bundle default stdout exit=%d out=%q, want exit %d", code, out.String(), exitUsage)
	}
	a, out, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"token"}); code != exitUsage || out.Len() != 0 {
		t.Fatalf("token default stdout exit=%d out=%q, want exit %d", code, out.String(), exitUsage)
	}
	a, out, errBuf = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"token", "--unsafe-stdout"}); code != exitOK || strings.TrimSpace(out.String()) != "SECRET_ACCESS_TOK" {
		t.Fatalf("token --unsafe-stdout exit=%d out=%q stderr=%s", code, out.String(), errBuf.String())
	}

	// 7) bundle --out & download --dir --force refuse overwriting credentials store AND refuse terminal "." segment.
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"bundle", "--out", storePath, "--force"}); code != exitUsage {
		t.Fatalf("bundle overwriting own store exit=%d, want %d", code, exitUsage)
	}
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"download", "57", "--dir", tmpDir, "--force"}); code != exitUsage {
		t.Fatalf("download --dir --force overwriting own store exit=%d, want %d", code, exitUsage)
	}
	// Terminal "/." must NOT silently strip "." and overwrite target file.
	sentinel := filepath.Join(tmpDir, "keep.txt")
	if err := os.WriteFile(sentinel, []byte("KEEP"), 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"bundle", "--out", sentinel + string(filepath.Separator) + ".", "--force"}); code != exitUsage {
		t.Fatalf("bundle --out file/. --force exit=%d, want %d", code, exitUsage)
	}
	if got, _ := os.ReadFile(sentinel); string(got) != "KEEP" {
		t.Fatalf("sentinel file was overwritten by file/.: %q", string(got))
	}
	// Verify storePath is still valid JSON and trimmed --store works consistently.
	a, _, errBuf = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"--store", "  " + storePath + "  ", "status"}); code != exitOK {
		t.Fatalf("trimmed --store status after refused overwrite exit=%d stderr=%s", code, errBuf.String())
	}

	bundleDir := filepath.Join(tmpDir, "secrets")
	bundleOut := filepath.Join(bundleDir, "ci.bundle")
	a, _, errBuf = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"bundle", "--out", bundleOut}); code != exitOK {
		t.Fatalf("bundle --out exit=%d stderr=%s", code, errBuf.String())
	}
	// Verify no leftover staging directories remain.
	entries, err := os.ReadDir(bundleDir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "ci.bundle" {
		t.Fatalf("unexpected leftover entries in bundleDir: %v (err=%v)", entries, err)
	}
	// Second export without --force must fail.
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"bundle", "--out", bundleOut}); code != exitRuntime {
		t.Fatalf("bundle overwrite without --force exit=%d, want %d", code, exitRuntime)
	}
	// With --force it succeeds.
	a, _, errBuf = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"bundle", "--out", bundleOut, "--force"}); code != exitOK {
		t.Fatalf("bundle --force exit=%d stderr=%s", code, errBuf.String())
	}

	// 8) Symlinked parent directory (including raw uncleaned symdir/.. traversal) and symlinked leaf are rejected.
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(bundleOut)
		if err != nil {
			t.Fatalf("stat bundle: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("bundle perm=%o, want 0600", fi.Mode().Perm())
		}
		outsideDir := t.TempDir()
		symDir := filepath.Join(tmpDir, "symdir")
		if err := os.Symlink(outsideDir, symDir); err != nil {
			t.Fatalf("symlink dir: %v", err)
		}
		a, _, _ = makeApp(strings.NewReader(""))
		if code := a.run(context.Background(), []string{"bundle", "--out", filepath.Join(symDir, "escaped.bundle")}); code != exitRuntime {
			t.Fatalf("bundle via symlinked parent exit=%d, want %d", code, exitRuntime)
		}
		// Build raw uncleaned paths (without filepath.Join collapsing "..") to test raw symlink traversal rejection.
		rawSymDotDotStore := symDir + string(filepath.Separator) + ".." + string(filepath.Separator) + "creds.json"
		a, _, _ = makeApp(strings.NewReader(""))
		if code := a.run(context.Background(), []string{"bundle", "--out", rawSymDotDotStore, "--force"}); code == exitOK {
			t.Fatalf("bundle via raw symdir/../creds.json unexpectedly succeeded")
		}
		rawSymDotDotOther := symDir + string(filepath.Separator) + ".." + string(filepath.Separator) + "other.bundle"
		a, _, _ = makeApp(strings.NewReader(""))
		if code := a.run(context.Background(), []string{"bundle", "--out", rawSymDotDotOther}); code != exitRuntime {
			t.Fatalf("bundle via raw symdir/../other.bundle exit=%d, want %d", code, exitRuntime)
		}
		symPath := filepath.Join(tmpDir, "sym.bundle")
		if err := os.Symlink(bundleOut, symPath); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		a, _, _ = makeApp(strings.NewReader(""))
		if code := a.run(context.Background(), []string{"bundle", "--out", symPath, "--force"}); code != exitRuntime {
			t.Fatalf("bundle symlink overwrite exit=%d, want %d", code, exitRuntime)
		}
	}

	// 9) Expired stored session with mismatched --base-url MUST NOT trigger refresh network call.
	expiredStorePath := filepath.Join(tmpDir, "expired-creds.json")
	expiredStore := canvasauth.NewFileStore(expiredStorePath)
	if err := expiredStore.Update(context.Background(), func(s *canvasauth.Session) error {
		*s = canvasauth.Session{
			BaseURL:      canvasSrv.URL,
			ClientID:     "cid-1",
			ClientSecret: "SECRET_CLIENT_VAL",
			Token: canvasauth.Token{
				AccessToken:  "old-access",
				RefreshToken: "old-refresh",
				Expiry:       time.Now().Add(-10 * time.Minute),
			},
		}
		return nil
	}); err != nil {
		t.Fatalf("seed expired store: %v", err)
	}
	beforeExchanges = tokenExchanges.Load()
	for _, sub := range [][]string{{"token", "--unsafe-stdout"}, {"whoami"}, {"courses"}} {
		args := append([]string{"--store", expiredStorePath, "--base-url", "https://wrong.example.edu"}, sub...)
		a, _, _ = makeApp(strings.NewReader(""))
		if code := a.run(context.Background(), args); code != exitRuntime {
			t.Fatalf("expired mismatched --base-url %v exit=%d, want %d", sub, code, exitRuntime)
		}
	}
	if tokenExchanges.Load() != beforeExchanges {
		t.Fatalf("refresh fired against mismatched origin despite --base-url pin!")
	}

	// 10) Expired access-only credentials (no refresh_token, no client_id) exit 3 (exitAuth), not 1.
	accessOnlyStore := filepath.Join(tmpDir, "access-only.json")
	if err := canvasauth.NewFileStore(accessOnlyStore).Update(context.Background(), func(s *canvasauth.Session) error {
		*s = canvasauth.Session{
			BaseURL: canvasSrv.URL,
			Token: canvasauth.Token{
				AccessToken: "expired-access",
				Expiry:      time.Now().Add(-5 * time.Minute),
			},
		}
		return nil
	}); err != nil {
		t.Fatalf("seed access-only store: %v", err)
	}
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"--store", accessOnlyStore, "whoami"}); code != exitAuth {
		t.Fatalf("expired access-only whoami exit=%d, want %d", code, exitAuth)
	}

	// 11) Export bundle with explicit --unsafe-stdout -> feed into CI env CANVAS_AUTH_BUNDLE.
	a, out, errBuf = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"bundle", "--unsafe-stdout"}); code != exitOK {
		t.Fatalf("bundle --unsafe-stdout exit=%d stderr=%s", code, errBuf.String())
	}
	bundle := strings.TrimSpace(out.String())
	env["CANVAS_AUTH_BUNDLE"] = bundle

	// 12) Ambiguous --store + CANVAS_AUTH_BUNDLE AND login with env creds must exit 2.
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"--store", storePath, "status"}); code != exitUsage {
		t.Fatalf("ambiguous store+env exit=%d, want %d", code, exitUsage)
	}
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"login", "--domain", "canvas.example.edu", "--raw-code", "c1"}); code != exitUsage {
		t.Fatalf("login with CANVAS_AUTH_BUNDLE set exit=%d, want %d", code, exitUsage)
	}

	// 13) Non-interactive CI commands using CANVAS_AUTH_BUNDLE (env store).
	a, out, errBuf = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"status", "--verify"}); code != exitOK {
		t.Fatalf("status --verify exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"verified": true`) || strings.Contains(out.String(), "SECRET_") {
		t.Fatalf("unexpected status output: %s", out.String())
	}

	// 14) Paginated api --all emits compacted NDJSON; malformed JSON fails with exit 1.
	a, out, errBuf = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"api", "GET", "/api/v1/courses", "--all"}); code != exitOK {
		t.Fatalf("api --all exit=%d stderr=%s", code, errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 NDJSON lines, got %d: %s", len(lines), out.String())
	}
	badPaginatedJSON.Store(true)
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"api", "GET", "/api/v1/courses", "--all"}); code != exitRuntime {
		t.Fatalf("api --all malformed JSON exit=%d, want %d", code, exitRuntime)
	}
	badPaginatedJSON.Store(false)

	// 15) GraphQL --vars preserves large 64-bit integers, rejects null, @- works, errors exit 1.
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"graphql", "--query", "query { x }", "--vars", "null"}); code != exitUsage {
		t.Fatalf("graphql --vars null exit=%d, want %d", code, exitUsage)
	}
	a, out, errBuf = makeApp(strings.NewReader("query($id: ID!) { viewer { name } }"))
	if code := a.run(context.Background(), []string{"graphql", "--query", "@-", "--vars", `{"id":9007199254740993}`}); code != exitOK {
		t.Fatalf("graphql @- with big int exit=%d stderr=%s", code, errBuf.String())
	}
	if got, _ := lastGraphQLBody.Load().(string); !strings.Contains(got, "9007199254740993") {
		t.Fatalf("graphql rounded big integer in request body: %s", got)
	}
	a, out, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"graphql", "--query", "query fail { x }"}); code != exitRuntime {
		t.Fatalf("graphql error exit=%d, want %d", code, exitRuntime)
	}
	if !strings.Contains(out.String(), `"errors"`) {
		t.Fatalf("expected GraphQL envelope on stdout, got: %s", out.String())
	}

	// 16) Atomic download: single metadata call on --dir, refuses overwrite without --force, rejects unsafe filename.
	dlDir := filepath.Join(tmpDir, "downloads")
	dlOut := filepath.Join(dlDir, "lecture.pdf")
	a, out, errBuf = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"download", "55", "--out", dlOut}); code != exitOK {
		t.Fatalf("download exit=%d stderr=%s", code, errBuf.String())
	}
	gotBytes, err := os.ReadFile(dlOut)
	if err != nil || string(gotBytes) != "PDF-CONTENT-OK" {
		t.Fatalf("downloaded file = %q (err=%v)", string(gotBytes), err)
	}
	dlDir2 := filepath.Join(tmpDir, "downloads-single-meta")
	metaBefore := file55MetaCalls.Load()
	a, _, errBuf = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"download", "55", "--dir", dlDir2}); code != exitOK {
		t.Fatalf("download --dir fresh exit=%d stderr=%s", code, errBuf.String())
	}
	if got := file55MetaCalls.Load() - metaBefore; got != 1 {
		t.Fatalf("download --dir made %d GetFile calls, want 1", got)
	}
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"download", "55", "--dir", dlDir}); code != exitRuntime {
		t.Fatalf("download --dir overwrite without --force exit=%d, want %d", code, exitRuntime)
	}
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"download", "56", "--dir", filepath.Join(tmpDir, "dir-out")}); code != exitRuntime {
		t.Fatalf("unsafe filename download --dir exit=%d, want %d", code, exitRuntime)
	}

	// 17) Invalid explicit --course -1 or --assignment=0 must NOT silently fall back.
	hwFile := filepath.Join(tmpDir, "hw.txt")
	if err := os.WriteFile(hwFile, []byte("my homework"), 0o600); err != nil {
		t.Fatalf("write hw.txt: %v", err)
	}
	env["CANVAS_COURSE_ID"] = "10"
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"submit", "--course", "-1", "--assignment", "20", "--file", hwFile}); code != exitUsage {
		t.Fatalf("submit --course -1 with CANVAS_COURSE_ID exit=%d, want %d", code, exitUsage)
	}
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"upload", "--course", "10", "--assignment=0", hwFile}); code != exitUsage {
		t.Fatalf("upload --assignment=0 exit=%d, want %d", code, exitUsage)
	}
	delete(env, "CANVAS_COURSE_ID")

	// 18) Upload and @file reject symlinks.
	if runtime.GOOS != "windows" {
		symUpload := filepath.Join(tmpDir, "sym-hw.txt")
		if err := os.Symlink(hwFile, symUpload); err != nil {
			t.Fatalf("symlink hw: %v", err)
		}
		a, _, _ = makeApp(strings.NewReader(""))
		if code := a.run(context.Background(), []string{"submit", "--course", "10", "--assignment", "20", "--file", symUpload}); code != exitRuntime {
			t.Fatalf("submit symlink file exit=%d, want %d", code, exitRuntime)
		}
		a, _, _ = makeApp(strings.NewReader(""))
		if code := a.run(context.Background(), []string{"graphql", "--query", "@" + symUpload}); code != exitRuntime {
			t.Fatalf("graphql @symlink exit=%d, want %d", code, exitRuntime)
		}
	}

	// 19) Upload & submit local file end-to-end, plus partial-upload reusable file-ID hint on submit failure.
	a, out, errBuf = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"submit", "--course", "10", "--assignment", "20", "--file", hwFile}); code != exitOK {
		t.Fatalf("submit exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"workflow_state": "submitted"`) {
		t.Fatalf("unexpected submit output: %s", out.String())
	}

	failSubmit.Store(true)
	a, _, errBuf = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"submit", "--course", "10", "--assignment", "20", "--file", hwFile}); code != exitRuntime {
		t.Fatalf("failed submit exit=%d, want %d", code, exitRuntime)
	}
	if !strings.Contains(errBuf.String(), "reusable with --file-id: 700") {
		t.Fatalf("expected reusable file-id hint on stderr, got: %s", errBuf.String())
	}
	failSubmit.Store(false)

	// 20) Invalid --file-id suffix must be rejected as usage error.
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"submit", "--course", "10", "--assignment", "20", "--file-id", "700abc"}); code != exitUsage {
		t.Fatalf("malformed --file-id exit=%d, want %d", code, exitUsage)
	}

	// 21) Blocked stdin on @- and interactive login honors context cancellation promptly.
	prBlock, pwBlock := io.Pipe()
	t.Cleanup(func() { _ = pwBlock.Close(); _ = prBlock.Close() })
	cancelCtx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(40*time.Millisecond, cancel)
	a, _, _ = makeApp(prBlock)
	start := time.Now()
	if code := a.run(cancelCtx, []string{"graphql", "--query", "@-"}); code != exitRuntime {
		t.Fatalf("canceled graphql @- exit=%d, want %d", code, exitRuntime)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("graphql @- hung past context cancellation")
	}

	delete(env, "CANVAS_AUTH_BUNDLE")
	prBlockLogin, pwBlockLogin := io.Pipe()
	t.Cleanup(func() { _ = pwBlockLogin.Close(); _ = prBlockLogin.Close() })
	cancelCtx2, cancel2 := context.WithCancel(context.Background())
	time.AfterFunc(40*time.Millisecond, cancel2)
	a, _, _ = makeApp(prBlockLogin)
	if code := a.run(cancelCtx2, []string{"login", "--domain", "canvas.example.edu"}); code != exitRuntime {
		t.Fatalf("canceled interactive login exit=%d, want %d", code, exitRuntime)
	}

	// 22) Interactive stdin login: valid state succeeds; mismatched state fails.
	pr, pw := io.Pipe()
	var stderrBuf bytes.Buffer
	var stdoutBuf bytes.Buffer
	interStore := filepath.Join(tmpDir, "interactive-creds.json")
	interApp := &app{
		stdin:  pr,
		stdout: &stdoutBuf,
		stderr: &stderrBuf,
		getenv: func(string) string { return "" },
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

	a, _, _ = makeApp(strings.NewReader("https://evil.example/canvas/login?code=abc&state=bad\n"))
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
