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
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	canvasauth "github.com/NotRllyRn/canvas-auth"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPinnedOriginValidation(t *testing.T) {
	const pin = "https://canvas.example.edu"
	if err := verifyPinnedOrigin(pin, " https://CANVAS.example.edu:443/ "); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"http://canvas.example.edu", "https://canvas.example.edu:444", "https://canvas.éxample.edu", "https://user@canvas.example.edu", pin + "/other", pin + "?query", pin + "#fragment"} {
		if err := verifyPinnedOrigin(pin, raw); err == nil {
			t.Errorf("accepted invalid or mismatched origin %q", raw)
		}
	}
}

func TestSplitRawPathValidation(t *testing.T) {
	t.Parallel()

	// Rejects terminal ".", "..", trailing slashes, and any ".." traversal on POSIX.
	for _, bad := range []string{"", ".", "..", "file/.", "file/..", "dir/", "../file", "a/../b", "/tmp/sym/../file"} {
		if _, _, _, _, err := splitRawForOS(bad, false, true); err == nil {
			t.Fatalf("expected POSIX splitRawPath(%q) to fail", bad)
		}
	}
	isAbs, _, dirs, leaf, err := splitRawForOS("/tmp/sub/file.txt", false, true)
	if err != nil || !isAbs || len(dirs) != 2 || dirs[0] != "tmp" || dirs[1] != "sub" || leaf != "file.txt" {
		t.Fatalf("unexpected POSIX split: abs=%v dirs=%v leaf=%q err=%v", isAbs, dirs, leaf, err)
	}

	// Rejects Windows drive-relative ("C:foo"), root-relative ("\foo"), UNC, and ".." paths.
	for _, bad := range []string{`C:\dir\`, `C:foo`, `c:dir\file.txt`, `\foo\bar`, `/foo/bar`, `\\srv\share\f`, `C:\dir\..`, `C:\dir\.`, `C:\a\..\b`} {
		if _, _, _, _, err := splitRawForOS(bad, true, true); err == nil {
			t.Fatalf("expected Windows splitRawPath(%q) to fail", bad)
		}
	}
	isAbs, vol, dirs, leaf, err := splitRawForOS(`C:\work\hw.pdf`, true, true)
	if err != nil || !isAbs || vol != "C:" || len(dirs) != 1 || dirs[0] != "work" || leaf != "hw.pdf" {
		t.Fatalf("unexpected Windows split: abs=%v vol=%q dirs=%v leaf=%q err=%v", isAbs, vol, dirs, leaf, err)
	}
	for _, bad := range []string{"", "../dir", "dir/../", "dir/.."} {
		if _, _, _, _, err := splitRawForOS(bad, false, false); err == nil {
			t.Fatalf("directory accepted %q", bad)
		}
	}
	for dir, want := range map[string]string{".": "", "/": "", "dir/./": "dir", "/dir//": "dir"} {
		abs, _, parts, _, err := splitRawForOS(dir, false, false)
		if err != nil || abs != strings.HasPrefix(dir, "/") || strings.Join(parts, "/") != want {
			t.Fatalf("directory %q: abs=%v, parts=%q, err=%v", dir, abs, parts, err)
		}
	}
}

// TestCLIEnvStoreEndToEnd exercises portable EnvStore CLI flows supported on all platforms
// (including Windows and illumos where POSIX FileStore / atomic local writes are unsupported).
func TestCLIEnvStoreEndToEnd(t *testing.T) {
	t.Parallel()

	var badPaginatedJSON, rotate, emptyUser atomic.Bool
	var refreshes atomic.Int32
	var lastGraphQLBody atomic.Value
	// Deep JSON should not expand quadratically when printed.
	deepJSON := strings.Repeat("[", 128) + "0" + strings.Repeat("]", 128)
	firstCourse := `{"id":10,"name":"CS 101","enrollments":[{"computed_current_score":97.5}],"extra":` + deepJSON + "}"
	const secondCourse = `{"id":20,"name":"CS 102","enrollments":[{"computed_current_score":null}]}`
	resources := []struct {
		args  []string
		path  string
		query url.Values
		body  string
	}{
		{
			args: []string{"api", "GET", "/api/v1/users/self"},
			path: "/api/v1/users/self",
			body: `{"id":7,"name":"Ada","pronouns":"she/her","extra":` + deepJSON + "}",
		},
		{
			args:  []string{"api", "GET", "/api/v1/courses", "--all", "--query", "enrollment_state=completed", "--query", "include[]=total_scores", "--query", "include[]=term"},
			path:  "/api/v1/courses",
			query: url.Values{"enrollment_state": {"completed"}, "include[]": {"total_scores", "term"}},
			body:  "[" + firstCourse + "," + secondCourse + "]",
		},
		{
			args:  []string{"api", "GET", "/api/v1/courses/10/assignments", "--all", "--query", "bucket=upcoming", "--query", "order_by=due_at", "--query", "include[]=submission"},
			path:  "/api/v1/courses/10/assignments",
			query: url.Values{"bucket": {"upcoming"}, "order_by": {"due_at"}, "include[]": {"submission"}},
			body:  `[{"id":20,"name":"Homework","submission":{"id":9007199254740993,"score":0,"late":false}}]`,
		},
		{
			args:  []string{"api", "GET", "/api/v1/courses/10/modules", "--all", "--query", "include[]=items"},
			path:  "/api/v1/courses/10/modules",
			query: url.Values{"include[]": {"items"}},
			body:  `[{"id":30,"name":"Week 1","prerequisite_module_ids":[5],"items":[{"id":40,"title":"Reading","type":"Page","completion_requirement":{"type":"must_view","completed":false}}]}]`,
		},
		{
			args:  []string{"api", "GET", "/api/v1/courses/10/files", "--all", "--query", "search_term=week 1", "--query", "sort=name"},
			path:  "/api/v1/courses/10/files",
			query: url.Values{"search_term": {"week 1"}, "sort": {"name"}},
			body:  `[{"id":50,"display_name":"Week 1.pdf","locked":false,"hidden_for_user":true}]`,
		},
	}

	var canvasSrv *httptest.Server
	canvasSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/users/self" && emptyUser.Load() {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path == "/login/oauth2/token" {
			refreshes.Add(1)
			if rotate.Load() {
				io.WriteString(w, `{"access_token":"SECRET_ACCESS_TOK","refresh_token":"SECRET_NEW"}`)
			} else {
				io.WriteString(w, `{"access_token":"SECRET_ACCESS_TOK"}`)
			}
			return
		}
		for _, resource := range resources {
			if r.URL.Path != resource.path {
				continue
			}
			query := r.URL.Query()
			if r.URL.Path == "/api/v1/courses" && query.Get("page") == "2" {
				_, _ = io.WriteString(w, "["+secondCourse+"]")
				return
			}
			query.Del("per_page")
			if query.Encode() != resource.query.Encode() {
				t.Errorf("%s query = %v, want %v", r.URL.Path, query, resource.query)
				http.Error(w, "unexpected query", http.StatusBadRequest)
				return
			}
			if r.URL.Path == "/api/v1/courses" {
				w.Header().Set("Link", fmt.Sprintf("<%s/api/v1/courses?page=2>; rel=\"next\"", canvasSrv.URL))
				_, _ = io.WriteString(w, "["+firstCourse+"]")
				return
			}
			_, _ = io.WriteString(w, resource.body)
			return
		}

		switch r.URL.Path {
		case "/api/v1/paged":
			if badPaginatedJSON.Load() {
				_, _ = w.Write([]byte("NOT-JSON-AT-ALL"))
				return
			}
			if r.URL.Query().Get("page") == "" {
				w.Header().Set("Link", fmt.Sprintf("<%s/api/v1/paged?page=2>; rel=\"next\"", canvasSrv.URL))
				_, _ = w.Write([]byte("[\n  {\n    \"id\": 10,\n    \"name\": \"CS 101\"\n  }\n]"))
			} else {
				_, _ = w.Write([]byte(`[{"id":20,"name":"CS 102"}]`))
			}
		case "/api/graphql":
			raw, _ := io.ReadAll(r.Body)
			lastGraphQLBody.Store(string(raw))
			var body struct {
				Query string `json:"query"`
			}
			_ = json.Unmarshal(raw, &body)
			if body.Query == "query { deep }" {
				fmt.Fprintf(w, `{"data":{"deep":%s}}`, deepJSON)
				return
			}
			if strings.Contains(body.Query, "fail") {
				_, _ = w.Write([]byte(`{"data":null,"errors":[{"message":"denied"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"data":{"viewer":{"name":"Ada"}}}`))
		case "/api/v1/courses/10/assignments/20/submissions":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 900, "workflow_state": "submitted"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer canvasSrv.Close()

	bundle, err := canvasauth.EncodeBundle(canvasauth.Session{
		BaseURL:      canvasSrv.URL,
		ClientID:     "cid-1",
		ClientSecret: "SECRET_CLIENT_VAL",
		UserID:       7,
		UserName:     "Ada",
		Token: canvasauth.Token{
			AccessToken:  "SECRET_ACCESS_TOK",
			RefreshToken: "SECRET_REFRESH_TOK",
			Expiry:       time.Now().Add(time.Hour),
		},
	})
	if err != nil {
		t.Fatalf("encode bundle: %v", err)
	}

	env := map[string]string{"CANVAS_AUTH_BUNDLE": bundle}
	makeApp := func(stdin io.Reader) (*app, *bytes.Buffer, *bytes.Buffer) {
		var out, errBuf bytes.Buffer
		return &app{
			stdin:  stdin,
			stdout: &out,
			stderr: &errBuf,
			getenv: func(k string) string { return env[k] },
			newOAuth: func() *canvasauth.OAuthClient {
				return &canvasauth.OAuthClient{HTTPClient: canvasSrv.Client()}
			},
			newClient: func(ts canvasauth.SnapshotTokenSource, baseURL string) (*canvasauth.Client, error) {
				return canvasauth.NewClient(canvasauth.ClientConfig{
					TokenSource: ts,
					BaseURL:     baseURL,
					HTTPClient:  canvasSrv.Client(),
				})
			},
			defaultStoreFn: func() (string, error) { return filepath.Join(t.TempDir(), "unused.json"), nil },
		}, &out, &errBuf
	}

	t.Run("resource JSON", func(t *testing.T) {
		for _, resource := range resources {
			t.Run(resource.path, func(t *testing.T) {
				a, out, stderr := makeApp(strings.NewReader(""))
				if code := a.run(context.Background(), resource.args); code != exitOK {
					t.Fatalf("exit = %d, stderr = %s", code, stderr.String())
				}
				if out.Len() > 8*len(resource.body) {
					t.Errorf("JSON output was %d bytes for a %d-byte resource", out.Len(), len(resource.body))
				}
				decode := func(body string) any {
					t.Helper()
					if !json.Valid([]byte(body)) {
						t.Fatalf("invalid JSON: %s", body)
					}
					dec := json.NewDecoder(strings.NewReader(body))
					dec.UseNumber()
					var value any
					if err := dec.Decode(&value); err != nil {
						t.Fatal(err)
					}
					return value
				}
				got := out.String()
				if strings.HasPrefix(resource.body, "[") {
					got = "[" + strings.ReplaceAll(strings.TrimSuffix(got, "\n"), "\n", ",") + "]"
				}
				if !reflect.DeepEqual(decode(got), decode(resource.body)) {
					t.Errorf("got %s\nwant %s", out.String(), resource.body)
				}
			})
		}
	})

	t.Run("compact GraphQL", func(t *testing.T) {
		a, out, stderr := makeApp(strings.NewReader(""))
		if code := a.run(t.Context(), []string{"graphql", "--query", "query { deep }"}); code != exitOK {
			t.Fatalf("exit = %d, stderr = %s", code, stderr.String())
		}
		if strings.TrimSpace(out.String()) != `{"data":{"deep":`+deepJSON+`}}` {
			t.Fatal("expected compact GraphQL envelope")
		}
	})

	// Secret stdout guard ALWAYS refuses bundle & token without explicit --unsafe-stdout.
	a, out, _ := makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"bundle"}); code != exitUsage || out.Len() != 0 {
		t.Fatalf("bundle default stdout exit=%d out=%q, want %d", code, out.String(), exitUsage)
	}
	a, out, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"token"}); code != exitUsage || out.Len() != 0 {
		t.Fatalf("token default stdout exit=%d out=%q, want %d", code, out.String(), exitUsage)
	}
	a, out, errBuf := makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"token", "--unsafe-stdout"}); code != exitOK || strings.TrimSpace(out.String()) != "SECRET_ACCESS_TOK" {
		t.Fatalf("token --unsafe-stdout exit=%d out=%q stderr=%s", code, out.String(), errBuf.String())
	}

	// Ambiguous --store + CANVAS_AUTH_BUNDLE AND login with env creds exit 2.
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"--store", "creds.json", "status"}); code != exitUsage {
		t.Fatalf("ambiguous store+env exit=%d, want %d", code, exitUsage)
	}
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"login", "--domain", "canvas.example.edu", "--raw-code", "c1"}); code != exitUsage {
		t.Fatalf("login with CANVAS_AUTH_BUNDLE exit=%d, want %d", code, exitUsage)
	}

	if !posixPrivateFilesSupported {
		for _, args := range [][]string{
			{"bundle", "--out", "ci.bundle"},
			{"download", "55", "--out", "lecture.pdf"},
			{"download", "55", "--dir", "."},
			{"login", "--domain", "canvas.example.edu", "--client-id", "test"},
		} {
			a, out, errBuf = makeApp(strings.NewReader(""))
			if args[0] == "login" {
				a.getenv = func(string) string { return "" }
			}
			code := a.run(context.Background(), args)
			if code != exitRuntime || out.Len() != 0 || errBuf.String() != "error: "+canvasauth.ErrUnsupportedPlatform.Error()+"\n" {
				t.Errorf("%v: expected only an unsupported platform error, got exit %d, stderr %q", args, code, errBuf.String())
			}
		}
	}

	// status --verify works without leaking secrets.
	a, out, errBuf = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"status", "--verify"}); code != exitOK {
		t.Fatalf("status --verify exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"verified": true`) || strings.Contains(out.String(), "SECRET_") {
		t.Fatalf("unexpected status output: %s", out.String())
	}

	emptyUser.Store(true)
	a, out, _ = makeApp(nil)
	if code := a.run(t.Context(), []string{"status", "--check"}); code != exitRuntime || out.Len() != 0 {
		t.Fatal("empty response was accepted as a verified user")
	}
	emptyUser.Store(false)

	// Unknown expiry is valid. A successful refresh can return the same access
	// token with no expiry, so neither value can tell us if refresh occurred.
	t.Run("CI check", func(t *testing.T) {
		defer func() { env["CANVAS_AUTH_BUNDLE"] = bundle }()
		session, err := canvasauth.DecodeBundle(bundle)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct{ expired, rotate bool }{{}, {true, false}, {true, true}} {
			rotate.Store(tc.rotate)
			refreshes.Store(0)
			session.Token.Expiry = time.Time{}
			if tc.expired {
				session.Token.Expiry = time.Now().Add(-time.Hour)
			}
			env["CANVAS_AUTH_BUNDLE"], err = canvasauth.EncodeBundle(session)
			if err != nil {
				t.Fatal(err)
			}
			a, out, stderr := makeApp(nil)
			if code := a.run(t.Context(), []string{"status", "--check"}); code != exitOK || stderr.Len() != 0 {
				t.Fatalf("check exit %d: %s", code, stderr)
			}
			want := map[string]any{"verified": true, "source": "env", "expiry_known": false, "access_valid": true,
				"has_refresh_token": true, "refreshed": tc.expired, "refresh_token_rotated": tc.rotate}
			var got map[string]any
			if json.Unmarshal(out.Bytes(), &got) != nil || !reflect.DeepEqual(got, want) || (refreshes.Load() == 1) != tc.expired || refreshes.Load() > 1 {
				t.Fatalf("unexpected diagnostics or refresh count for %+v", tc)
			}
		}
	})

	// api --all compacts NDJSON across pages and fails on malformed JSON.
	a, out, errBuf = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"api", "GET", "/api/v1/paged", "--all"}); code != exitOK {
		t.Fatalf("api --all exit=%d stderr=%s", code, errBuf.String())
	}
	if lines := strings.Split(strings.TrimSpace(out.String()), "\n"); len(lines) != 2 {
		t.Fatalf("expected 2 NDJSON lines, got %d: %s", len(lines), out.String())
	}
	badPaginatedJSON.Store(true)
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"api", "GET", "/api/v1/paged", "--all"}); code != exitRuntime {
		t.Fatalf("api --all malformed JSON exit=%d, want %d", code, exitRuntime)
	}
	badPaginatedJSON.Store(false)

	// GraphQL --vars preserves big ints, rejects null, supports @-, and exits 1 on GraphQL errors.
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"graphql", "--query", "query { x }", "--vars", "null"}); code != exitUsage {
		t.Fatalf("graphql --vars null exit=%d, want %d", code, exitUsage)
	}
	a, out, errBuf = makeApp(strings.NewReader("query($id: ID!) { viewer { name } }"))
	if code := a.run(context.Background(), []string{"graphql", "--query", "@-", "--vars", `{"id":9007199254740993}`}); code != exitOK {
		t.Fatalf("graphql @- big int exit=%d stderr=%s", code, errBuf.String())
	}
	if got, _ := lastGraphQLBody.Load().(string); !strings.Contains(got, "9007199254740993") {
		t.Fatalf("graphql rounded big int: %s", got)
	}
	a, out, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"graphql", "--query", "query fail { x }"}); code != exitRuntime {
		t.Fatalf("graphql error exit=%d, want %d", code, exitRuntime)
	}
	if !strings.Contains(out.String(), `"errors"`) {
		t.Fatalf("expected GraphQL envelope on stdout, got: %s", out.String())
	}

	// Submit --url and malformed --file-id / --course -1 checks.
	a, out, errBuf = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"submit", "--course", "10", "--assignment", "20", "--url", "https://example.org/work"}); code != exitOK {
		t.Fatalf("submit --url exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"workflow_state": "submitted"`) {
		t.Fatalf("unexpected submit output: %s", out.String())
	}
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"submit", "--course", "10", "--assignment", "20", "--file-id", "700abc"}); code != exitUsage {
		t.Fatalf("malformed --file-id exit=%d, want %d", code, exitUsage)
	}
	env["CANVAS_COURSE_ID"] = "10"
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"submit", "--course", "-1", "--assignment", "20", "--url", "https://example.org/work"}); code != exitUsage {
		t.Fatalf("submit --course -1 with CANVAS_COURSE_ID exit=%d, want %d", code, exitUsage)
	}
	delete(env, "CANVAS_COURSE_ID")

	// Blocked stdin on @- honors context cancellation promptly.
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
}

func TestCLIFileStoreAndLocalFilesEndToEnd(t *testing.T) {
	if !posixPrivateFilesSupported {
		t.Skip("FileStore and atomic local file output require POSIX permissions")
	}
	t.Parallel()

	var failSubmit atomic.Bool
	var tokenExchanges atomic.Int32
	var file55MetaCalls atomic.Int32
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

	// 1) Unauthenticated status exits 3; unknown subcommand flag exits 2.
	a, _, _ := makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"status"}); code != exitAuth {
		t.Fatalf("unauthenticated status exit=%d, want %d", code, exitAuth)
	}
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"api", "--bogus-flag"}); code != exitUsage {
		t.Fatalf("unknown flag exit=%d, want %d", code, exitUsage)
	}

	// 2) Origin pinning on login rejects BEFORE exchanging the OAuth code.
	beforeExchanges := tokenExchanges.Load()
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"--base-url", "https://wrong.example.edu", "login", "--domain", "canvas.example.edu", "--raw-code", "code-never-sent"}); code != exitRuntime {
		t.Fatalf("mismatched login --base-url exit=%d, want %d", code, exitRuntime)
	}
	if tokenExchanges.Load() != beforeExchanges {
		t.Fatalf("login sent token exchange despite --base-url mismatch")
	}

	// 3) Two-step login (--print-url then --state + --callback) works and leaks ZERO secrets.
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

	// 4) Custom OAuth client secret via --client-secret-file enforces 0600.
	secFile := filepath.Join(tmpDir, "client.secret")
	if err := os.WriteFile(secFile, []byte("custom-sec\n"), 0o600); err != nil {
		t.Fatalf("write secFile: %v", err)
	}
	customStore := filepath.Join(tmpDir, "custom-creds.json")
	a, _, errBuf = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"--store", customStore, "login", "--domain", canvasSrv.URL, "--client-id", "custom-cid", "--client-secret-file", secFile, "--raw-code", "c2"}); code != exitOK {
		t.Fatalf("custom login --client-secret-file exit=%d stderr=%s", code, errBuf.String())
	}
	badSecFile := filepath.Join(tmpDir, "world.secret")
	_ = os.WriteFile(badSecFile, []byte("x\n"), 0o644)
	_ = os.Chmod(badSecFile, 0o644)
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"--store", customStore, "login", "--domain", canvasSrv.URL, "--client-id", "custom-cid", "--client-secret-file", badSecFile, "--raw-code", "c2"}); code != exitRuntime {
		t.Fatalf("permissive --client-secret-file exit=%d, want %d", code, exitRuntime)
	}

	// 5) bundle --out & download --dir refuse overwriting store, existing files, terminal "/.", and symlinks.
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"bundle", "--out", storePath}); code != exitUsage {
		t.Fatalf("bundle overwriting own store exit=%d, want %d", code, exitUsage)
	}
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"download", "57", "--dir", tmpDir}); code != exitUsage {
		t.Fatalf("download --dir overwriting own store exit=%d, want %d", code, exitUsage)
	}
	sentinel := filepath.Join(tmpDir, "keep.txt")
	if err := os.WriteFile(sentinel, []byte("KEEP"), 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"bundle", "--out", sentinel + string(filepath.Separator) + "."}); code != exitUsage {
		t.Fatalf("bundle --out file/. exit=%d, want %d", code, exitUsage)
	}
	if got, _ := os.ReadFile(sentinel); string(got) != "KEEP" {
		t.Fatalf("sentinel file was overwritten: %q", string(got))
	}
	a, _, errBuf = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"--store", "  " + storePath + "  ", "status"}); code != exitOK {
		t.Fatalf("trimmed --store status exit=%d stderr=%s", code, errBuf.String())
	}

	bundleDir := filepath.Join(tmpDir, "secrets")
	bundleOut := filepath.Join(bundleDir, "ci.bundle")
	a, _, errBuf = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"bundle", "--out", bundleOut}); code != exitOK {
		t.Fatalf("bundle --out exit=%d stderr=%s", code, errBuf.String())
	}
	entries, err := os.ReadDir(bundleDir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "ci.bundle" {
		t.Fatalf("unexpected leftover entries in bundleDir: %v (err=%v)", entries, err)
	}
	if fi, err := os.Stat(bundleOut); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("bundle perm=%v err=%v, want 0600", fi, err)
	}
	// Second export to existing path must fail (no silent overwrite).
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"bundle", "--out", bundleOut}); code != exitRuntime {
		t.Fatalf("bundle overwrite exit=%d, want %d", code, exitRuntime)
	}

	// Symlinked parent dir, raw symdir/.., and leaf symlink are rejected.
	outsideDir := t.TempDir()
	symDir := filepath.Join(tmpDir, "symdir")
	if err := os.Symlink(outsideDir, symDir); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"bundle", "--out", filepath.Join(symDir, "escaped.bundle")}); code != exitRuntime {
		t.Fatalf("bundle via symlinked parent exit=%d, want %d", code, exitRuntime)
	}
	rawSymDotDotOther := symDir + string(filepath.Separator) + ".." + string(filepath.Separator) + "other.bundle"
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"bundle", "--out", rawSymDotDotOther}); code != exitUsage {
		t.Fatalf("bundle via raw symdir/../other.bundle exit=%d, want %d", code, exitUsage)
	}
	symPath := filepath.Join(tmpDir, "sym.bundle")
	if err := os.Symlink(bundleOut, symPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"bundle", "--out", symPath}); code != exitRuntime {
		t.Fatalf("bundle symlink overwrite exit=%d, want %d", code, exitRuntime)
	}

	// 6) Expired stored session with mismatched --base-url MUST NOT trigger refresh network call.
	expiredStorePath := filepath.Join(tmpDir, "expired-creds.json")
	if err := canvasauth.NewFileStore(expiredStorePath).Update(context.Background(), func(s *canvasauth.Session) error {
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
	for _, sub := range [][]string{{"token", "--unsafe-stdout"}, {"api", "GET", "/api/v1/users/self"}, {"api", "GET", "/api/v1/courses", "--all"}, {"token", "--refresh", "--unsafe-stdout"}, {"status", "--check"}} {
		args := append([]string{"--store", expiredStorePath, "--base-url", "https://wrong.example.edu"}, sub...)
		a, out, errBuf := makeApp(strings.NewReader(""))
		if code := a.run(context.Background(), args); code != exitRuntime || out.Len() != 0 {
			t.Fatalf("expired mismatched --base-url %v exit=%d, stdout=%d bytes, want %d and no output", sub, code, out.Len(), exitRuntime)
		}
		if strings.Contains(errBuf.String(), canvasSrv.URL) || strings.Contains(errBuf.String(), "wrong.example.edu") {
			t.Fatalf("origin mismatch exposed an origin on %v", sub)
		}
	}
	if tokenExchanges.Load() != beforeExchanges {
		t.Fatalf("refresh fired against mismatched origin despite --base-url pin")
	}

	// 7) Expired access-only credentials exit 3 (exitAuth).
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
	if code := a.run(context.Background(), []string{"--store", accessOnlyStore, "api", "GET", "/api/v1/users/self"}); code != exitAuth {
		t.Fatalf("expired access-only GET exit=%d, want %d", code, exitAuth)
	}

	// 8) Atomic download: single metadata call on --dir, refuses overwrite, rejects unsafe remote filename.
	dlDir := filepath.Join(tmpDir, "downloads")
	dlOut := filepath.Join(dlDir, "lecture.pdf")
	a, _, errBuf = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"download", "55", "--out", dlOut}); code != exitOK {
		t.Fatalf("download exit=%d stderr=%s", code, errBuf.String())
	}
	if gotBytes, err := os.ReadFile(dlOut); err != nil || string(gotBytes) != "PDF-CONTENT-OK" {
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
		t.Fatalf("download --dir overwrite exit=%d, want %d", code, exitRuntime)
	}
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"download", "56", "--dir", filepath.Join(tmpDir, "dir-out")}); code != exitRuntime {
		t.Fatalf("unsafe filename download --dir exit=%d, want %d", code, exitRuntime)
	}

	// 9) Upload & submit local file, reject symlinks and --assignment=0, emit reusable file-ID hint on submit failure.
	hwFile := filepath.Join(tmpDir, "hw.txt")
	if err := os.WriteFile(hwFile, []byte("my homework"), 0o600); err != nil {
		t.Fatalf("write hw.txt: %v", err)
	}
	a, _, _ = makeApp(strings.NewReader(""))
	if code := a.run(context.Background(), []string{"upload", "--course", "10", "--assignment=0", hwFile}); code != exitUsage {
		t.Fatalf("upload --assignment=0 exit=%d, want %d", code, exitUsage)
	}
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

	// 10) Interactive stdin login honors context cancel, validates state on success, rejects mismatched state.
	prBlockLogin, pwBlockLogin := io.Pipe()
	t.Cleanup(func() { _ = pwBlockLogin.Close(); _ = prBlockLogin.Close() })
	cancelCtx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(40*time.Millisecond, cancel)
	a, _, _ = makeApp(prBlockLogin)
	if code := a.run(cancelCtx, []string{"login", "--domain", "canvas.example.edu"}); code != exitRuntime {
		t.Fatalf("canceled interactive login exit=%d, want %d", code, exitRuntime)
	}

	pr, pw := io.Pipe()
	var stderrBuf, stdoutBuf bytes.Buffer
	interStore := filepath.Join(tmpDir, "interactive-creds.json")
	interApp := &app{
		stdin:  pr,
		stdout: &stdoutBuf,
		stderr: &stderrBuf,
		getenv: func(string) string { return "" },
		newOAuth: func() *canvasauth.OAuthClient {
			return &canvasauth.OAuthClient{HTTPClient: muxClient, SSOURL: ssoSrv.URL}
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
	interApp.stderr = &callbackCaptureWriter{
		buf: &stderrBuf,
		onURL: func(rawAuthURL string) {
			u, err := url.Parse(rawAuthURL)
			if err != nil {
				_ = pw.CloseWithError(err)
				return
			}
			cb := "https://sso.canvaslms.com/canvas/login?code=inter-code&state=" + url.QueryEscape(u.Query().Get("state")) + "\n"
			_, _ = io.WriteString(pw, cb)
			_ = pw.Close()
		},
	}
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
