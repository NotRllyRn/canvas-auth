package canvasauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newTestClientForServer(t *testing.T, srv *httptest.Server, sess Session) *Client {
	t.Helper()
	now := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	if sess.BaseURL == "" {
		sess.BaseURL = srv.URL
	}
	if sess.ClientID == "" {
		sess.ClientID = "cid"
	}
	if sess.Token.AccessToken == "" {
		sess.Token.AccessToken = "tok-1"
	}
	if sess.Token.RefreshToken == "" {
		sess.Token.RefreshToken = "ref-1"
	}
	if sess.Token.Expiry.IsZero() {
		sess.Token.Expiry = now.Add(time.Hour)
	}
	ts, err := NewTokenSource(TokenSourceConfig{
		Store: NewMemoryStore(sess),
		OAuth: &OAuthClient{HTTPClient: srv.Client(), Now: func() time.Time { return now }},
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewTokenSource: %v", err)
	}
	c, err := NewClient(ClientConfig{
		TokenSource: ts,
		HTTPClient:  srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

func TestClientWhilePrefixFixedErrorsAndTypedReads(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-1" {
			http.Error(w, `{"errors":[{"message":"unauthorized"}]}`, http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/users/self":
			_, _ = w.Write([]byte("\xEF\xBB\xBFwhile(1);{\"id\":7,\"name\":\"Ada\"}"))
		case "/api/v1/courses/101/assignments/202/submissions/self":
			_, _ = w.Write([]byte(`{"id":9,"assignment_id":202,"workflow_state":"submitted"}`))
		case "/api/v1/bad-reqid":
			w.Header().Set("X-Request-Context-Id", "bad\nid SECRET_REQID")
			http.Error(w, `{"message":"ECHOED_SECRET_BODY"}`, http.StatusNotFound)
		default:
			w.Header().Set("X-Request-Context-Id", "req-404")
			http.Error(w, `while(1);{"errors":[{"message":"ECHOED_SECRET_BODY"}]}`, http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := newTestClientForServer(t, srv, Session{})

	var u struct {
		ID   int64
		Name string
	}
	err := client.GetJSON(context.Background(), "/api/v1/users/self", nil, &u)
	if err != nil {
		t.Fatalf("users/self: %v", err)
	}
	if u.ID != 7 || u.Name != "Ada" {
		t.Fatalf("unexpected user: %+v", u)
	}

	// Typed-nil *json.RawMessage destination must return an error, NOT panic.
	var typedNilRaw *json.RawMessage
	if err := client.GetJSON(context.Background(), "/api/v1/users/self", nil, typedNilRaw); err == nil {
		t.Fatal("expected error for typed-nil *json.RawMessage")
	}

	var sub Submission
	err = client.GetJSON(context.Background(), "/api/v1/courses/101/assignments/202/submissions/self", nil, &sub)
	if err != nil || sub.ID != 9 {
		t.Fatalf("submissions/self: %+v, %v", sub, err)
	}

	// Validate individual user IDs and page slugs before inserting them into a path.
	for _, bad := range []string{"", "..", ".", "%2e%2e", "a/b", "a%2fb", `a\b`, "a%5Cb", "%xx"} {
		if _, err := EscapePathSegment(bad); err == nil {
			t.Fatalf("accepted unsafe path segment %q", bad)
		}
	}

	if slug, err := EscapePathSegment(" Week 1?# "); err != nil || slug != "Week%201%3F%23" {
		t.Fatalf("unexpected escaped slug %q, err=%v", slug, err)
	}

	// APIError uses fixed status text (never echoes response body, query params, or untrusted request_id in Error()).
	var dummy map[string]any
	err = client.GetJSON(context.Background(), "/api/v1/missing", url.Values{"secret": {"dont-leak"}}, &dummy)
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *APIError, got %v", err)
	}
	if apiErr.Status != 404 || apiErr.RequestID != "req-404" || apiErr.Message != "Not Found" {
		t.Fatalf("unexpected APIError: %+v", apiErr)
	}
	if strings.Contains(apiErr.Error(), "ECHOED_SECRET_BODY") || strings.Contains(apiErr.Error(), "dont-leak") || strings.Contains(apiErr.Error(), "req-404") {
		t.Fatalf("APIError.Error() leaked body, query, or untrusted request_id: %v", apiErr)
	}

	// Invalid request ID header is discarded.
	err = client.GetJSON(context.Background(), "/api/v1/bad-reqid", nil, &dummy)
	if !errors.As(err, &apiErr) || apiErr.RequestID != "" || strings.Contains(apiErr.Error(), "SECRET_REQID") {
		t.Fatalf("invalid request ID was not rejected: %+v", apiErr)
	}
}

func TestRequestErrorsOmitPrivatePath(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	c := newTestClientForServer(t, srv, Session{})
	const path = "/api/v1/private-marker%0A"
	for _, closed := range []bool{false, true} {
		if closed {
			srv.Close()
		}
		err := c.GetJSON(t.Context(), path, nil, nil)
		if err == nil || strings.Contains(err.Error(), "private-marker") || strings.Contains(fmt.Sprintf("%#v", err), "private-marker") {
			t.Errorf("expected sanitized request failure, closed=%t", closed)
		}
	}
}

func TestClientRetry401OnlyOnBodylessGETAndRejectsTenantSwap(t *testing.T) {
	t.Parallel()

	var getAttempts, postAttempts, refreshCalls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login/oauth2/token" {
			refreshCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "tok-fresh",
				"expires_in":   3600,
			})
			return
		}
		if r.URL.Path == "/api/v1/users/self" {
			getAttempts.Add(1)
			if r.Header.Get("Authorization") != "Bearer tok-fresh" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="canvas-lms"`)
				http.Error(w, `{"message":"invalid token"}`, http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"id":1,"name":"Refreshed"}`))
			return
		}
		if r.URL.Path == "/api/v1/courses/1/submit" {
			postAttempts.Add(1)
			w.Header().Set("WWW-Authenticate", `Bearer realm="canvas-lms"`)
			http.Error(w, `{"message":"invalid token"}`, http.StatusUnauthorized)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	// POST 401 must NOT retry or replay.
	clientPost := newTestClientForServer(t, srv, Session{Token: Token{AccessToken: "tok-stale", RefreshToken: "ref"}})
	if err := clientPost.Do(context.Background(), http.MethodPost, "/api/v1/courses/1/submit", nil, map[string]string{"a": "b"}, nil); err == nil {
		t.Fatal("expected 401 error on POST")
	}
	if postAttempts.Load() != 1 || refreshCalls.Load() != 0 {
		t.Fatalf("POST must not retry on 401: attempts=%d refreshes=%d", postAttempts.Load(), refreshCalls.Load())
	}

	// Bodyless GET 401 retries ONCE after refreshing token.
	clientGet := newTestClientForServer(t, srv, Session{Token: Token{AccessToken: "tok-stale", RefreshToken: "ref"}})
	var u struct{ Name string }
	err := clientGet.GetJSON(context.Background(), "/api/v1/users/self", nil, &u)
	if err != nil || u.Name != "Refreshed" {
		t.Fatalf("GET 401 retry failed: %+v, %v", u, err)
	}
	if getAttempts.Load() != 2 || refreshCalls.Load() != 1 {
		t.Fatalf("expected 2 GET attempts and 1 refresh, got %d / %d", getAttempts.Load(), refreshCalls.Load())
	}

	// If RefreshSnapshotAfter401 returns Tenant B's origin+token, retry MUST abort before sending B's token to A!
	var tenantAHits atomic.Int32
	tenantASrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tenantAHits.Add(1)
		if r.Header.Get("Authorization") == "Bearer tenant-B-token" {
			t.Errorf("leaked tenant B token to tenant A!")
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="canvas-lms"`)
		http.Error(w, `{}`, http.StatusUnauthorized)
	}))
	defer tenantASrv.Close()

	swappingSource := &swapOriginOnRefreshSource{
		initial: AuthSnapshot{BaseURL: tenantASrv.URL, AccessToken: "tenant-A-stale"},
		after:   AuthSnapshot{BaseURL: "https://tenant-b.example.edu", AccessToken: "tenant-B-token"},
	}
	swapClient, err := NewClient(ClientConfig{
		TokenSource: swappingSource,
		HTTPClient:  tenantASrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := swapClient.GetJSON(context.Background(), "/api/v1/users/self", nil, &u); err == nil {
		t.Fatal("expected error when refresh snapshot origin swapped to tenant B")
	}
	if tenantAHits.Load() != 1 {
		t.Fatalf("expected exactly 1 hit to tenant A (no retry with tenant B token), got %d", tenantAHits.Load())
	}
}

func TestClientRejectsLoginRedirectAndUnsafePaths(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://sso.example.edu/login/saml?secret=xyz", http.StatusFound)
	}))
	defer srv.Close()

	client := newTestClientForServer(t, srv, Session{})
	err := client.GetJSON(context.Background(), "/api/v1/users/self", nil, nil)
	if !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("expected ErrReauthRequired on login redirect, got %v", err)
	}
	if strings.Contains(err.Error(), "secret=xyz") {
		t.Fatalf("redirect error leaked Location query: %v", err)
	}

	for _, badPath := range []string{"//evil.example/api/v1/users/self", "/api/v1/../admin", "/api/v1/%2e%2e/admin"} {
		if err := client.GetJSON(context.Background(), badPath, nil, nil); err == nil {
			t.Fatalf("expected rejection for unsafe path %q", badPath)
		}
	}
}

func TestPaginationGuardsNilRequestCanonicalCyclesLimitsAndRFC8288(t *testing.T) {
	t.Parallel()

	var attackerHits atomic.Int32
	attacker := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attackerHits.Add(1)
		_, _ = w.Write([]byte(`[]`))
	}))
	defer attacker.Close()

	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/courses":
			page := r.URL.Query().Get("bookmark")
			switch page {
			case "":
				// Comma inside bookmark query parameter + anchored next (must ignore) + duplicate rel (first wins).
				link := strings.Join([]string{
					fmt.Sprintf("<%s/api/v1/wrong>; anchor=\"#other\"; rel=\"next\"", srv.URL),
					fmt.Sprintf("<%s/api/v1/wrong2>; rel=\"first\"; rel=\"next\"", srv.URL),
					fmt.Sprintf("<%s/api/v1/courses?bookmark=a,b&per_page=2>; rel=\"next\"", srv.URL),
				}, ", ")
				w.Header().Set("Link", link)
				_, _ = w.Write([]byte(`while(1);[{"id":1,"name":"CS 101"},{"id":2,"name":"CS 102"}]`))
			case "a,b":
				_, _ = w.Write([]byte(`[{"id":3,"name":"CS 103"}]`))
			default:
				http.NotFound(w, r)
			}
		case "/api/v1/ssrf":
			w.Header().Set("Link", fmt.Sprintf("<%s/api/v1/steal>; rel=\"next\"", attacker.URL))
			_, _ = w.Write([]byte(`[{"id":1}]`))
		case "/api/v1/traversal":
			w.Header().Set("Link", fmt.Sprintf("<%s/api/v1/%%2e%%2e/admin>; rel=\"next\"", srv.URL))
			_, _ = w.Write([]byte(`[{"id":1}]`))
		case "/api/v1/raw-dot-traversal":
			// Raw dot segment that ResolveReference would normalize under /api/v1/other must still be rejected.
			w.Header().Set("Link", `</api/v1/sub/../other>; rel="next"`)
			_, _ = w.Write([]byte(`[{"id":1}]`))
		case "/api/v1/padded":
			// Leading whitespace + while(1); must count toward MaxTotalBytes before stripping.
			w.Header().Set("Link", fmt.Sprintf("<%s/api/v1/padded?p=2>; rel=\"next\"", srv.URL))
			_, _ = w.Write([]byte(strings.Repeat(" ", 40) + "while(1);[{\"id\":1}]"))
		case "/api/v1/badtime":
			_, _ = w.Write([]byte(`{"id":1,"start_at":"SECRET_RAW_TIME_VALUE"}`))
		case "/api/v1/reordered-cycle":
			// Points back to same page with reordered query params.
			w.Header().Set("Link", fmt.Sprintf("<%s/api/v1/reordered-cycle?per_page=100&a=1&b=2>; rel=\"next\"", srv.URL))
			_, _ = w.Write([]byte(`[{"id":1}]`))
		case "/api/v1/big":
			n := r.URL.Query().Get("p")
			if n == "" {
				w.Header().Set("Link", fmt.Sprintf("<%s/api/v1/big?p=2&per_page=100>; rel=\"next\"", srv.URL))
			}
			_, _ = w.Write([]byte(`[{"id":1,"name":"A"},{"id":2,"name":"B"}]`))
		}
	}))
	defer srv.Close()

	// Wrap transport so Response.Request is intentionally nil (valid custom RoundTripper behavior).
	nilReqClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			resp, err := srv.Client().Transport.RoundTrip(req)
			if err == nil {
				resp.Request = nil
			}
			return resp, err
		}),
	}
	now := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	ts, _ := NewTokenSource(TokenSourceConfig{
		Store: NewMemoryStore(Session{BaseURL: srv.URL, ClientID: "cid", Token: Token{AccessToken: "tok-1", Expiry: now.Add(time.Hour)}}),
		Now:   func() time.Time { return now },
	})
	client, err := NewClient(ClientConfig{
		TokenSource:      ts,
		HTTPClient:       nilReqClient,
		MaxPaginateItems: 3,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	type Course struct {
		ID      int64
		StartAt *time.Time `json:"start_at"`
	}
	courses, err := Paginate[Course](context.Background(), client, "/api/v1/courses", nil)
	if err != nil {
		t.Fatalf("Paginate: %v", err)
	}
	if len(courses) != 3 || courses[2].ID != 3 {
		t.Fatalf("unexpected courses: %+v", courses)
	}

	if _, err := Paginate[Course](context.Background(), client, "/api/v1/ssrf", nil); err == nil {
		t.Fatal("expected cross-origin Link rejection")
	}
	if attackerHits.Load() != 0 {
		t.Fatalf("attacker received %d hits", attackerHits.Load())
	}

	if _, err := Paginate[Course](context.Background(), client, "/api/v1/traversal", nil); err == nil {
		t.Fatal("expected encoded dot-segment traversal Link rejection")
	}

	if _, err := Paginate[Course](context.Background(), client, "/api/v1/raw-dot-traversal", nil); err == nil {
		t.Fatal("expected raw dot-segment Link rejection before ResolveReference")
	}

	// Malformed timestamp decode error must NOT leak raw response values.
	var badCourse Course
	if err := client.GetJSON(context.Background(), "/api/v1/badtime", nil, &badCourse); err == nil || strings.Contains(err.Error(), "SECRET_RAW_TIME_VALUE") {
		t.Fatalf("malformed JSON decode leaked value or succeeded: %v", err)
	}

	// Cumulative MaxTotalBytes counts raw body bytes BEFORE prefix/whitespace stripping.
	tightClient, _ := NewClient(ClientConfig{
		TokenSource:   ts,
		HTTPClient:    nilReqClient,
		MaxTotalBytes: 80,
	})
	if _, err := Paginate[Course](context.Background(), tightClient, "/api/v1/padded", nil); err == nil {
		t.Fatal("expected MaxTotalBytes exhaustion on whitespace-padded pages")
	}

	if _, err := Paginate[Course](context.Background(), client, "/api/v1/reordered-cycle", url.Values{"b": {"2"}, "a": {"1"}}); err == nil {
		t.Fatal("expected reordered query cycle detection")
	}

	// MaxPaginateItems = 3 must fail on 2 pages * 2 items = 4 items.
	if _, err := Paginate[Course](context.Background(), client, "/api/v1/big", nil); err == nil {
		t.Fatal("expected MaxPaginateItems limit error")
	}
}

func TestGraphQLSuccessHTTP400EnvelopeAndJoinedPartialDecode(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/graphql" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		var req graphqlRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("X-Request-Context-Id", "gql-req-1")
		switch {
		case strings.Contains(req.Query, "http400"):
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":[{"message":"ECHOED_SECRET_VAR","path":["course"]}]}`))
		case strings.Contains(req.Query, "badpartial"):
			_, _ = w.Write([]byte(`{"data":{"course":{"name":12345}},"errors":[{"message":"partial fail"}]}`))
		case strings.Contains(req.Query, "partial"):
			_, _ = w.Write([]byte(`while(1);{"data":{"course":{"name":"CS 146"}},"errors":[{"message":"SECRET_GQL_MSG","path":["course","secret"]}]}`))
		default:
			_, _ = w.Write([]byte(`{"data":{"course":{"name":"CS 146"}}}`))
		}
	}))
	defer srv.Close()

	client := newTestClientForServer(t, srv, Session{})

	var out struct {
		Course struct {
			Name string `json:"name"`
		} `json:"course"`
	}
	if err := client.GraphQL(context.Background(), `query { course { name } }`, nil, &out); err != nil {
		t.Fatalf("GraphQL: %v", err)
	}
	if out.Course.Name != "CS 146" {
		t.Fatalf("unexpected GraphQL data: %+v", out)
	}

	// HTTP 200 with GraphQL errors returns *GraphQLError with fixed non-echoing Error() string and populated partial data.
	out.Course.Name = ""
	err := client.GraphQL(context.Background(), `query partial { course { name } }`, nil, &out)
	var gqlErr *GraphQLError
	if !errors.As(err, &gqlErr) {
		t.Fatalf("expected *GraphQLError, got %v", err)
	}
	if strings.Contains(err.Error(), "SECRET_GQL_MSG") || strings.Contains(fmt.Sprintf("%#v", gqlErr), "SECRET_GQL_MSG") {
		t.Fatalf("GraphQLError.Error() echoed raw message: %v", err)
	}
	if gqlErr.RequestID != "gql-req-1" || out.Course.Name != "CS 146" || len(gqlErr.Errors) != 1 || gqlErr.Errors[0].Message != "SECRET_GQL_MSG" {
		t.Fatalf("unexpected partial error result: err=%+v out=%+v", gqlErr, out)
	}

	// HTTP 400 with GraphQL error envelope returns *GraphQLError (not *APIError) and doesn't leak secret in Error().
	err = client.GraphQL(context.Background(), `query http400 { course { name } }`, nil, &out)
	gqlErr = nil
	if !errors.As(err, &gqlErr) || gqlErr.StatusCode != 400 {
		t.Fatalf("expected *GraphQLError(400), got %v", err)
	}
	if strings.Contains(err.Error(), "ECHOED_SECRET_VAR") {
		t.Fatalf("GraphQLError.Error() leaked raw message: %v", err)
	}

	// Incompatible partial data decode error is joined with *GraphQLError.
	err = client.GraphQL(context.Background(), `query badpartial { course { name } }`, nil, &out)
	gqlErr = nil
	if !errors.As(err, &gqlErr) || !strings.Contains(err.Error(), "failed to decode graphql data") {
		t.Fatalf("expected joined GraphQLError + decode error, got %v", err)
	}
}

type swapOriginOnRefreshSource struct {
	initial AuthSnapshot
	after   AuthSnapshot
}

func (s *swapOriginOnRefreshSource) Snapshot(context.Context) (AuthSnapshot, error) {
	return s.initial, nil
}
func (s *swapOriginOnRefreshSource) RefreshSnapshotAfter401(context.Context, string) (AuthSnapshot, error) {
	return s.after, nil
}

func TestCanvas401WithoutChallengeDoesNotRefresh(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		path string
		call func(*testing.T, *Client, string, string) error
	}{
		{"REST GET", "/api/v1/users/self", func(t *testing.T, client *Client, _, path string) error {
			return client.GetJSON(t.Context(), path, nil, nil)
		}},
		{"Canvas download", "/files/1/download", func(t *testing.T, client *Client, origin, path string) error {
			_, err := client.DownloadURL(t.Context(), origin+path, io.Discard)
			return err
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var requests, refreshes atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/login/oauth2/token":
					refreshes.Add(1)
					_, _ = io.WriteString(w, `{"access_token":"new-token","expires_in":3600}`)
				case tt.path:
					requests.Add(1)
					http.Error(w, `{"errors":[{"message":"Insufficient scopes"}]}`, http.StatusUnauthorized)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			client := newTestClientForServer(t, srv, Session{UserID: 7})
			err := tt.call(t, client, srv.URL, tt.path)
			var apiErr *APIError
			if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnauthorized {
				t.Errorf("want *APIError with HTTP 401, got %T: %v", err, err)
			}
			if got := requests.Load(); got != 1 {
				t.Errorf("made %d resource requests, want 1", got)
			}
			if got := refreshes.Load(); got != 0 {
				t.Errorf("made %d token refreshes, want 0", got)
			}
		})
	}
}

func TestBearerChallenge(t *testing.T) {
	for _, tc := range []struct {
		header string
		want   bool
	}{
		{`Bearer realm="canvas-lms"`, true},
		{`Basic realm="one, two", bEaReR error="invalid_token"`, true},
		{`Basic realm="one, Bearer two"`, false},
		{`Bearer realm="one, two", error = "insufficient_scope"`, false},
		{`Bearer error="insufficient_scope"`, false},
		{`Bearer realm="unfinished`, false},
		{`Bearer error="invalid_token", Bearer error="insufficient_scope"`, false},
		{`Bearer error="insufficient_scope", Bearer error="invalid_token"`, false},
	} {
		h := make(http.Header)
		h.Set("WWW-Authenticate", tc.header)
		if bearerChallenge(h) != tc.want {
			t.Errorf("unexpected challenge result for %s", tc.header)
		}
	}
}
