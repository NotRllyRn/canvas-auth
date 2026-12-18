package canvasauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

func TestClientWhilePrefixAndTypedReads(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-1" {
			http.Error(w, `{"errors":[{"message":"unauthorized"}]}`, http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/users/self":
			// Include UTF-8 BOM + Canvas anti-XSSI prefix.
			_, _ = w.Write([]byte("\xEF\xBB\xBFwhile(1);{\"id\":7,\"name\":\"Ada\"}"))
		case "/api/v1/courses/101/pages/week%201%2Fintro", "/api/v1/courses/101/pages/week 1/intro":
			_, _ = w.Write([]byte(`{"url":"week-1","title":"Intro"}`))
		case "/api/v1/courses/101/assignments/202/submissions/self":
			_, _ = w.Write([]byte(`{"id":9,"assignment_id":202,"workflow_state":"submitted"}`))
		default:
			w.Header().Set("X-Request-Context-Id", "req-404")
			http.Error(w, `while(1);{"errors":[{"message":"resource missing"}]}`, http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := newTestClientForServer(t, srv, Session{})

	u, err := client.WhoAmI(context.Background())
	if err != nil {
		t.Fatalf("WhoAmI: %v", err)
	}
	if u.ID != 7 || u.Name != "Ada" {
		t.Fatalf("unexpected user: %+v", u)
	}

	sub, err := client.GetSubmission(context.Background(), 101, 202, "")
	if err != nil || sub.ID != 9 {
		t.Fatalf("GetSubmission: %+v, %v", sub, err)
	}

	// Verify APIError captures status, sanitized message, and request ID (no query leakage).
	var dummy map[string]any
	err = client.GetJSON(context.Background(), "/api/v1/missing", url.Values{"secret": {"dont-leak"}}, &dummy)
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *APIError, got %v", err)
	}
	if apiErr.Status != 404 || apiErr.RequestID != "req-404" || apiErr.Message != "resource missing" {
		t.Fatalf("unexpected APIError: %+v", apiErr)
	}
	if strings.Contains(apiErr.Error(), "dont-leak") {
		t.Fatalf("APIError leaked query string: %v", apiErr)
	}
}

func TestClientRetry401OnlyOnBodylessGETNotPOST(t *testing.T) {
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
				http.Error(w, `{"message":"invalid token"}`, http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"id":1,"name":"Refreshed"}`))
			return
		}
		if r.URL.Path == "/api/v1/courses/1/submit" {
			postAttempts.Add(1)
			http.Error(w, `{"message":"invalid token"}`, http.StatusUnauthorized)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	// POST 401 must NOT retry or replay!
	clientPost := newTestClientForServer(t, srv, Session{Token: Token{AccessToken: "tok-stale", RefreshToken: "ref"}})
	err := clientPost.Do(context.Background(), http.MethodPost, "/api/v1/courses/1/submit", nil, map[string]string{"a": "b"}, nil)
	if err == nil {
		t.Fatal("expected 401 error on POST")
	}
	if postAttempts.Load() != 1 || refreshCalls.Load() != 0 {
		t.Fatalf("POST must not retry on 401: attempts=%d refreshes=%d", postAttempts.Load(), refreshCalls.Load())
	}

	// Bodyless GET 401 retries ONCE after refreshing token.
	clientGet := newTestClientForServer(t, srv, Session{Token: Token{AccessToken: "tok-stale", RefreshToken: "ref"}})
	u, err := clientGet.WhoAmI(context.Background())
	if err != nil || u.Name != "Refreshed" {
		t.Fatalf("GET 401 retry failed: %+v, %v", u, err)
	}
	if getAttempts.Load() != 2 || refreshCalls.Load() != 1 {
		t.Fatalf("expected 2 GET attempts and 1 refresh, got %d / %d", getAttempts.Load(), refreshCalls.Load())
	}
}

func TestClientRejectsLoginRedirectAndCrossOriginPinnedMismatch(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://sso.example.edu/login/saml?secret=xyz", http.StatusFound)
	}))
	defer srv.Close()

	client := newTestClientForServer(t, srv, Session{})
	_, err := client.WhoAmI(context.Background())
	if !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("expected ErrReauthRequired on login redirect, got %v", err)
	}
	if strings.Contains(err.Error(), "secret=xyz") {
		t.Fatalf("redirect error leaked Location query: %v", err)
	}

	// Pinned BaseURL mismatch fails before sending request.
	now := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	ts, _ := NewTokenSource(TokenSourceConfig{
		Store: NewMemoryStore(Session{BaseURL: srv.URL, Token: Token{AccessToken: "tok", Expiry: now.Add(time.Hour)}}),
		Now:   func() time.Time { return now },
	})
	pinned, err := NewClient(ClientConfig{
		TokenSource: ts,
		BaseURL:     "https://other.example.edu",
		HTTPClient:  srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := pinned.WhoAmI(context.Background()); err == nil {
		t.Fatal("expected origin mismatch error")
	}

	// Reject non-relative paths.
	if err := client.GetJSON(context.Background(), "//evil.example/api/v1/users/self", nil, nil); err == nil {
		t.Fatal("expected scheme-relative path rejection")
	}
}

func TestPaginationCommaSafeCrossOriginAndCycleGuards(t *testing.T) {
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
				// Comma inside bookmark query parameter inside <...> must NOT break RFC 5988 parsing!
				next := fmt.Sprintf("<%s/api/v1/courses?bookmark=a,b&per_page=2>; rel=\"next\", <%s/api/v1/courses>; rel=\"first\"", srv.URL, srv.URL)
				w.Header().Set("Link", next)
				_, _ = w.Write([]byte(`while(1);[{"id":1,"name":"CS 101"},{"id":2,"name":"CS 102"}]`))
			case "a,b":
				_, _ = w.Write([]byte(`[{"id":3,"name":"CS 103"}]`))
			default:
				http.NotFound(w, r)
			}
		case "/api/v1/ssrf":
			w.Header().Set("Link", fmt.Sprintf("<%s/api/v1/steal>; rel=\"next\"", attacker.URL))
			_, _ = w.Write([]byte(`[{"id":1}]`))
		case "/api/v1/cycle":
			w.Header().Set("Link", fmt.Sprintf("<%s/api/v1/cycle?per_page=100>; rel=\"next\"", srv.URL))
			_, _ = w.Write([]byte(`[{"id":1}]`))
		}
	}))
	defer srv.Close()

	client := newTestClientForServer(t, srv, Session{})

	courses, err := client.ListCourses(context.Background(), CoursesOptions{})
	if err != nil {
		t.Fatalf("ListCourses: %v", err)
	}
	if len(courses) != 3 || courses[0].ID != 1 || courses[2].ID != 3 {
		t.Fatalf("unexpected courses: %+v", courses)
	}

	// Cross-origin Link must be rejected and attacker never contacted.
	if _, err := Paginate[Course](context.Background(), client, "/api/v1/ssrf", nil); err == nil {
		t.Fatal("expected cross-origin Link rejection")
	}
	if attackerHits.Load() != 0 {
		t.Fatalf("attacker received %d hits from pagination Link", attackerHits.Load())
	}

	// Pagination cycle detected.
	if _, err := Paginate[Course](context.Background(), client, "/api/v1/cycle", nil); err == nil {
		t.Fatal("expected pagination cycle error")
	}
}

func TestGraphQLSuccessAndPartialErrors(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/graphql" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		attempts.Add(1)
		var req graphqlRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if strings.Contains(req.Query, "partial") {
			w.Header().Set("X-Request-Context-Id", "gql-req-1")
			_, _ = w.Write([]byte(`while(1);{"data":{"course":{"name":"CS 146"}},"errors":[{"message":"field forbidden","path":["course","secret"]}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"course":{"name":"CS 146"}}}`))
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

	// HTTP 200 with GraphQL errors MUST return *GraphQLError while still decoding partial data.
	out.Course.Name = ""
	err := client.GraphQL(context.Background(), `query partial { course { name } }`, nil, &out)
	var gqlErr *GraphQLError
	if !errors.As(err, &gqlErr) {
		t.Fatalf("expected *GraphQLError, got %v", err)
	}
	if gqlErr.RequestID != "gql-req-1" || out.Course.Name != "CS 146" {
		t.Fatalf("unexpected partial error result: err=%+v out=%+v", gqlErr, out)
	}
}
