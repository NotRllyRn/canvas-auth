package canvasauth

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func newIdentityTestClient(t *testing.T, store *MemoryStore, srv *httptest.Server, pinned string) *Client {
	t.Helper()
	source, err := NewTokenSource(TokenSourceConfig{
		Store: store,
		OAuth: &OAuthClient{HTTPClient: srv.Client()},
	})
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(ClientConfig{TokenSource: source, HTTPClient: srv.Client(), BaseURL: pinned})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestClientIdentityBlocksWrongOriginRefresh(t *testing.T) {
	for _, during401 := range []bool{false, true} {
		name := "expired session against pinned origin"
		if during401 {
			name = "origin swapped before 401"
		}
		t.Run(name, func(t *testing.T) {
			var wrongPosts, apiHits atomic.Int32
			wrong := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/login/oauth2/token" {
					http.NotFound(w, r)
					return
				}
				wrongPosts.Add(1)
				_, _ = io.WriteString(w, `{"access_token":"rotated"}`)
			}))
			defer wrong.Close()

			ctx := context.Background()
			store := NewMemoryStore(Session{
				BaseURL: wrong.URL, ClientID: "client", ClientSecret: "secret", UserID: 1,
				Token: Token{AccessToken: "initial", RefreshToken: "refresh", Expiry: time.Unix(1, 0)},
			})
			canvas := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				apiHits.Add(1)
				if during401 {
					err := store.Update(r.Context(), func(s *Session) error {
						s.BaseURL = wrong.URL
						s.Token.Expiry = time.Unix(1, 0)
						return nil
					})
					if err != nil {
						t.Error(err)
						w.WriteHeader(http.StatusInternalServerError)
						return
					}
				}
				w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
				w.WriteHeader(http.StatusUnauthorized)
			}))
			defer canvas.Close()
			canvas.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs.AddCert(wrong.Certificate())

			pinned := canvas.URL
			var wantAPIHits int32
			if during401 {
				pinned = ""
				wantAPIHits = 1
				if err := store.Update(ctx, func(s *Session) error {
					s.BaseURL = canvas.URL
					s.Token.Expiry = time.Time{}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			client := newIdentityTestClient(t, store, canvas, pinned)
			if err := client.GetJSON(ctx, "/api/v1/users/self", nil, nil); err == nil {
				t.Error("request accepted a session from another origin")
			}
			if got := apiHits.Load(); got != wantAPIHits {
				t.Errorf("Canvas API requests = %d, want %d", got, wantAPIHits)
			}
			if got := wrongPosts.Load(); got != 0 {
				t.Errorf("OAuth POSTs to wrong origin = %d, want 0", got)
			}
		})
	}
}

func TestGetJSONRejectsAccountChangeBeforeRetry(t *testing.T) {
	var hits atomic.Int32
	store := NewMemoryStore(Session{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if err := store.Update(r.Context(), func(s *Session) error {
			s.UserID, s.Token.AccessToken = 2, "replacement"
			return nil
		}); err != nil {
			t.Error(err)
		}
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	ctx := context.Background()
	if err := store.Update(ctx, func(s *Session) error {
		*s = Session{BaseURL: srv.URL, ClientID: "client", UserID: 1, Token: Token{AccessToken: "initial", RefreshToken: "refresh"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	client := newIdentityTestClient(t, store, srv, srv.URL)
	if err := client.GetJSON(ctx, "/api/v1/users/self", nil, nil); err == nil || hits.Load() != 1 {
		t.Fatalf("account changed before retry: err=%v, requests=%d, want an error after one request", err, hits.Load())
	}
}

func TestClientIdentityAcrossPages(t *testing.T) {
	for _, tc := range []struct {
		name      string
		users     []int64
		newGrant  bool
		wantPages int
		wantErr   bool
	}{
		{name: "reject changed grant with omitted ID", users: []int64{0}, newGrant: true, wantPages: 1, wantErr: true},
		{name: "reject user switch", users: []int64{2}, wantPages: 1, wantErr: true},
		{name: "allow same user access token rotation", users: []int64{1}, wantPages: 2},
		{name: "reject user switch after omitted ID", users: []int64{0, 2}, wantPages: 2, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			canvas := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				switch r.URL.Query().Get("page") {
				case "2":
					if r.Header.Get("Authorization") != "Bearer rotated" {
						t.Error("page two did not use the current access token")
					}
					if len(tc.users) == 2 {
						w.Header().Set("Link", `</api/v1/courses?page=3>; rel="next"`)
					}
				case "":
					w.Header().Set("Link", `</api/v1/courses?page=2>; rel="next"`)
				}
				_, _ = io.WriteString(w, "[]")
			}))
			defer canvas.Close()

			ctx := context.Background()
			store := NewMemoryStore(Session{
				BaseURL: canvas.URL, ClientID: "client", UserID: 1,
				Token: Token{AccessToken: "initial", RefreshToken: "refresh"},
			})
			client := newIdentityTestClient(t, store, canvas, "")
			var pages int
			var pageErr error
			for _, err := range client.Pages(ctx, "/api/v1/courses", nil) {
				pageErr = err
				if err != nil {
					break
				}
				pages++
				if pages <= len(tc.users) {
					if err := store.Update(ctx, func(s *Session) error {
						s.UserID = tc.users[pages-1]
						if tc.newGrant {
							s.GrantID = "other"
						}
						s.Token.AccessToken = "rotated"
						return nil
					}); err != nil {
						t.Fatal(err)
					}
				}
			}
			if got := int(requests.Load()); (pageErr != nil) != tc.wantErr || pages != tc.wantPages || got != tc.wantPages {
				t.Errorf("err = %v, pages = %d, requests = %d, want %d pages and requests, error = %t",
					pageErr, pages, got, tc.wantPages, tc.wantErr)
			}
		})
	}
}

func TestClientIdentityRejectsConflictingRefreshUser(t *testing.T) {
	var oauthPosts, apiHits atomic.Int32
	canvas := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/login/oauth2/token" {
			oauthPosts.Add(1)
			_, _ = io.WriteString(w, `{"access_token":"rotated","refresh_token":"next-refresh","user":{"id":2}}`)
			return
		}
		apiHits.Add(1)
		_, _ = io.WriteString(w, `{"id":2}`)
	}))
	defer canvas.Close()

	ctx := context.Background()
	initial := Session{
		BaseURL: canvas.URL, ClientID: "client", UserID: 1,
		Token: Token{AccessToken: "initial", RefreshToken: "refresh", Expiry: time.Unix(1, 0)},
	}
	store := NewMemoryStore(initial)
	client := newIdentityTestClient(t, store, canvas, "")
	if err := client.GetJSON(ctx, "/api/v1/users/self", nil, nil); err == nil {
		t.Error("request accepted a conflicting refresh user")
	}
	if got := oauthPosts.Load(); got != 1 {
		t.Errorf("OAuth POSTs = %d, want 1", got)
	}
	if got := apiHits.Load(); got != 0 {
		t.Errorf("Canvas API requests = %d, want 0", got)
	}
	got, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got != initial {
		t.Error("persisted session changed after conflicting refresh user")
	}
}

func TestDownloadKeepsUserLearnedDuringMetadataRefresh(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore(Session{
		ClientID: "client", GrantID: "grant",
		Token: Token{AccessToken: "initial", RefreshToken: "refresh"},
	})
	var metadataRetries, binaryGets atomic.Int32
	canvas := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /login/oauth2/token":
			_, _ = io.WriteString(w, `{"access_token":"rotated","user":{"id":1}}`)
		case "GET /api/v1/files/55":
			switch r.Header.Get("Authorization") {
			case "Bearer initial":
				w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
				w.WriteHeader(http.StatusUnauthorized)
			case "Bearer rotated":
				if err := store.Update(r.Context(), func(s *Session) error {
					if s.UserID != 1 || s.GrantID != "grant" {
						t.Error("metadata retry did not follow a successful refresh that learned user 1")
					}
					s.UserID = 2
					s.Token.AccessToken = "replacement"
					return nil
				}); err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				metadataRetries.Add(1)
				_, _ = io.WriteString(w, `{"id":55,"size":2}`)
			default:
				w.WriteHeader(http.StatusUnauthorized)
			}
		case "GET /files/55/download":
			binaryGets.Add(1)
			_, _ = io.WriteString(w, "ok")
		default:
			http.NotFound(w, r)
		}
	}))
	defer canvas.Close()
	if err := store.Update(ctx, func(s *Session) error {
		s.BaseURL = canvas.URL
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	client := newIdentityTestClient(t, store, canvas, "")
	_, err := client.DownloadFile(ctx, 55, io.Discard)
	if got := metadataRetries.Load(); got != 1 {
		t.Fatalf("metadata retries after refresh = %d, want 1", got)
	}
	if got := binaryGets.Load(); err == nil || got != 0 {
		t.Errorf("download err = %v, binary GETs = %d, want an error and 0 GETs", err, got)
	}
}
