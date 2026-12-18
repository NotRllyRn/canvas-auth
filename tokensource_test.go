package canvasauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestTokenSourceSingleFlightAndCrossProcessRecheck(t *testing.T) {
	t.Parallel()

	var refreshCalls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/login/oauth2/token" {
			http.NotFound(w, r)
			return
		}
		n := refreshCalls.Add(1)
		time.Sleep(40 * time.Millisecond)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "fresh-tok-" + string(rune('0'+n)),
			"refresh_token": "rot-ref-" + string(rune('0'+n)),
			"expires_in":    3600,
		})
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 18, 6, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "creds.json")
	store := NewFileStore(path)
	if err := store.Update(context.Background(), func(s *Session) error {
		*s = Session{
			BaseURL:      srv.URL,
			ClientID:     "cid",
			ClientSecret: "csec",
			Token: Token{
				AccessToken:  "stale-tok",
				RefreshToken: "orig-ref",
				Expiry:       now.Add(10 * time.Second), // inside 60s skew -> needs refresh
			},
		}
		return nil
	}); err != nil {
		t.Fatalf("seed store: %v", err)
	}

	ts, err := NewTokenSource(TokenSourceConfig{
		Store: store,
		OAuth: &OAuthClient{
			HTTPClient: srv.Client(),
			Now:        func() time.Time { return now },
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewTokenSource: %v", err)
	}

	// 20 concurrent Token() callers must trigger exactly ONE refresh.
	const callers = 20
	results := make([]string, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tok, err := ts.Token(context.Background())
			if err != nil {
				t.Errorf("caller %d: %v", idx, err)
				return
			}
			results[idx] = tok
		}(i)
	}
	wg.Wait()

	if got := refreshCalls.Load(); got != 1 {
		t.Fatalf("expected 1 refresh call, got %d", got)
	}
	for i, tok := range results {
		if tok != "fresh-tok-1" {
			t.Fatalf("caller %d got %q, want fresh-tok-1", i, tok)
		}
	}

	// RefreshAfter401 with an already-superseded token ("stale-tok") must NOT refresh again.
	tok, err := ts.RefreshAfter401(context.Background(), "stale-tok")
	if err != nil || tok != "fresh-tok-1" {
		t.Fatalf("expected cached fresh-tok-1, got %q (err=%v)", tok, err)
	}
	if got := refreshCalls.Load(); got != 1 {
		t.Fatalf("expected still 1 refresh call, got %d", got)
	}

	// A second process with a separate TokenSource seeing disk already refreshed must make 0 network calls.
	ts2, err := NewTokenSource(TokenSourceConfig{
		Store: NewFileStore(path),
		OAuth: &OAuthClient{HTTPClient: srv.Client(), Now: func() time.Time { return now }},
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewTokenSource 2: %v", err)
	}
	tok2, err := ts2.RefreshAfter401(context.Background(), "stale-tok")
	if err != nil || tok2 != "fresh-tok-1" {
		t.Fatalf("ts2 got %q (err=%v), want fresh-tok-1", tok2, err)
	}
	if got := refreshCalls.Load(); got != 1 {
		t.Fatalf("ts2 should have reused disk token without refresh, got %d calls", got)
	}

	// Verify rotated refresh_token was persisted to disk.
	saved, err := store.Load(context.Background())
	if err != nil || saved.Token.RefreshToken != "rot-ref-1" {
		t.Fatalf("expected rot-ref-1 persisted, got %+v (err=%v)", saved, err)
	}
}

func TestTokenSourceCallerCancellationDoesNotAbortPeers(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok-after-cancel",
			"expires_in":   3600,
		})
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 18, 6, 0, 0, 0, time.UTC)
	store := NewMemoryStore(Session{
		BaseURL:      srv.URL,
		ClientID:     "cid",
		ClientSecret: "csec",
		Token:        Token{AccessToken: "old", RefreshToken: "ref", Expiry: now.Add(-time.Minute)},
	})
	ts, err := NewTokenSource(TokenSourceConfig{
		Store: store,
		OAuth: &OAuthClient{HTTPClient: srv.Client(), Now: func() time.Time { return now }},
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewTokenSource: %v", err)
	}

	ctx1, cancel1 := context.WithCancel(context.Background())
	err1Ch := make(chan error, 1)
	go func() {
		_, err := ts.Token(ctx1)
		err1Ch <- err
	}()

	<-started

	tok2Ch := make(chan string, 1)
	err2Ch := make(chan error, 1)
	go func() {
		tok, err := ts.Token(context.Background())
		tok2Ch <- tok
		err2Ch <- err
	}()

	// Cancel first caller while refresh is in flight.
	cancel1()
	if err := <-err1Ch; err != context.Canceled {
		t.Fatalf("expected caller 1 context.Canceled, got %v", err)
	}

	// Release server; peer caller must still receive the refreshed token.
	close(release)
	if err := <-err2Ch; err != nil {
		t.Fatalf("peer caller failed: %v", err)
	}
	if tok := <-tok2Ch; tok != "tok-after-cancel" {
		t.Fatalf("peer got %q, want tok-after-cancel", tok)
	}
}

func TestAuthTransportOriginIsolation(t *testing.T) {
	t.Parallel()

	var canvasGotAuth string
	canvasSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		canvasGotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer canvasSrv.Close()

	var externalGotAuth string
	extSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		externalGotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer extSrv.Close()

	now := time.Date(2026, 12, 18, 6, 0, 0, 0, time.UTC)
	store := NewMemoryStore(Session{
		BaseURL:  canvasSrv.URL,
		ClientID: "cid",
		Token:    Token{AccessToken: "secret-bearer", RefreshToken: "ref", Expiry: now.Add(time.Hour)},
	})
	ts, err := NewTokenSource(TokenSourceConfig{
		Store: store,
		OAuth: &OAuthClient{HTTPClient: canvasSrv.Client(), Now: func() time.Time { return now }},
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewTokenSource: %v", err)
	}

	muxBase := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if "https://"+req.URL.Host == canvasSrv.URL {
			return canvasSrv.Client().Transport.RoundTrip(req)
		}
		return extSrv.Client().Transport.RoundTrip(req)
	})
	client := &http.Client{Transport: ts.Transport(muxBase)}

	// Canvas origin gets Bearer token.
	resp, err := client.Get(canvasSrv.URL + "/api/v1/users/self")
	if err != nil {
		t.Fatalf("canvas GET: %v", err)
	}
	_ = resp.Body.Close()
	if canvasGotAuth != "Bearer secret-bearer" {
		t.Fatalf("canvas got Authorization=%q", canvasGotAuth)
	}

	// External origin must NEVER receive Authorization, even if caller set one.
	req, _ := http.NewRequest(http.MethodGet, extSrv.URL+"/signed-file.pdf", nil)
	req.Header.Set("Authorization", "Bearer leaked")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("ext GET: %v", err)
	}
	_ = resp.Body.Close()
	if externalGotAuth != "" {
		t.Fatalf("external origin leaked Authorization=%q", externalGotAuth)
	}
}
