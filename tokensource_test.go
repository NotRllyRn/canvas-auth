package canvasauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestTokenSourceSingleFlightAndCrossProcessRecheck(t *testing.T) {
	if !fileStoreSupported {
		t.Skip("FileStore unsupported on this platform")
	}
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
			UserID:       7,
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

	const callers = 20
	results := make([]AuthSnapshot, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tok, err := ts.Snapshot(context.Background())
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
	for i, snap := range results {
		if snap != results[0] || snap.BaseURL != srv.URL || snap.ClientID != "cid" || snap.UserID != 7 || snap.GrantID == "" || snap.AccessToken != "fresh-tok-1" {
			t.Fatalf("caller %d got an inconsistent refreshed snapshot", i)
		}
	}

	tok, err := ts.RefreshSnapshotAfter401(context.Background(), "stale-tok")
	if err != nil || tok != results[0] {
		t.Fatalf("cached snapshot changed: %v", err)
	}
	if got := refreshCalls.Load(); got != 1 {
		t.Fatalf("expected still 1 refresh call, got %d", got)
	}

	ts2, err := NewTokenSource(TokenSourceConfig{
		Store: NewFileStore(path),
		OAuth: &OAuthClient{HTTPClient: srv.Client(), Now: func() time.Time { return now }},
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewTokenSource 2: %v", err)
	}
	tok2, err := ts2.RefreshSnapshotAfter401(context.Background(), "stale-tok")
	if err != nil || tok2 != results[0] {
		t.Fatalf("snapshot changed across sources: %v", err)
	}
	if got := refreshCalls.Load(); got != 1 {
		t.Fatalf("ts2 should have reused disk token without refresh, got %d calls", got)
	}

	saved, err := store.Load(context.Background())
	if err != nil || saved.Token.RefreshToken != "rot-ref-1" {
		t.Fatalf("expected rot-ref-1 persisted, got %+v (err=%v)", saved, err)
	}
}

func TestTokenSourceColdReadOnlyAndClearStore(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 18, 6, 0, 0, 0, time.UTC)
	roStore := &readOnlyTestStore{
		sess: Session{
			BaseURL:  "https://canvas.example.edu",
			ClientID: "cid",
			Token:    Token{AccessToken: "ro-valid-tok"}, // zero expiry -> valid until 401
		},
	}
	ts, err := NewTokenSource(TokenSourceConfig{
		Store: roStore,
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewTokenSource: %v", err)
	}

	// Cold Snapshot() must NOT require Store.Update when stored session is valid.
	tok, err := ts.Snapshot(context.Background())
	if err != nil || tok.AccessToken != "ro-valid-tok" {
		t.Fatalf("cold read-only Snapshot: got %q, err=%v", tok.AccessToken, err)
	}

	// Clearing the store must immediately stop returning old credentials.
	roStore.sess = Session{}
	if _, err := ts.Snapshot(context.Background()); !errors.Is(err, ErrNotLoggedIn) {
		t.Fatalf("expected ErrNotLoggedIn after store clear, got %v", err)
	}
}

func TestTokenSourcePersistenceFailureRetainsRotation(t *testing.T) {
	t.Parallel()

	var refreshCalls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := refreshCalls.Add(1)
		_ = r.ParseForm()
		if n == 1 && r.Form.Get("refresh_token") == "old-ref" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "new-acc",
				"refresh_token": "new-ref-only-valid-one",
				"expires_in":    3600,
			})
			return
		}
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 18, 6, 0, 0, 0, time.UTC)
	flaky := &failOnceCommitStore{
		sess: Session{
			BaseURL:      srv.URL,
			ClientID:     "cid",
			ClientSecret: "csec",
			Token:        Token{AccessToken: "expired", RefreshToken: "old-ref", Expiry: now.Add(-time.Minute)},
		},
		failNextCommit: true,
	}
	ts, err := NewTokenSource(TokenSourceConfig{
		Store: flaky,
		OAuth: &OAuthClient{HTTPClient: srv.Client(), Now: func() time.Time { return now }},
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewTokenSource: %v", err)
	}

	// First call refreshes over network but fails on store commit -> returns error AND retains rotation.
	if _, err := ts.Snapshot(context.Background()); err == nil {
		t.Fatal("expected persistence error on first commit")
	}

	// Second call commits the retained rotation WITHOUT re-calling the OAuth server with old-ref.
	tok, err := ts.Snapshot(context.Background())
	if err != nil || tok.AccessToken != "new-acc" {
		t.Fatalf("expected new-acc after retry commit, got %q (err=%v)", tok.AccessToken, err)
	}
	if got := refreshCalls.Load(); got != 1 {
		t.Fatalf("expected 1 network refresh total, got %d", got)
	}
	saved, _ := flaky.Load(context.Background())
	if saved.Token.RefreshToken != "new-ref-only-valid-one" {
		t.Fatalf("rotated refresh token was lost: %+v", saved)
	}
}

func TestTokenSourceChainedFailedPersistRetainsDurablePredecessor(t *testing.T) {
	t.Parallel()

	var step atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		switch step.Add(1) {
		case 1:
			if r.Form.Get("refresh_token") != "ref-A" {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "acc-B",
				"refresh_token": "ref-B",
				"expires_in":    10, // expires quickly
			})
		case 2:
			if r.Form.Get("refresh_token") != "ref-B" {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "acc-C",
				"refresh_token": "ref-C",
				"expires_in":    3600,
			})
		default:
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	var nowMu sync.Mutex
	curNow := time.Date(2026, 12, 18, 6, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curNow
	}

	flaky := &failNTimesCommitStore{
		sess: Session{
			BaseURL:      srv.URL,
			ClientID:     "cid",
			ClientSecret: "csec",
			Token:        Token{AccessToken: "acc-A", RefreshToken: "ref-A", Expiry: curNow.Add(-time.Minute)},
		},
		failRemaining: 2, // both A->B and B->C fail to persist
	}
	ts, err := NewTokenSource(TokenSourceConfig{
		Store: flaky,
		OAuth: &OAuthClient{HTTPClient: srv.Client(), Now: nowFn},
		Now:   nowFn,
	})
	if err != nil {
		t.Fatalf("NewTokenSource: %v", err)
	}

	// 1) A -> B succeeds over network, fails commit. Disk still holds ref-A.
	if _, err := ts.Snapshot(context.Background()); err == nil {
		t.Fatal("expected first commit failure")
	}

	// Advance clock so B is also expired before next attempt.
	nowMu.Lock()
	curNow = curNow.Add(5 * time.Minute)
	nowMu.Unlock()

	// 2) B -> C succeeds over network, fails commit. Disk STILL holds ref-A.
	if _, err := ts.Snapshot(context.Background()); err == nil {
		t.Fatal("expected second commit failure")
	}

	// 3) Third attempt commits C against disk ref-A without making a 3rd network call.
	tok, err := ts.Snapshot(context.Background())
	if err != nil || tok.AccessToken != "acc-C" {
		t.Fatalf("expected acc-C committed, got %q (err=%v)", tok.AccessToken, err)
	}
	if step.Load() != 2 {
		t.Fatalf("expected 2 network refreshes total, got %d", step.Load())
	}
	saved, _ := flaky.Load(context.Background())
	if saved.Token.RefreshToken != "ref-C" {
		t.Fatalf("expected ref-C persisted, got %+v", saved)
	}
}

func TestPendingRotationDoesNotClobberNewerAccessTokenWhenRefreshUnchanged(t *testing.T) {
	if !fileStoreSupported {
		t.Skip("FileStore unsupported on this platform")
	}
	t.Parallel()

	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		// Canvas keeps refresh_token unchanged (omits it) while rotating access_token.
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "acc-v" + string(rune('0'+n)),
			"expires_in":   3600,
		})
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 18, 6, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "shared.json")
	realStore := NewFileStore(path)
	if err := realStore.Update(context.Background(), func(s *Session) error {
		*s = Session{
			BaseURL:      srv.URL,
			ClientID:     "cid",
			ClientSecret: "csec",
			Token:        Token{AccessToken: "acc-expired", RefreshToken: "stable-ref", Expiry: now.Add(-time.Minute)},
		}
		return nil
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	// Source 1 fails to persist after refreshing acc-v1.
	flaky1 := &failOnceWrapStore{inner: realStore, failNext: true}
	ts1, _ := NewTokenSource(TokenSourceConfig{
		Store: flaky1,
		OAuth: &OAuthClient{HTTPClient: srv.Client(), Now: func() time.Time { return now }},
		Now:   func() time.Time { return now },
	})
	if _, err := ts1.Snapshot(context.Background()); err == nil {
		t.Fatal("expected ts1 first persist failure")
	}

	// Source 2 refreshes and successfully commits acc-v2 to the shared FileStore (same refresh_token).
	ts2, _ := NewTokenSource(TokenSourceConfig{
		Store: NewFileStore(path),
		OAuth: &OAuthClient{HTTPClient: srv.Client(), Now: func() time.Time { return now }},
		Now:   func() time.Time { return now },
	})
	tok2, err := ts2.Snapshot(context.Background())
	if err != nil || tok2.AccessToken != "acc-v2" {
		t.Fatalf("ts2 got %q (err=%v), want acc-v2", tok2.AccessToken, err)
	}

	// Source 1 retries: must adopt newer acc-v2 from disk, NOT clobber it with older pending acc-v1!
	tok1, err := ts1.Snapshot(context.Background())
	if err != nil || tok1.AccessToken != "acc-v2" {
		t.Fatalf("ts1 clobbered newer token: got %q (err=%v), want acc-v2", tok1.AccessToken, err)
	}
	onDisk, err := realStore.Load(context.Background())
	if err != nil || onDisk.Token.AccessToken != "acc-v2" {
		t.Fatalf("disk token was clobbered: got %q (err=%v), want acc-v2", onDisk.Token.AccessToken, err)
	}
}

func TestSameOriginRejectsUnicodeKelvinSpoofAndNilURLClosesBody(t *testing.T) {
	t.Parallel()

	// U+212A Kelvin sign folds to 'k' under Unicode strings.ToLower but is a distinct IDNA host.
	uASCII, _ := parseAbsoluteURL("https://k.example.edu", false)
	uKelvin, _ := url.Parse("https://\u212a.example.edu/api/v1/users/self")
	if sameOriginURL(uASCII, uKelvin) {
		t.Fatal("sameOriginURL must reject non-ASCII Unicode lookalike hostnames")
	}

	store := NewMemoryStore(Session{
		BaseURL: "https://k.example.edu",
		Token:   Token{AccessToken: "tok"},
	})
	ts, _ := NewTokenSource(TokenSourceConfig{Store: store})
	tr := ts.Transport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		t.Fatal("should not reach base transport")
		return nil, nil
	}))
	body := &trackCloseBody{Reader: strings.NewReader("x")}
	if _, err := tr.RoundTrip(&http.Request{Method: http.MethodPost, Body: body}); err == nil {
		t.Fatal("expected error for nil URL")
	}
	if !body.closed {
		t.Fatal("expected nil-URL RoundTrip to close request body")
	}
}

func TestRefreshSnapshotAfter401JoiningFlightNeverReturnsRejectedToken(t *testing.T) {
	t.Parallel()

	var refreshCalls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refreshCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "rotated-after-401",
			"expires_in":   3600,
		})
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 18, 6, 0, 0, 0, time.UTC)
	enteredUpdate := make(chan struct{})
	releaseUpdate := make(chan struct{})
	store := &hookStore{
		inner: NewMemoryStore(Session{
			BaseURL:      srv.URL,
			ClientID:     "cid",
			ClientSecret: "csec",
			Token:        Token{AccessToken: "rejected-tok", RefreshToken: "ref", Expiry: now.Add(time.Hour)},
		}),
		onFirstUpdate: func() {
			close(enteredUpdate)
			<-releaseUpdate
		},
	}

	ts, err := NewTokenSource(TokenSourceConfig{
		Store: store,
		OAuth: &OAuthClient{HTTPClient: srv.Client(), Now: func() time.Time { return now }},
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewTokenSource: %v", err)
	}

	// Start a normal flight that will observe the still-unexpired rejected-tok.
	normalDone := make(chan AuthSnapshot, 1)
	go func() {
		snap, _ := ts.refreshSingleFlight(context.Background(), "", "")
		normalDone <- snap
	}()
	<-enteredUpdate

	// Concurrent RefreshSnapshotAfter401 joins that flight while it is running.
	res401 := make(chan string, 1)
	err401 := make(chan error, 1)
	go func() {
		tok, err := ts.RefreshSnapshotAfter401(context.Background(), "rejected-tok")
		res401 <- tok.AccessToken
		err401 <- err
	}()
	time.Sleep(15 * time.Millisecond)
	close(releaseUpdate)

	<-normalDone
	if err := <-err401; err != nil {
		t.Fatalf("RefreshSnapshotAfter401 error: %v", err)
	}
	if got := <-res401; got != "rotated-after-401" {
		t.Fatalf("RefreshSnapshotAfter401 returned %q, want rotated-after-401", got)
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("expected 1 refresh call, got %d", refreshCalls.Load())
	}
}

func TestTokenSourceCallerCancellationDoesNotAbortPeers(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})
	release := make(chan struct{})
	var closeOnce sync.Once
	releaseFn := func() { closeOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseFn)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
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
		_, err := ts.Snapshot(ctx1)
		err1Ch <- err
	}()

	<-started

	tok2Ch := make(chan string, 1)
	err2Ch := make(chan error, 1)
	go func() {
		tok, err := ts.Snapshot(context.Background())
		tok2Ch <- tok.AccessToken
		err2Ch <- err
	}()

	cancel1()
	if err := <-err1Ch; err != context.Canceled {
		t.Fatalf("expected caller 1 context.Canceled, got %v", err)
	}

	releaseFn()
	if err := <-err2Ch; err != nil {
		t.Fatalf("peer caller failed: %v", err)
	}
	if tok := <-tok2Ch; tok != "tok-after-cancel" {
		t.Fatalf("peer got %q, want tok-after-cancel", tok)
	}
}

func TestAuthTransportOriginIsolationAndSafety(t *testing.T) {
	t.Parallel()

	var canvasGotAuth string
	canvasSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		canvasGotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer canvasSrv.Close()

	var extGotAuth, extGotCookie string
	extSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		extGotAuth = r.Header.Get("Authorization")
		extGotCookie = r.Header.Get("Cookie")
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
	transport := ts.Transport(muxBase)

	// Same-origin with nil Header must NOT panic and must attach Bearer.
	reqNilHdr, _ := http.NewRequest(http.MethodGet, canvasSrv.URL+"/api/v1/users/self", nil)
	reqNilHdr.Header = nil
	resp, err := transport.RoundTrip(reqNilHdr)
	if err != nil {
		t.Fatalf("canvas RoundTrip nil header: %v", err)
	}
	_ = resp.Body.Close()
	if canvasGotAuth != "Bearer secret-bearer" {
		t.Fatalf("canvas got Authorization=%q", canvasGotAuth)
	}

	// Conflicting Host header on same-origin request must be rejected and close Body.
	body := &trackCloseBody{Reader: strings.NewReader("payload")}
	reqConflict, _ := http.NewRequest(http.MethodPost, canvasSrv.URL+"/api/v1/x", body)
	reqConflict.Host = "evil.example.com"
	if _, err := transport.RoundTrip(reqConflict); err == nil {
		t.Fatal("expected error for conflicting Host header")
	}
	if !body.closed {
		t.Fatal("expected RoundTrip to close request body on early error")
	}

	// Cross-origin must strip noncanonical Authorization AND Cookie headers.
	reqExt, _ := http.NewRequest(http.MethodGet, extSrv.URL+"/signed-file.pdf", nil)
	reqExt.Header = http.Header{
		"authorization": {"Bearer leaked"},
		"cookie":        {"_normandy_session=leaked"},
	}
	resp, err = transport.RoundTrip(reqExt)
	if err != nil {
		t.Fatalf("ext RoundTrip: %v", err)
	}
	_ = resp.Body.Close()
	if extGotAuth != "" || extGotCookie != "" {
		t.Fatalf("external origin leaked auth=%q cookie=%q", extGotAuth, extGotCookie)
	}

	// Tenant swap in store cannot send Tenant B's token to Tenant A.
	canvasGotAuth = ""
	_ = store.Update(context.Background(), func(s *Session) error {
		s.BaseURL = extSrv.URL
		s.Token.AccessToken = "tenant-B-secret"
		return nil
	})
	reqToA, _ := http.NewRequest(http.MethodGet, canvasSrv.URL+"/api/v1/users/self", nil)
	resp, err = transport.RoundTrip(reqToA)
	if err != nil {
		t.Fatalf("tenant swap RoundTrip: %v", err)
	}
	_ = resp.Body.Close()
	if canvasGotAuth != "" {
		t.Fatalf("tenant B token leaked to tenant A: %q", canvasGotAuth)
	}
}

type readOnlyTestStore struct {
	sess Session
}

func (r *readOnlyTestStore) Load(context.Context) (Session, error) {
	if r.sess.Empty() {
		return Session{}, ErrNotLoggedIn
	}
	return r.sess, nil
}

func (r *readOnlyTestStore) Update(context.Context, func(*Session) error) error {
	return errors.New("read-only filesystem")
}

type failOnceCommitStore struct {
	mu             sync.Mutex
	sess           Session
	failNextCommit bool
}

func (f *failOnceCommitStore) Load(context.Context) (Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sess.Empty() {
		return Session{}, ErrNotLoggedIn
	}
	return f.sess, nil
}

func (f *failOnceCommitStore) Update(_ context.Context, fn func(*Session) error) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	draft := f.sess
	if err := fn(&draft); err != nil {
		return err
	}
	if f.failNextCommit {
		f.failNextCommit = false
		return errors.New("disk full")
	}
	f.sess = draft
	return nil
}

type hookStore struct {
	inner         Store
	once          sync.Once
	onFirstUpdate func()
}

func (h *hookStore) Load(ctx context.Context) (Session, error) { return h.inner.Load(ctx) }
func (h *hookStore) Update(ctx context.Context, fn func(*Session) error) error {
	h.once.Do(func() {
		if h.onFirstUpdate != nil {
			h.onFirstUpdate()
		}
	})
	return h.inner.Update(ctx, fn)
}

type failNTimesCommitStore struct {
	mu            sync.Mutex
	sess          Session
	failRemaining int
}

func (f *failNTimesCommitStore) Load(context.Context) (Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sess.Empty() {
		return Session{}, ErrNotLoggedIn
	}
	return f.sess, nil
}

func (f *failNTimesCommitStore) Update(_ context.Context, fn func(*Session) error) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	draft := f.sess
	if err := fn(&draft); err != nil {
		return err
	}
	if f.failRemaining > 0 {
		f.failRemaining--
		return errors.New("disk full")
	}
	f.sess = draft
	return nil
}

type failOnceWrapStore struct {
	inner    Store
	mu       sync.Mutex
	failNext bool
}

func (f *failOnceWrapStore) Load(ctx context.Context) (Session, error) { return f.inner.Load(ctx) }
func (f *failOnceWrapStore) Update(ctx context.Context, fn func(*Session) error) error {
	f.mu.Lock()
	shouldFail := f.failNext
	if shouldFail {
		f.failNext = false
	}
	f.mu.Unlock()
	if shouldFail {
		sess, err := f.inner.Load(ctx)
		if err != nil && !errors.Is(err, ErrNotLoggedIn) {
			return err
		}
		if err := fn(&sess); err != nil {
			return err
		}
		return errors.New("simulated disk write failure")
	}
	return f.inner.Update(ctx, fn)
}

type trackCloseBody struct {
	io.Reader
	closed bool
}

func (b *trackCloseBody) Close() error {
	b.closed = true
	return nil
}
