package canvasauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	defaultExpirySkew     = 60 * time.Second
	defaultRefreshTimeout = 30 * time.Second
)

// AuthSnapshot pairs a normalized Canvas origin and account identity with the bearer token
// issued for that exact session.
type AuthSnapshot struct {
	BaseURL     string
	ClientID    string
	UserID      int64
	GrantID     string // non-secret continuity key stable across refresh-token rotation
	AccessToken string
}

// String redacts the bearer token.
func (s AuthSnapshot) String() string {
	return fmt.Sprintf("AuthSnapshot{base_url=%q, client_id=%q, user_id=%d, access_token=%s}",
		s.BaseURL, s.ClientID, s.UserID, redactPresence(s.AccessToken))
}

func sessionGrantID(s Session) string {
	if s.GrantID != "" {
		return s.GrantID
	}
	if s.Token.RefreshToken != "" {
		sum := sha256.Sum256([]byte(s.BaseURL + "\x00" + s.ClientID + "\x00" + s.Token.RefreshToken))
		return "grant:" + hex.EncodeToString(sum[:12])
	}
	if s.UserID > 0 {
		return fmt.Sprintf("user:%d", s.UserID)
	}
	return ""
}

// GoString redacts the bearer token for %#v formatting.
func (s AuthSnapshot) GoString() string { return s.String() }

// TokenSource provides valid Canvas bearer tokens bound to a single tenant origin.
type TokenSource interface {
	BaseURL(ctx context.Context) (string, error)
	Token(ctx context.Context) (string, error)
	RefreshAfter401(ctx context.Context, rejectedToken string) (string, error)
}

// SnapshotTokenSource atomically pairs a normalized Canvas origin with the bearer token
// issued for that origin. *RefreshingTokenSource implements both TokenSource and SnapshotTokenSource.
type SnapshotTokenSource interface {
	Snapshot(ctx context.Context) (AuthSnapshot, error)
	RefreshSnapshotAfter401(ctx context.Context, rejectedToken string) (AuthSnapshot, error)
}

// TokenSourceConfig configures NewTokenSource.
type TokenSourceConfig struct {
	Store          Store
	OAuth          *OAuthClient
	Skew           time.Duration
	RefreshTimeout time.Duration
	Now            func() time.Time
}

var errOriginMismatch = errors.New("canvasauth: session origin does not match client BaseURL")

type refreshFlight struct {
	baseURL string
	done    chan struct{}
	snap    AuthSnapshot
	err     error
}

// RefreshingTokenSource coordinates in-process single-flight and cross-process store-locked
// OAuth2 token refresh so concurrent callers never race and double-rotate Canvas tokens.
type RefreshingTokenSource struct {
	store          Store
	oauth          *OAuthClient
	skew           time.Duration
	refreshTimeout time.Duration
	now            func() time.Time

	mu     sync.Mutex
	flight *refreshFlight
	stats  RefreshStats
	// pending holds a rotated session whose network refresh succeeded but whose store write failed,
	// so the rotated token is retained and persisted on the next guarded retry ONLY if the store
	// still holds the exact pre-rotation (RefreshToken, AccessToken) pair.
	pending            *Session
	pendingPrevRefresh string
	pendingPrevAccess  string
}

// RefreshStats records successful OAuth exchanges since the source was created.
// A refresh may succeed even when the subsequent store write fails.
type RefreshStats struct {
	Refreshed           bool
	RefreshTokenRotated bool
}

// RefreshStats returns a concurrency-safe snapshot. It excludes other processes.
func (ts *RefreshingTokenSource) RefreshStats() RefreshStats {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.stats
}

// NewTokenSource creates a single-flight RefreshingTokenSource backed by cfg.Store.
func NewTokenSource(cfg TokenSourceConfig) (*RefreshingTokenSource, error) {
	if cfg.Store == nil {
		return nil, errors.New("canvasauth: TokenSourceConfig.Store is required")
	}
	oauth := cfg.OAuth
	if oauth == nil {
		oauth = &OAuthClient{}
	}
	skew := cfg.Skew
	if skew <= 0 {
		skew = defaultExpirySkew
	}
	timeout := cfg.RefreshTimeout
	if timeout <= 0 {
		timeout = defaultRefreshTimeout
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &RefreshingTokenSource{
		store:          cfg.Store,
		oauth:          oauth,
		skew:           skew,
		refreshTimeout: timeout,
		now:            nowFn,
	}, nil
}

// String redacts internal credentials and pending rotations.
func (ts *RefreshingTokenSource) String() string { return "RefreshingTokenSource{<redacted>}" }

// GoString redacts internal credentials and pending rotations for %#v formatting.
func (ts *RefreshingTokenSource) GoString() string { return ts.String() }

// BaseURL returns the normalized Canvas origin for the current stored session.
func (ts *RefreshingTokenSource) BaseURL(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	sess, err := ts.store.Load(ctx)
	if err != nil {
		return "", err
	}
	return normalizeOrigin(sess.BaseURL, ts.oauth.allowInsecureHTTP())
}

// Token returns a valid access token, reading current store state first (read-only when valid)
// and refreshing once under lock only when missing, expiring, or a prior rotation awaits persistence.
func (ts *RefreshingTokenSource) Token(ctx context.Context) (string, error) {
	snap, err := ts.Snapshot(ctx)
	if err != nil {
		return "", err
	}
	return snap.AccessToken, nil
}

// Snapshot atomically returns the normalized Canvas origin and valid bearer token from one session state.
func (ts *RefreshingTokenSource) Snapshot(ctx context.Context) (AuthSnapshot, error) {
	return ts.snapshot(ctx, "")
}

// The pin belongs to the caller, not the shared token source.
func (ts *RefreshingTokenSource) snapshot(ctx context.Context, pin string) (AuthSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return AuthSnapshot{}, err
	}

	ts.mu.Lock()
	hasPending := ts.pending != nil
	ts.mu.Unlock()

	if !hasPending {
		sess, err := ts.store.Load(ctx)
		if err != nil {
			return AuthSnapshot{}, err
		}
		norm, err := normalizeOrigin(sess.BaseURL, ts.oauth.allowInsecureHTTP())
		if err != nil {
			return AuthSnapshot{}, err
		}
		if pin != "" && norm != pin {
			return AuthSnapshot{}, errOriginMismatch
		}
		if sess.Token.Valid(ts.now(), ts.skew) {
			sess.BaseURL = norm
			return AuthSnapshot{
				BaseURL:     norm,
				ClientID:    sess.ClientID,
				UserID:      sess.UserID,
				GrantID:     sessionGrantID(sess),
				AccessToken: sess.Token.AccessToken,
			}, nil
		}
	}

	return ts.refreshSingleFlight(ctx, "", pin)
}

// RefreshAfter401 handles an HTTP 401 for rejectedToken.
func (ts *RefreshingTokenSource) RefreshAfter401(ctx context.Context, rejectedToken string) (string, error) {
	snap, err := ts.RefreshSnapshotAfter401(ctx, rejectedToken)
	if err != nil {
		return "", err
	}
	return snap.AccessToken, nil
}

// RefreshSnapshotAfter401 handles an HTTP 401 for rejectedToken and atomically returns the
// refreshed token together with the exact Canvas origin it belongs to.
func (ts *RefreshingTokenSource) RefreshSnapshotAfter401(ctx context.Context, rejectedToken string) (AuthSnapshot, error) {
	return ts.refreshAfter401(ctx, rejectedToken, "")
}

func (ts *RefreshingTokenSource) refreshAfter401(ctx context.Context, rejectedToken, pin string) (AuthSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return AuthSnapshot{}, err
	}
	snap, err := ts.refreshSingleFlight(ctx, rejectedToken, pin)
	if err != nil {
		return AuthSnapshot{}, err
	}
	// If we joined a concurrent normal Token() flight that reused the still-unexpired
	// rejectedToken, force one fresh rotation so we never hand back the rejected token.
	if rejectedToken != "" && snap.AccessToken == rejectedToken {
		snap, err = ts.refreshSingleFlight(ctx, rejectedToken, pin)
		if err != nil {
			return AuthSnapshot{}, err
		}
	}
	return snap, nil
}

func (ts *RefreshingTokenSource) refreshSingleFlight(ctx context.Context, rejectedToken, pin string) (AuthSnapshot, error) {
	ts.mu.Lock()
	for ts.flight != nil {
		fl := ts.flight
		ts.mu.Unlock()
		snap, err := waitForFlight(ctx, fl)
		if !errors.Is(err, errOriginMismatch) || fl.baseURL == pin {
			return snap, err
		}
		// A different caller's pin stopped the exchange. Recheck under
		// our own pin without starting parallel refreshes.
		ts.mu.Lock()
	}

	fl := &refreshFlight{done: make(chan struct{}), baseURL: pin}
	ts.flight = fl
	ts.mu.Unlock()

	// Decouple network refresh from the first caller's cancellation so sibling waiters
	// aren't aborted if one caller times out, while still bounding total refresh duration.
	go func() {
		refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ts.refreshTimeout)
		defer cancel()

		snap, err := ts.refreshUnderStoreLock(refreshCtx, rejectedToken, pin)

		ts.mu.Lock()
		fl.snap = snap
		fl.err = err
		ts.flight = nil
		close(fl.done)
		ts.mu.Unlock()
	}()

	return waitForFlight(ctx, fl)
}

func waitForFlight(ctx context.Context, fl *refreshFlight) (AuthSnapshot, error) {
	select {
	case <-fl.done:
		return fl.snap, fl.err
	case <-ctx.Done():
		return AuthSnapshot{}, ctx.Err()
	}
}

func (ts *RefreshingTokenSource) refreshUnderStoreLock(ctx context.Context, rejectedToken, pin string) (AuthSnapshot, error) {
	ts.mu.Lock()
	var pendingCopy *Session
	var pendingPrevRefresh, pendingPrevAccess string
	if ts.pending != nil {
		cp := *ts.pending
		pendingCopy = &cp
		pendingPrevRefresh = ts.pendingPrevRefresh
		pendingPrevAccess = ts.pendingPrevAccess
	}
	ts.mu.Unlock()

	var finalSnap AuthSnapshot
	var rotated *Session
	var rotatedPrevRefresh, rotatedPrevAccess string
	var clearPending bool

	err := ts.store.Update(ctx, func(s *Session) error {
		if s.Empty() {
			return ErrNotLoggedIn
		}
		norm, err := normalizeOrigin(s.BaseURL, ts.oauth.allowInsecureHTTP())
		if err != nil {
			return err
		}
		// A concurrent login can replace the store between Load and Update.
		if pin != "" && norm != pin {
			return errOriginMismatch
		}
		s.BaseURL = norm

		// Remember durable on-disk tokens BEFORE applying any unpersisted pending rotation
		// so chained failed writes still match the durable disk state and never clobber a newer write.
		durableRefresh := s.Token.RefreshToken
		durableAccess := s.Token.AccessToken

		if pendingCopy != nil {
			if s.BaseURL == pendingCopy.BaseURL &&
				s.ClientID == pendingCopy.ClientID &&
				s.Token.RefreshToken == pendingPrevRefresh &&
				s.Token.AccessToken == pendingPrevAccess {
				*s = *pendingCopy
				clearPending = true
			} else {
				// Store was replaced or committed a newer access/refresh token elsewhere; discard stale pending.
				clearPending = true
			}
		}

		// Another process or goroutine (or committed pending rotation) may already have
		// produced a valid token different from rejectedToken.
		if s.Token.Valid(ts.now(), ts.skew) &&
			(rejectedToken == "" || s.Token.AccessToken != rejectedToken) {
			finalSnap = AuthSnapshot{
				BaseURL:     s.BaseURL,
				ClientID:    s.ClientID,
				UserID:      s.UserID,
				GrantID:     sessionGrantID(*s),
				AccessToken: s.Token.AccessToken,
			}
			return nil
		}

		refreshed, err := ts.oauth.Refresh(ctx, *s)
		if err != nil {
			return err
		}
		ts.mu.Lock()
		ts.stats.Refreshed = true
		if refreshed.Token.RefreshToken != s.Token.RefreshToken {
			ts.stats.RefreshTokenRotated = true
		}
		ts.mu.Unlock()
		*s = refreshed
		cp := refreshed
		rotated = &cp
		rotatedPrevRefresh = durableRefresh
		rotatedPrevAccess = durableAccess
		finalSnap = AuthSnapshot{
			BaseURL:     refreshed.BaseURL,
			ClientID:    refreshed.ClientID,
			UserID:      refreshed.UserID,
			GrantID:     sessionGrantID(refreshed),
			AccessToken: refreshed.Token.AccessToken,
		}
		return nil
	})
	if err != nil {
		if rotated != nil {
			ts.mu.Lock()
			ts.pending = rotated
			ts.pendingPrevRefresh = rotatedPrevRefresh
			ts.pendingPrevAccess = rotatedPrevAccess
			ts.mu.Unlock()
			return AuthSnapshot{}, fmt.Errorf("canvasauth: token refreshed but failed to persist: %w", err)
		}
		return AuthSnapshot{}, err
	}

	if clearPending || rotated != nil {
		ts.mu.Lock()
		ts.pending = nil
		ts.pendingPrevRefresh = ""
		ts.pendingPrevAccess = ""
		ts.mu.Unlock()
	}
	return finalSnap, nil
}

// Transport returns an http.RoundTripper that attaches Authorization: Bearer <token>
// ONLY to requests targeting the exact Canvas BaseURL origin from the same session snapshot.
// Requests to any other origin have Authorization and Cookie headers stripped case-insensitively.
func (ts *RefreshingTokenSource) Transport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &authTransport{
		source: ts,
		base:   base,
	}
}

type authTransport struct {
	source *RefreshingTokenSource
	base   http.RoundTripper
}

func (t *authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		closeReqBody(req)
		return nil, errors.New("canvasauth: nil request or URL")
	}

	// Atomically obtain (origin, accessToken) from one session snapshot so tenant replacement
	// can never attach tenant B's bearer token to a request targeting tenant A.
	snap, err := t.source.Snapshot(req.Context())
	if err != nil {
		closeReqBody(req)
		return nil, err
	}
	baseU, err := parseAbsoluteURL(snap.BaseURL, t.source.oauth.allowInsecureHTTP())
	if err != nil {
		closeReqBody(req)
		return nil, err
	}

	clone := req.Clone(req.Context())
	if clone.Header == nil {
		clone.Header = make(http.Header)
	}

	if !sameOriginURL(clone.URL, baseU) {
		stripHeaderCaseInsensitive(clone.Header, "Authorization", "Cookie")
		return t.base.RoundTrip(clone)
	}

	// Reject non-ASCII or conflicting Host header authority before attaching credentials.
	if clone.Host != "" && (!isASCIIHost(clone.Host) || normalizeHostPort(asciiLower(clone.URL.Scheme), clone.Host) != normalizeHostPort(asciiLower(clone.URL.Scheme), clone.URL.Host)) {
		closeReqBody(req)
		return nil, errors.New("canvasauth: request Host header conflicts with URL authority")
	}

	stripHeaderCaseInsensitive(clone.Header, "Authorization")
	clone.Header.Set("Authorization", "Bearer "+snap.AccessToken)
	return t.base.RoundTrip(clone)
}

func stripHeaderCaseInsensitive(h http.Header, names ...string) {
	for k := range h {
		for _, target := range names {
			if strings.EqualFold(k, target) {
				delete(h, k)
				break
			}
		}
	}
}

func closeReqBody(req *http.Request) {
	if req != nil && req.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(req.Body, 0))
		_ = req.Body.Close()
	}
}
