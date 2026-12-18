package canvasauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"
)

const (
	defaultExpirySkew     = 60 * time.Second
	defaultRefreshTimeout = 30 * time.Second
)

// TokenSource provides valid Canvas bearer tokens bound to a single tenant origin.
type TokenSource interface {
	BaseURL(ctx context.Context) (string, error)
	Token(ctx context.Context) (string, error)
	RefreshAfter401(ctx context.Context, rejectedToken string) (string, error)
}

// TokenSourceConfig configures NewTokenSource.
type TokenSourceConfig struct {
	Store          Store
	OAuth          *OAuthClient
	Skew           time.Duration
	RefreshTimeout time.Duration
	Now            func() time.Time
}

type refreshFlight struct {
	done  chan struct{}
	token string
	err   error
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
	cached Session
	has    bool
	flight *refreshFlight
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

// BaseURL returns the normalized Canvas origin for the stored session.
func (ts *RefreshingTokenSource) BaseURL(ctx context.Context) (string, error) {
	ts.mu.Lock()
	if ts.has && ts.cached.BaseURL != "" {
		u := ts.cached.BaseURL
		ts.mu.Unlock()
		return u, nil
	}
	ts.mu.Unlock()

	sess, err := ts.store.Load(ctx)
	if err != nil {
		return "", err
	}
	norm, err := normalizeOrigin(sess.BaseURL, ts.oauth.allowInsecureHTTP())
	if err != nil {
		return "", err
	}
	sess.BaseURL = norm

	ts.mu.Lock()
	if !ts.has {
		ts.cached = sess
		ts.has = true
	}
	ts.mu.Unlock()
	return norm, nil
}

// Token returns a valid access token, refreshing once if missing or within expiry skew.
func (ts *RefreshingTokenSource) Token(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	now := ts.now()

	ts.mu.Lock()
	if ts.has && ts.cached.Token.Valid(now, ts.skew) {
		tok := ts.cached.Token.AccessToken
		ts.mu.Unlock()
		return tok, nil
	}
	ts.mu.Unlock()

	return ts.refreshSingleFlight(ctx, "")
}

// RefreshAfter401 handles an HTTP 401 for rejectedToken. If another goroutine or process
// has already rotated the token past rejectedToken, the newer token is returned without
// making another network refresh call.
func (ts *RefreshingTokenSource) RefreshAfter401(ctx context.Context, rejectedToken string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	now := ts.now()

	ts.mu.Lock()
	if ts.has && ts.cached.Token.AccessToken != "" &&
		ts.cached.Token.AccessToken != rejectedToken &&
		ts.cached.Token.Valid(now, ts.skew) {
		tok := ts.cached.Token.AccessToken
		ts.mu.Unlock()
		return tok, nil
	}
	ts.mu.Unlock()

	return ts.refreshSingleFlight(ctx, rejectedToken)
}

func (ts *RefreshingTokenSource) refreshSingleFlight(ctx context.Context, rejectedToken string) (string, error) {
	ts.mu.Lock()
	if ts.flight != nil {
		fl := ts.flight
		ts.mu.Unlock()
		return waitForFlight(ctx, fl)
	}

	// Re-check cache after acquiring mutex in case another flight just finished.
	now := ts.now()
	if ts.has && ts.cached.Token.Valid(now, ts.skew) &&
		(rejectedToken == "" || ts.cached.Token.AccessToken != rejectedToken) {
		tok := ts.cached.Token.AccessToken
		ts.mu.Unlock()
		return tok, nil
	}

	fl := &refreshFlight{done: make(chan struct{})}
	ts.flight = fl
	ts.mu.Unlock()

	// Decouple network refresh from the first caller's cancellation so sibling waiters
	// aren't aborted if one caller times out, while still bounding total refresh duration.
	go func() {
		refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ts.refreshTimeout)
		defer cancel()

		tok, err := ts.refreshUnderStoreLock(refreshCtx, rejectedToken)

		ts.mu.Lock()
		fl.token = tok
		fl.err = err
		ts.flight = nil
		close(fl.done)
		ts.mu.Unlock()
	}()

	return waitForFlight(ctx, fl)
}

func waitForFlight(ctx context.Context, fl *refreshFlight) (string, error) {
	select {
	case <-fl.done:
		return fl.token, fl.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (ts *RefreshingTokenSource) refreshUnderStoreLock(ctx context.Context, rejectedToken string) (string, error) {
	var finalSession Session
	var networkRefreshed bool

	err := ts.store.Update(ctx, func(s *Session) error {
		if s.Empty() {
			return ErrNotLoggedIn
		}
		norm, err := normalizeOrigin(s.BaseURL, ts.oauth.allowInsecureHTTP())
		if err != nil {
			return err
		}
		s.BaseURL = norm

		// Another process or goroutine may already have refreshed on disk.
		if s.Token.Valid(ts.now(), ts.skew) &&
			(rejectedToken == "" || s.Token.AccessToken != rejectedToken) {
			finalSession = *s
			return nil
		}

		refreshed, err := ts.oauth.Refresh(ctx, *s)
		if err != nil {
			return err
		}
		*s = refreshed
		finalSession = refreshed
		networkRefreshed = true
		return nil
	})
	if err != nil {
		if networkRefreshed {
			return "", fmt.Errorf("canvasauth: token refreshed but failed to persist: %w", err)
		}
		return "", err
	}

	ts.mu.Lock()
	ts.cached = finalSession
	ts.has = true
	ts.mu.Unlock()
	return finalSession.Token.AccessToken, nil
}

// Transport returns an http.RoundTripper that attaches Authorization: Bearer <token>
// ONLY to requests targeting the exact Canvas BaseURL origin. Requests to any other
// origin (e.g., redirected S3/CDN downloads) never receive Canvas credentials.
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
	source TokenSource
	base   http.RoundTripper
}

func (t *authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	baseURLStr, err := t.source.BaseURL(req.Context())
	if err != nil {
		return nil, err
	}
	baseU, err := parseAbsoluteURL(baseURLStr, true)
	if err != nil {
		return nil, err
	}

	clone := req.Clone(req.Context())
	if !sameOriginURL(clone.URL, baseU) {
		clone.Header.Del("Authorization")
		return t.base.RoundTrip(clone)
	}

	tok, err := t.source.Token(req.Context())
	if err != nil {
		return nil, err
	}
	clone.Header.Set("Authorization", "Bearer "+tok)
	return t.base.RoundTrip(clone)
}
