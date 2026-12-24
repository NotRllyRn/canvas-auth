package canvasauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const (
	defaultPerPage          = 100
	defaultMaxPages         = 500
	defaultMaxJSONRespBytes = 16 << 20 // 16 MiB cap per JSON API response
	defaultMaxTotalBytes    = 64 << 20 // 64 MiB cumulative cap across paginated reads
	defaultMaxPaginateItems = 50_000   // cumulative item cap for Paginate[T]
)

// ClientConfig configures NewClient.
type ClientConfig struct {
	TokenSource SnapshotTokenSource
	// BaseURL pins API requests and built-in token refreshes to one origin.
	// Custom token sources must enforce their own credential routing.
	BaseURL             string
	HTTPClient          *http.Client // used only for Canvas origin requests
	StorageHTTPClient   *http.Client // optional separate credential-free client for external storage (S3/CDN)
	UserAgent           string
	PerPage             int
	MaxPages            int
	MaxResponseBytes    int64
	MaxTotalBytes       int64
	MaxPaginateItems    int
	AllowInsecureHTTP   bool // test-only opt-in; production callers should leave false
	AllowPrivateStorage bool // test-only opt-in for loopback/private storage servers; leave false in production
}

// Client is an origin-bound Canvas LMS HTTP API client supporting REST, pagination, and GraphQL.
type Client struct {
	tokens              SnapshotTokenSource
	pinnedBaseURL       string
	httpClient          *http.Client
	storageClient       *http.Client
	userAgent           string
	perPage             int
	maxPages            int
	maxResponseBytes    int64
	maxTotalBytes       int64
	maxPaginateItems    int
	allowInsecure       bool
	allowPrivateStorage bool
}

// NewEnvClient reads credentials from CANVAS_AUTH_BUNDLE or Canvas token
// environment variables on first use. Reuse the client to share refreshes.
func NewEnvClient() (*Client, error) {
	ts, err := NewTokenSource(TokenSourceConfig{Store: NewEnvStore(nil)})
	if err != nil {
		return nil, err
	}
	return NewClient(ClientConfig{TokenSource: ts})
}

// NewClient creates a new Canvas API Client backed by cfg.TokenSource.
func NewClient(cfg ClientConfig) (*Client, error) {
	if cfg.TokenSource == nil {
		return nil, errors.New("canvasauth: ClientConfig.TokenSource is required")
	}
	var pinned string
	if strings.TrimSpace(cfg.BaseURL) != "" {
		norm, err := normalizeOrigin(cfg.BaseURL, cfg.AllowInsecureHTTP)
		if err != nil {
			return nil, fmt.Errorf("canvasauth: invalid ClientConfig.BaseURL: %w", err)
		}
		pinned = norm
	}

	ua := strings.TrimSpace(cfg.UserAgent)
	if ua == "" {
		ua = DefaultUserAgent
	}
	perPage := cfg.PerPage
	if perPage <= 0 {
		perPage = defaultPerPage
	}
	maxPages := cfg.MaxPages
	if maxPages <= 0 {
		maxPages = defaultMaxPages
	}
	maxResp := cfg.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = defaultMaxJSONRespBytes
	}
	maxTotal := cfg.MaxTotalBytes
	if maxTotal <= 0 {
		maxTotal = defaultMaxTotalBytes
	}
	maxItems := cfg.MaxPaginateItems
	if maxItems <= 0 {
		maxItems = defaultMaxPaginateItems
	}

	storageHC, err := buildStorageHTTPClient(cfg.StorageHTTPClient, cfg.AllowPrivateStorage)
	if err != nil {
		return nil, err
	}

	return &Client{
		tokens:              cfg.TokenSource,
		pinnedBaseURL:       pinned,
		httpClient:          clientWithoutRedirects(cfg.HTTPClient),
		storageClient:       storageHC,
		userAgent:           ua,
		perPage:             perPage,
		maxPages:            maxPages,
		maxResponseBytes:    maxResp,
		maxTotalBytes:       maxTotal,
		maxPaginateItems:    maxItems,
		allowInsecure:       cfg.AllowInsecureHTTP,
		allowPrivateStorage: cfg.AllowPrivateStorage,
	}, nil
}

// String redacts internal client fields.
func (c *Client) String() string {
	return fmt.Sprintf("Client{pinned_base_url=%q}", c.pinnedBaseURL)
}

// GoString redacts internal client fields for %#v formatting.
func (c *Client) GoString() string { return c.String() }

// continueSession preserves a known user across snapshots that omit the ID.
// A matching grant allows learning an ID or rotating credentials. Unchanged
// access-only credentials can span pages, but cannot prove a 401 refresh.
func (next *AuthSnapshot) continueSession(prev AuthSnapshot, allowUnchangedToken bool) bool {
	if prev.BaseURL != next.BaseURL || prev.ClientID != next.ClientID || next.UserID < 0 {
		return false
	}
	if prev.UserID != 0 && next.UserID != 0 {
		if next.GrantID == "" {
			next.GrantID = prev.GrantID
		}
		return prev.UserID == next.UserID
	}
	if prev.GrantID != "" && prev.GrantID == next.GrantID {
		if next.UserID == 0 {
			next.UserID = prev.UserID
		}
		return true
	}
	return allowUnchangedToken && prev.UserID == next.UserID && prev.GrantID == next.GrantID &&
		prev.AccessToken != "" && prev.AccessToken == next.AccessToken
}

// updateSnapshot maintains one identity per operation, including any user ID
// learned during a refresh. A zero snapshot starts a new operation.
func (c *Client) updateSnapshot(ctx context.Context, previous *AuthSnapshot) error {
	pin := c.pinnedBaseURL
	if previous.BaseURL != "" {
		pin = previous.BaseURL
	}
	var snap AuthSnapshot
	var err error
	if ts, ok := c.tokens.(*RefreshingTokenSource); ok {
		snap, err = ts.snapshot(ctx, pin)
	} else {
		snap, err = c.tokens.Snapshot(ctx)
	}
	if err != nil {
		return err
	}
	norm, err := normalizeOrigin(snap.BaseURL, c.allowInsecure)
	if err != nil {
		return fmt.Errorf("canvasauth: invalid session base URL: %w", err)
	}
	snap.BaseURL = norm
	if c.pinnedBaseURL != "" && snap.BaseURL != c.pinnedBaseURL {
		return errOriginMismatch
	}
	if snap.UserID < 0 || (previous.BaseURL != "" && !snap.continueSession(*previous, true)) {
		return errors.New("canvasauth: session origin or account changed mid-operation")
	}
	if snap.AccessToken == "" {
		return ErrNotLoggedIn
	}
	*previous = snap
	return nil
}

// DoRaw executes an authenticated request against an origin-relative Canvas path.
// On 2xx responses, the caller owns and must close resp.Body.
// On non-2xx responses, resp.Body is closed and a sanitized *APIError or *AuthError is returned.
// Only bodyless GET/HEAD requests are retried once after a 401 Bearer challenge.
func (c *Client) DoRaw(ctx context.Context, method, path string, query url.Values, contentType string, body io.Reader) (*http.Response, error) {
	if err := validateRelativePath(path); err != nil {
		return nil, err
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = http.MethodGet
	}

	var snap AuthSnapshot
	if err := c.updateSnapshot(ctx, &snap); err != nil {
		return nil, err
	}
	fullURL, cleanPath, err := buildAPIURL(snap.BaseURL, path, query)
	if err != nil {
		return nil, err
	}

	return c.doCanvasURL(ctx, method, fullURL, cleanPath, &snap, contentType, body, false)
}

func (c *Client) doCanvasURL(
	ctx context.Context,
	method string,
	fullURL string,
	cleanPath string,
	snap *AuthSnapshot,
	contentType string,
	body io.Reader,
	returnNon2xx bool,
) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, fullURL, body)
	if err != nil {
		return nil, fmt.Errorf("canvasauth: build request: %w", sanitizeTransportErr(err))
	}
	// Keep net/http's inferred length and closer but prevent transport replay
	// of a supplied body, even if net/http canonicalized it to NoBody.
	req.GetBody = nil
	if req.Body == http.NoBody {
		req.Body = emptyNonReplayableBody{}
	}
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.sendCanvas(req, snap)
	if err != nil {
		return nil, fmt.Errorf("canvasauth: %s %s: %w", method, cleanPath, err)
	}

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc := resp.Header.Get("Location")
		reqID := requestIDFromHeader(resp.Header)
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDiagnosticBodyBytes))
		_ = resp.Body.Close()
		if looksLikeLoginRedirect(loc) {
			return nil, &AuthError{
				Op:          "api",
				StatusCode:  resp.StatusCode,
				Description: "Canvas redirected to login",
				Err:         ErrReauthRequired,
			}
		}
		return nil, &APIError{
			Method:    method,
			Path:      cleanPath,
			Status:    resp.StatusCode,
			RequestID: reqID,
			Message:   "unexpected redirect response",
		}
	}

	if !returnNon2xx && (resp.StatusCode < 200 || resp.StatusCode >= 300) {
		apiErr := newFixedAPIError(method, cleanPath, resp)
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDiagnosticBodyBytes))
		_ = resp.Body.Close()
		return nil, apiErr
	}

	return resp, nil
}

// sendCanvas keeps redirect handling in the caller. Only bodyless reads are
// replayable, and only once, on a challenge from the pinned Canvas origin.
func (c *Client) sendCanvas(req *http.Request, snap *AuthSnapshot) (*http.Response, error) {
	req.Header.Set("User-Agent", c.userAgent)
	canRetry := req.Body == nil && (req.Method == http.MethodGet || req.Method == http.MethodHead)
	for {
		req.Header.Set("Authorization", "Bearer "+snap.AccessToken)
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, sanitizeTransportErr(err)
		}
		if !canRetry || resp.StatusCode != http.StatusUnauthorized || !bearerChallenge(resp.Header) {
			return resp, nil
		}
		canRetry = false
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDiagnosticBodyBytes))
		_ = resp.Body.Close()
		var next AuthSnapshot
		if ts, ok := c.tokens.(*RefreshingTokenSource); ok {
			next, err = ts.refreshAfter401(req.Context(), snap.AccessToken, snap.BaseURL)
		} else {
			next, err = c.tokens.RefreshSnapshotAfter401(req.Context(), snap.AccessToken)
		}
		if err != nil {
			return nil, err
		}
		next.BaseURL, err = normalizeOrigin(next.BaseURL, c.allowInsecure)
		if err != nil || !next.continueSession(*snap, false) {
			return nil, errors.New("canvasauth: session origin or account changed during token refresh")
		}
		if next.AccessToken == "" {
			return nil, ErrNotLoggedIn
		}
		*snap = next
		req = req.Clone(req.Context())
	}
}

// Canvas also uses 401 for permissions. Only a Bearer challenge without
// an error or with invalid_token is evidence that refreshing may help.
func bearerChallenge(header http.Header) bool {
	parts, err := splitHeader(strings.Join(header.Values("WWW-Authenticate"), ","), ',', false)
	if err != nil {
		return false
	}
	var bearer, found bool
	for _, part := range parts {
		// A challenge starts with a scheme. Later comma-separated
		// parameters (name=value) belong to the preceding scheme.
		name, value, param := strings.Cut(part, "=")
		fields := strings.Fields(name)
		if len(fields) == 0 {
			return false
		}
		if !param || len(fields) > 1 {
			bearer = strings.EqualFold(fields[0], "Bearer")
			found = found || bearer
		}
		if bearer && strings.EqualFold(fields[len(fields)-1], "error") {
			value = strings.TrimSpace(value)
			// Explicit denial wins even when multiple challenges disagree.
			if value != "invalid_token" && value != `"invalid_token"` {
				return false
			}
		}
	}
	return found
}

// Do executes an authenticated JSON or form-encoded request and optionally decodes the JSON response into dst.
// If reqBody is url.Values, it is sent as application/x-www-form-urlencoded; otherwise JSON-encoded.
func (c *Client) Do(ctx context.Context, method, path string, query url.Values, reqBody any, dst any) error {
	var bodyReader io.Reader
	var contentType string
	if reqBody != nil {
		switch v := reqBody.(type) {
		case url.Values:
			contentType = "application/x-www-form-urlencoded"
			bodyReader = strings.NewReader(v.Encode())
		default:
			encoded, err := json.Marshal(v)
			if err != nil {
				return fmt.Errorf("canvasauth: encode request JSON: %w", err)
			}
			contentType = "application/json"
			bodyReader = bytes.NewReader(encoded)
		}
	}

	resp, err := c.DoRaw(ctx, method, path, query, contentType, bodyReader)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if dst == nil || resp.StatusCode == http.StatusNoContent {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDiagnosticBodyBytes))
		return nil
	}

	raw, _, err := c.readBoundedJSON(resp.Body)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return errors.New("canvasauth: failed to decode JSON response")
	}
	return nil
}

// GetJSON executes an authenticated GET request and decodes the JSON response into dst.
func (c *Client) GetJSON(ctx context.Context, path string, query url.Values, dst any) error {
	return c.Do(ctx, http.MethodGet, path, query, nil, dst)
}

func (c *Client) readBoundedJSON(r io.Reader) ([]byte, int64, error) {
	return readBoundedJSONWithLimit(r, c.maxResponseBytes)
}

func readBoundedJSONWithLimit(r io.Reader, limit int64) ([]byte, int64, error) {
	if limit < 0 {
		return nil, 0, errors.New("canvasauth: response byte budget exhausted")
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, 0, fmt.Errorf("canvasauth: read response body: %w", sanitizeTransportErr(err))
	}
	if int64(len(data)) > limit {
		return nil, int64(len(data)), fmt.Errorf("canvasauth: response exceeds %d byte limit", limit)
	}
	return stripCanvasJSONPrefix(data), int64(len(data)), nil
}

// stripCanvasJSONPrefix removes optional UTF-8 BOM, leading ASCII whitespace, and
// Canvas's anti-XSSI "while(1);" prefix before JSON decoding.
func stripCanvasJSONPrefix(data []byte) []byte {
	b := bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	b = bytes.TrimSpace(b)
	if bytes.HasPrefix(b, []byte("while(1);")) {
		b = bytes.TrimSpace(b[len("while(1);"):])
	}
	return b
}

// EscapePathSegment validates and escapes a single raw Canvas ID or slug.
// Reject traversal and separators before escaping, including encoded forms.
func EscapePathSegment(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.Contains(raw, "/") || hasUnsafePathSegments(raw) {
		return "", errors.New("canvasauth: invalid path segment")
	}
	return url.PathEscape(raw), nil
}

func validateRelativePath(path string) error {
	if path == "" {
		return errors.New("canvasauth: path is required")
	}
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return errors.New("canvasauth: path must be origin-relative starting with a single '/'")
	}
	if strings.ContainsAny(path, "\\\r\n\t ") {
		return errors.New("canvasauth: path contains invalid characters")
	}
	u, err := url.Parse(path)
	if err != nil || u.IsAbs() || u.Host != "" || u.User != nil || u.Fragment != "" {
		return errors.New("canvasauth: path must be a relative path without host or fragment")
	}
	if hasUnsafePathSegments(u.EscapedPath()) {
		return errors.New("canvasauth: path contains unsafe traversal segments")
	}
	return nil
}

// hasUnsafePathSegments rejects raw or percent-encoded ".", "..", or embedded slash/backslash
// path segments that upstream proxies could normalize outside the intended API prefix.
func hasUnsafePathSegments(escapedPath string) bool {
	if strings.Contains(escapedPath, "\\") {
		return true
	}
	for _, seg := range strings.Split(escapedPath, "/") {
		if seg == "" {
			continue
		}
		if seg == "." || seg == ".." {
			return true
		}
		decoded, err := url.PathUnescape(seg)
		if err != nil {
			return true
		}
		if decoded == "." || decoded == ".." || strings.ContainsAny(decoded, "/\\") {
			return true
		}
	}
	return false
}

func buildAPIURL(baseURL, relPath string, extraQuery url.Values) (fullURL, cleanPath string, err error) {
	u, err := url.Parse(relPath)
	if err != nil {
		return "", "", errors.New("canvasauth: invalid relative path")
	}
	if len(extraQuery) > 0 {
		q, parseErr := url.ParseQuery(u.RawQuery)
		if parseErr != nil {
			return "", "", errors.New("canvasauth: invalid query string in path")
		}
		for k, vals := range extraQuery {
			q[k] = append([]string(nil), vals...)
		}
		u.RawQuery = q.Encode()
	}
	return baseURL + u.RequestURI(), u.Path, nil
}

func looksLikeLoginRedirect(loc string) bool {
	if loc == "" {
		return false
	}
	u, err := url.Parse(loc)
	if err != nil {
		return false
	}
	p := asciiLower(u.Path)
	h := asciiLower(u.Host)
	return strings.HasPrefix(p, "/login") ||
		strings.Contains(p, "/saml") ||
		strings.Contains(h, "okta") ||
		strings.Contains(h, "shibboleth") ||
		strings.Contains(h, "duosecurity")
}

// newFixedAPIError constructs a sanitized APIError using only fixed status text
// and a validated request ID so upstream response bodies cannot echo tokens or secrets into logs.
func newFixedAPIError(method, cleanPath string, resp *http.Response) *APIError {
	message := http.StatusText(resp.StatusCode)
	if resp.StatusCode == http.StatusUnauthorized && !bearerChallenge(resp.Header) {
		message = "Unauthorized (check permissions and scopes)"
	}
	return &APIError{
		Method:    method,
		Path:      cleanPath,
		Status:    resp.StatusCode,
		RequestID: requestIDFromHeader(resp.Header),
		Message:   message,
	}
}

func cloneQuery(q url.Values) url.Values {
	out := make(url.Values, len(q))
	for k, vals := range q {
		out[k] = append([]string(nil), vals...)
	}
	return out
}

func formatInt64(v int64) string { return strconv.FormatInt(v, 10) }
