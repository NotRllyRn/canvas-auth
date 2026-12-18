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
	defaultMaxJSONRespBytes = 16 << 20 // 16 MiB cap for JSON API responses
	maxErrorMessageChars    = 256
)

// ClientConfig configures NewClient.
type ClientConfig struct {
	TokenSource       TokenSource
	BaseURL           string // optional pinned origin; when set, session origin must match
	HTTPClient        *http.Client
	UserAgent         string
	PerPage           int
	MaxPages          int
	MaxResponseBytes  int64
	AllowInsecureHTTP bool // test-only opt-in; production callers should leave false
}

// Client is an origin-bound Canvas LMS HTTP API client supporting REST, pagination, and GraphQL.
type Client struct {
	tokens           TokenSource
	pinnedBaseURL    string
	httpClient       *http.Client
	userAgent        string
	perPage          int
	maxPages         int
	maxResponseBytes int64
	allowInsecure    bool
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

	var hc *http.Client
	if cfg.HTTPClient != nil {
		cp := *cfg.HTTPClient
		cp.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
		hc = &cp
	} else {
		hc = defaultHTTPClient()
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

	return &Client{
		tokens:           cfg.TokenSource,
		pinnedBaseURL:    pinned,
		httpClient:       hc,
		userAgent:        ua,
		perPage:          perPage,
		maxPages:         maxPages,
		maxResponseBytes: maxResp,
		allowInsecure:    cfg.AllowInsecureHTTP,
	}, nil
}

// String redacts internal client fields.
func (c *Client) String() string {
	return fmt.Sprintf("Client{pinned_base_url=%q}", c.pinnedBaseURL)
}

// GoString redacts internal client fields for %#v formatting.
func (c *Client) GoString() string { return c.String() }

// acquireSnapshot atomically fetches (baseURL, accessToken) and validates against pinnedBaseURL.
func (c *Client) acquireSnapshot(ctx context.Context) (tokenSnapshot, error) {
	var snap tokenSnapshot
	if rts, ok := c.tokens.(*RefreshingTokenSource); ok {
		var err error
		snap, err = rts.snapshot(ctx)
		if err != nil {
			return tokenSnapshot{}, err
		}
	} else {
		base, err := c.tokens.BaseURL(ctx)
		if err != nil {
			return tokenSnapshot{}, err
		}
		tok, err := c.tokens.Token(ctx)
		if err != nil {
			return tokenSnapshot{}, err
		}
		snap = tokenSnapshot{baseURL: base, accessToken: tok}
	}

	norm, err := normalizeOrigin(snap.baseURL, c.allowInsecure)
	if err != nil {
		return tokenSnapshot{}, fmt.Errorf("canvasauth: invalid session base URL: %w", err)
	}
	snap.baseURL = norm
	if c.pinnedBaseURL != "" && snap.baseURL != c.pinnedBaseURL {
		return tokenSnapshot{}, errors.New("canvasauth: session origin does not match client BaseURL")
	}
	if snap.accessToken == "" {
		return tokenSnapshot{}, ErrNotLoggedIn
	}
	return snap, nil
}

// DoRaw executes an authenticated request against an origin-relative Canvas path.
// On 2xx responses, the caller owns and must close resp.Body.
// On non-2xx responses, resp.Body is closed and a sanitized *APIError or *AuthError is returned.
// Only bodyless GET/HEAD requests are retried once on HTTP 401 after token refresh.
func (c *Client) DoRaw(ctx context.Context, method, path string, query url.Values, contentType string, body io.Reader) (*http.Response, error) {
	if err := validateRelativePath(path); err != nil {
		return nil, err
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = http.MethodGet
	}

	snap, err := c.acquireSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	fullURL, cleanPath, err := buildAPIURL(snap.baseURL, path, query)
	if err != nil {
		return nil, err
	}

	canRetry401 := (method == http.MethodGet || method == http.MethodHead) && body == nil
	return c.doCanvasURL(ctx, method, fullURL, cleanPath, snap, contentType, body, canRetry401)
}

func (c *Client) doCanvasURL(
	ctx context.Context,
	method string,
	fullURL string,
	cleanPath string,
	snap tokenSnapshot,
	contentType string,
	body io.Reader,
	canRetry401 bool,
) (*http.Response, error) {
	token := snap.accessToken

	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, fullURL, body)
		if err != nil {
			return nil, fmt.Errorf("canvasauth: build request: %w", sanitizeTransportErr(err))
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", c.userAgent)
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("canvasauth: %s %s: %w", method, cleanPath, sanitizeTransportErr(err))
		}

		if resp.StatusCode == http.StatusUnauthorized && canRetry401 && attempt == 0 {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDiagnosticBodyBytes))
			_ = resp.Body.Close()

			newTok, refreshErr := c.tokens.RefreshAfter401(ctx, token)
			if refreshErr != nil {
				return nil, refreshErr
			}
			// Re-verify origin has not swapped to a different tenant during refresh.
			recheckOrigin, err := c.tokens.BaseURL(ctx)
			if err != nil {
				return nil, err
			}
			recheckNorm, err := normalizeOrigin(recheckOrigin, c.allowInsecure)
			if err != nil || recheckNorm != snap.baseURL {
				return nil, errors.New("canvasauth: session origin changed during token refresh")
			}
			token = newTok
			continue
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

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			apiErr := parseCanvasAPIError(method, cleanPath, resp)
			_ = resp.Body.Close()
			return nil, apiErr
		}

		return resp, nil
	}

	return nil, errors.New("canvasauth: exhausted request attempts")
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

	raw, err := c.readBoundedJSON(resp.Body)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return nil
	}
	if rawDst, ok := dst.(*json.RawMessage); ok {
		cp := make([]byte, len(raw))
		copy(cp, raw)
		*rawDst = cp
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("canvasauth: decode JSON response: %w", err)
	}
	return nil
}

// GetJSON executes an authenticated GET request and decodes the JSON response into dst.
func (c *Client) GetJSON(ctx context.Context, path string, query url.Values, dst any) error {
	return c.Do(ctx, http.MethodGet, path, query, nil, dst)
}

func (c *Client) readBoundedJSON(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, c.maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("canvasauth: read response body: %w", sanitizeTransportErr(err))
	}
	if int64(len(data)) > c.maxResponseBytes {
		return nil, fmt.Errorf("canvasauth: response exceeds %d byte limit", c.maxResponseBytes)
	}
	return stripCanvasJSONPrefix(data), nil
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
	return nil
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

func parseCanvasAPIError(method, cleanPath string, resp *http.Response) *APIError {
	apiErr := &APIError{
		Method:    method,
		Path:      cleanPath,
		Status:    resp.StatusCode,
		RequestID: requestIDFromHeader(resp.Header),
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDiagnosticBodyBytes))
	if err != nil || len(data) == 0 {
		return apiErr
	}
	cleaned := stripCanvasJSONPrefix(data)
	var envelope struct {
		Message string `json:"message"`
		Status  string `json:"status"`
		Errors  []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(cleaned, &envelope); err == nil {
		msg := envelope.Message
		if msg == "" && len(envelope.Errors) > 0 {
			msg = envelope.Errors[0].Message
		}
		if msg == "" {
			msg = envelope.Status
		}
		apiErr.Message = sanitizeMessage(msg)
	}
	return apiErr
}

func sanitizeMessage(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(s), maxErrorMessageChars))
	for _, r := range s {
		if b.Len() >= maxErrorMessageChars {
			break
		}
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

func cloneQuery(q url.Values) url.Values {
	out := make(url.Values, len(q))
	for k, vals := range q {
		out[k] = append([]string(nil), vals...)
	}
	return out
}

func formatInt64(v int64) string { return strconv.FormatInt(v, 10) }
