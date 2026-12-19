package canvasauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// DefaultUserAgent mimics Canvas Android for mobile_verify discovery.
	DefaultUserAgent = "candroid/8.6.1 (289)"
	// DefaultRedirectURI is Instructure's mobile OAuth2 universal-link callback URI.
	DefaultRedirectURI = "https://sso.canvaslms.com/canvas/login"
	// DefaultSSOURL is Instructure's mobile verification discovery host.
	DefaultSSOURL = "https://sso.canvaslms.com"
	// DefaultPurpose is shown in Canvas Settings > Approved Integrations.
	DefaultPurpose = "canvas-auth"
)

// Token holds OAuth2 bearer and refresh token material.
type Token struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	TokenType    string    `json:"token_type,omitempty"`
	Expiry       time.Time `json:"expiry,omitempty"`
}

// Valid reports whether the access token is non-empty and not expired within skew.
// A zero Expiry indicates Canvas did not specify an expiration; the token is treated
// as usable until the server returns 401.
func (t Token) Valid(now time.Time, skew time.Duration) bool {
	if t.AccessToken == "" {
		return false
	}
	if t.Expiry.IsZero() {
		return true
	}
	return now.Add(skew).Before(t.Expiry)
}

// String redacts secret token values.
func (t Token) String() string {
	return fmt.Sprintf("Token{access_token=%s, refresh_token=%s, expiry=%s}",
		redactPresence(t.AccessToken), redactPresence(t.RefreshToken), formatExpiry(t.Expiry))
}

// GoString redacts secret token values for %#v formatting.
func (t Token) GoString() string { return t.String() }

// Session holds the origin-bound OAuth client credentials and tokens for one Canvas grant.
type Session struct {
	BaseURL      string `json:"base_url"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	RedirectURI  string `json:"redirect_uri,omitempty"`
	GrantID      string `json:"grant_id,omitempty"` // non-secret stable continuity ID across token rotations
	Token        Token  `json:"token"`
	UserID       int64  `json:"user_id,omitempty"`
	UserName     string `json:"user_name,omitempty"`
	CanvasRegion string `json:"canvas_region,omitempty"`
}

// Empty reports whether the session has no configured origin or tokens.
func (s Session) Empty() bool {
	return s.BaseURL == "" && s.Token.AccessToken == "" && s.Token.RefreshToken == ""
}

// String redacts client secret and token values.
func (s Session) String() string {
	return fmt.Sprintf("Session{base_url=%q, client_id=%q, client_secret=%s, user_id=%d, token=%s}",
		s.BaseURL, s.ClientID, redactPresence(s.ClientSecret), s.UserID, s.Token.String())
}

// GoString redacts client secret and token values for %#v formatting.
func (s Session) GoString() string { return s.String() }

// MobileVerifyResult contains the OAuth client metadata returned by Canvas mobile_verify.
type MobileVerifyResult struct {
	Authorized   bool   `json:"authorized"`
	Result       int    `json:"result"`
	BaseURL      string `json:"base_url"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	APIKey       string `json:"api_key,omitempty"`
}

// String redacts client secret and API key values.
func (m MobileVerifyResult) String() string {
	return fmt.Sprintf("MobileVerifyResult{authorized=%t, result=%d, base_url=%q, client_id=%q, client_secret=%s, api_key=%s}",
		m.Authorized, m.Result, m.BaseURL, m.ClientID, redactPresence(m.ClientSecret), redactPresence(m.APIKey))
}

// GoString redacts client secret and API key values for %#v formatting.
func (m MobileVerifyResult) GoString() string { return m.String() }

// OAuthClient performs Canvas OAuth2 discovery, code exchange, and token refresh.
type OAuthClient struct {
	HTTPClient        *http.Client
	SSOURL            string
	UserAgent         string
	RedirectURI       string
	Now               func() time.Time
	AllowInsecureHTTP bool // test-only opt-in; production callers should leave false
}

// noRedirectHTTPClient always copies any caller-provided HTTPClient and disables redirects
// so OAuth token exchanges and mobile discovery can never replay credentials or downgrade to HTTP.
func (o *OAuthClient) noRedirectHTTPClient() *http.Client {
	if o != nil && o.HTTPClient != nil {
		cp := *o.HTTPClient
		cp.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
		return &cp
	}
	return defaultHTTPClient()
}

func (o *OAuthClient) ssoURL() string {
	if o != nil && strings.TrimSpace(o.SSOURL) != "" {
		return strings.TrimRight(strings.TrimSpace(o.SSOURL), "/")
	}
	return DefaultSSOURL
}

func (o *OAuthClient) userAgent() string {
	if o != nil && strings.TrimSpace(o.UserAgent) != "" {
		return strings.TrimSpace(o.UserAgent)
	}
	return DefaultUserAgent
}

func (o *OAuthClient) redirectURI() string {
	if o != nil && strings.TrimSpace(o.RedirectURI) != "" {
		return strings.TrimSpace(o.RedirectURI)
	}
	return DefaultRedirectURI
}

func (o *OAuthClient) now() time.Time {
	if o != nil && o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

func (o *OAuthClient) allowInsecureHTTP() bool {
	return o != nil && o.AllowInsecureHTTP
}

// MobileVerify queries Canvas's mobile discovery endpoint for the given institution domain.
func (o *OAuthClient) MobileVerify(ctx context.Context, domain string) (MobileVerifyResult, error) {
	host, err := normalizeDomain(domain)
	if err != nil {
		return MobileVerifyResult{}, &AuthError{Op: "mobile_verify", Description: err.Error()}
	}

	ssoBase, err := normalizeOrigin(o.ssoURL(), o.allowInsecureHTTP())
	if err != nil {
		return MobileVerifyResult{}, &AuthError{Op: "mobile_verify", Description: err.Error()}
	}

	ua := o.userAgent()
	q := url.Values{}
	q.Set("domain", host)
	q.Set("user_agent", ua)
	endpoint := ssoBase + "/api/v1/mobile_verify.json?" + q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return MobileVerifyResult{}, &AuthError{Op: "mobile_verify", Description: "failed to construct discovery request"}
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "application/json")

	resp, err := o.noRedirectHTTPClient().Do(req)
	if err != nil {
		return MobileVerifyResult{}, &AuthError{Op: "mobile_verify", Description: "discovery request failed", Err: sanitizeTransportErr(err)}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		code, desc := parseOAuthErrorBody(resp.Body)
		return MobileVerifyResult{}, &AuthError{
			Op:          "mobile_verify",
			StatusCode:  resp.StatusCode,
			Code:        code,
			Description: desc,
		}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDiagnosticBodyBytes))
	if err != nil {
		return MobileVerifyResult{}, &AuthError{Op: "mobile_verify", Description: "failed reading discovery response", Err: sanitizeTransportErr(err)}
	}
	var res MobileVerifyResult
	if err := json.Unmarshal(body, &res); err != nil {
		return MobileVerifyResult{}, &AuthError{Op: "mobile_verify", Description: "invalid JSON response"}
	}
	if !res.Authorized || res.Result != 0 {
		return MobileVerifyResult{}, &AuthError{
			Op:          "mobile_verify",
			Description: fmt.Sprintf("domain not authorized for mobile verify (authorized=%t, result=%d)", res.Authorized, res.Result),
		}
	}
	if res.ClientID == "" || res.ClientSecret == "" || res.BaseURL == "" {
		return MobileVerifyResult{}, &AuthError{
			Op:          "mobile_verify",
			Description: "incomplete mobile_verify response (missing base_url or client credentials)",
		}
	}
	normBase, err := normalizeOrigin(res.BaseURL, o.allowInsecureHTTP())
	if err != nil {
		return MobileVerifyResult{}, &AuthError{Op: "mobile_verify", Description: err.Error()}
	}
	res.BaseURL = normBase
	return res, nil
}

// Login holds state for an in-progress interactive browser OAuth2 authorization code flow.
type Login struct {
	BaseURL      string
	ClientID     string
	ClientSecret string
	RedirectURI  string
	Purpose      string
	State        string
	Mobile       bool
	Scope        string

	oauth    *OAuthClient
	verifier string // PKCE verifier for a single local callback, never persisted
}

// String redacts client secret and CSRF state.
func (l Login) String() string {
	return fmt.Sprintf("Login{base_url=%q, client_id=%q, client_secret=%s, redirect_uri=%q, state=%s}",
		l.BaseURL, l.ClientID, redactPresence(l.ClientSecret), l.RedirectURI, redactPresence(l.State))
}

// GoString redacts client secret and CSRF state for %#v formatting.
func (l Login) GoString() string { return l.String() }

// LoginOptions configures BeginLogin.
type LoginOptions struct {
	BaseURL      string
	ClientID     string
	ClientSecret string
	RedirectURI  string
	Purpose      string
	Scope        string
	Mobile       bool
}

// String redacts client secret.
func (o LoginOptions) String() string {
	return fmt.Sprintf("LoginOptions{base_url=%q, client_id=%q, client_secret=%s, redirect_uri=%q, mobile=%t}",
		o.BaseURL, o.ClientID, redactPresence(o.ClientSecret), o.RedirectURI, o.Mobile)
}

// GoString redacts client secret for %#v formatting.
func (o LoginOptions) GoString() string { return o.String() }

// BeginLogin creates a new interactive OAuth2 login session with a fresh random CSRF state.
func (o *OAuthClient) BeginLogin(opts LoginOptions) (*Login, error) {
	baseURL, err := normalizeOrigin(opts.BaseURL, o.allowInsecureHTTP())
	if err != nil {
		return nil, &AuthError{Op: "begin_login", Description: err.Error()}
	}
	if strings.TrimSpace(opts.ClientID) == "" {
		return nil, &AuthError{Op: "begin_login", Description: "client_id is required"}
	}
	redirectURI := strings.TrimSpace(opts.RedirectURI)
	if redirectURI == "" {
		redirectURI = o.redirectURI()
	}
	// Only the browser-to-loopback hop may use HTTP. Canvas stays HTTPS.
	var verifier string
	if _, err := LoopbackAddress(redirectURI); err == nil && !opts.Mobile && opts.RedirectURI != "" {
		var b [32]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, err
		}
		verifier = base64.RawURLEncoding.EncodeToString(b[:])
	}
	ru, err := parseAbsoluteURL(redirectURI, verifier != "" || o.allowInsecureHTTP())
	if err != nil {
		return nil, &AuthError{Op: "begin_login", Description: "invalid redirect_uri"}
	}
	if ru.Fragment != "" {
		return nil, &AuthError{Op: "begin_login", Description: "redirect_uri must not contain a fragment"}
	}
	purpose := strings.TrimSpace(opts.Purpose)
	if purpose == "" {
		purpose = DefaultPurpose
	}
	state, err := randomState()
	if err != nil {
		return nil, &AuthError{Op: "begin_login", Err: err}
	}
	return &Login{
		BaseURL:      baseURL,
		ClientID:     strings.TrimSpace(opts.ClientID),
		ClientSecret: opts.ClientSecret,
		RedirectURI:  redirectURI,
		Purpose:      purpose,
		State:        state,
		Mobile:       opts.Mobile,
		Scope:        strings.TrimSpace(opts.Scope),
		oauth:        o,
		verifier:     verifier,
	}, nil
}

// BeginMobileLogin runs MobileVerify for domain and prepares a mobile OAuth2 Login.
func (o *OAuthClient) BeginMobileLogin(ctx context.Context, domain, purpose string) (*Login, error) {
	mv, err := o.MobileVerify(ctx, domain)
	if err != nil {
		return nil, err
	}
	return o.BeginLogin(LoginOptions{
		BaseURL:      mv.BaseURL,
		ClientID:     mv.ClientID,
		ClientSecret: mv.ClientSecret,
		RedirectURI:  o.redirectURI(),
		Purpose:      purpose,
		Mobile:       true,
	})
}

// URL returns the authorization URL for the user to open in any browser.
func (l *Login) URL() string {
	q := url.Values{}
	q.Set("client_id", l.ClientID)
	q.Set("response_type", "code")
	if l.verifier != "" {
		challenge := sha256.Sum256([]byte(l.verifier))
		q.Set("code_challenge_method", "S256")
		q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
	}
	q.Set("redirect_uri", l.RedirectURI)
	if l.Purpose != "" {
		q.Set("purpose", l.Purpose)
	}
	if l.State != "" {
		q.Set("state", l.State)
	}
	if l.Mobile {
		q.Set("mobile", "1")
	}
	if l.Scope != "" {
		q.Set("scope", l.Scope)
	}
	return l.BaseURL + "/login/oauth2/auth?" + q.Encode()
}

// Complete validates the pasted callback URL (origin, path, and state) and exchanges the authorization code for a Session.
func (l *Login) Complete(ctx context.Context, callbackURL string) (Session, error) {
	code, err := ParseCallbackURL(callbackURL, l.RedirectURI, l.State)
	if err != nil {
		return Session{}, err
	}
	return l.CompleteWithCode(ctx, code)
}

// CompleteWithCode exchanges an authorization code directly (bypasses callback URL state verification).
func (l *Login) CompleteWithCode(ctx context.Context, code string) (Session, error) {
	code = strings.TrimSpace(code)
	if code == "" {
		return Session{}, &AuthError{Op: "complete_login", Description: "authorization code is empty"}
	}
	return l.oauth.exchangeCode(ctx, ExchangeRequest{
		BaseURL:      l.BaseURL,
		ClientID:     l.ClientID,
		ClientSecret: l.ClientSecret,
		RedirectURI:  l.RedirectURI,
		Code:         code,
	}, l.verifier)
}

// ParseCallbackURL validates that rawURL matches expectedRedirectURI (origin + path) and expectedState,
// rejects malformed or duplicate query parameters, surfaces allowlisted OAuth error codes, and returns code.
func ParseCallbackURL(rawURL, expectedRedirectURI, expectedState string) (string, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return "", &AuthError{Op: "parse_callback", Description: "callback URL is empty"}
	}
	got, err := url.Parse(rawURL)
	if err != nil || !got.IsAbs() || got.Host == "" {
		return "", &AuthError{Op: "parse_callback", Description: "invalid callback URL"}
	}
	if got.User != nil {
		return "", &AuthError{Op: "parse_callback", Description: "callback URL must not contain userinfo"}
	}
	if expectedRedirectURI != "" {
		want, err := url.Parse(expectedRedirectURI)
		if err != nil || !want.IsAbs() {
			return "", &AuthError{Op: "parse_callback", Description: "invalid expected redirect URI"}
		}
		if !sameOriginURL(got, want) || got.Path != want.Path {
			return "", &AuthError{
				Op:          "parse_callback",
				Description: "callback URL does not match expected redirect URI origin or path",
			}
		}
	}
	q, err := url.ParseQuery(got.RawQuery)
	if err != nil {
		return "", &AuthError{Op: "parse_callback", Description: "malformed callback query string"}
	}
	if errs := q["error"]; len(errs) > 0 {
		if len(errs) > 1 {
			return "", &AuthError{Op: "parse_callback", Description: "ambiguous duplicate error parameter"}
		}
		code, desc := sanitizeOAuthErrorCode(errs[0])
		return "", &AuthError{
			Op:          "parse_callback",
			Code:        code,
			Description: desc,
		}
	}
	if states := q["state"]; len(states) > 1 {
		return "", &AuthError{Op: "parse_callback", Description: "ambiguous duplicate state parameter"}
	}
	if expectedState != "" {
		gotState := q.Get("state")
		if len(gotState) != len(expectedState) || subtle.ConstantTimeCompare([]byte(gotState), []byte(expectedState)) != 1 {
			return "", &AuthError{Op: "parse_callback", Description: "OAuth state mismatch"}
		}
	}
	codes := q["code"]
	if len(codes) > 1 {
		return "", &AuthError{Op: "parse_callback", Description: "ambiguous duplicate code parameter"}
	}
	code := ""
	if len(codes) == 1 {
		code = strings.TrimSpace(codes[0])
	}
	if code == "" {
		return "", &AuthError{Op: "parse_callback", Description: "callback URL missing code query parameter"}
	}
	return code, nil
}

// ExchangeRequest holds parameters for ExchangeCode.
type ExchangeRequest struct {
	BaseURL      string
	ClientID     string
	ClientSecret string
	RedirectURI  string
	Code         string
}

// String redacts client secret and authorization code.
func (r ExchangeRequest) String() string {
	return fmt.Sprintf("ExchangeRequest{base_url=%q, client_id=%q, client_secret=%s, redirect_uri=%q, code=%s}",
		r.BaseURL, r.ClientID, redactPresence(r.ClientSecret), r.RedirectURI, redactPresence(r.Code))
}

// GoString redacts client secret and authorization code for %#v formatting.
func (r ExchangeRequest) GoString() string { return r.String() }

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	CanvasRegion string `json:"canvas_region"`
	User         *struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	} `json:"user"`
}

// ExchangeCode exchanges an OAuth2 authorization code for an access and refresh token.
func (o *OAuthClient) ExchangeCode(ctx context.Context, req ExchangeRequest) (Session, error) {
	return o.exchangeCode(ctx, req, "")
}

func (o *OAuthClient) exchangeCode(ctx context.Context, req ExchangeRequest, verifier string) (Session, error) {
	baseURL, err := normalizeOrigin(req.BaseURL, o.allowInsecureHTTP())
	if err != nil {
		return Session{}, &AuthError{Op: "exchange_code", Description: err.Error()}
	}
	if req.ClientID == "" || req.Code == "" {
		return Session{}, &AuthError{Op: "exchange_code", Description: "client_id and code are required"}
	}
	redirectURI := req.RedirectURI
	if redirectURI == "" {
		redirectURI = o.redirectURI()
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	if verifier != "" {
		form.Set("code_verifier", verifier)
	}
	form.Set("client_id", req.ClientID)
	if req.ClientSecret != "" {
		form.Set("client_secret", req.ClientSecret)
	}
	form.Set("redirect_uri", redirectURI)
	form.Set("code", req.Code)

	tr, err := o.postToken(ctx, "exchange_code", baseURL, form)
	if err != nil {
		return Session{}, err
	}

	sess := Session{
		BaseURL:      baseURL,
		ClientID:     req.ClientID,
		ClientSecret: req.ClientSecret,
		RedirectURI:  redirectURI,
		CanvasRegion: tr.CanvasRegion,
		Token: Token{
			AccessToken:  tr.AccessToken,
			RefreshToken: tr.RefreshToken,
			TokenType:    nonEmpty(tr.TokenType, "Bearer"),
			Expiry:       computeExpiry(o.now(), tr.ExpiresIn),
		},
	}
	if tr.User != nil {
		sess.UserID = tr.User.ID
		sess.UserName = tr.User.Name
	}
	return sess, nil
}

// Refresh exchanges a Session's refresh_token for a fresh access_token.
// If Canvas omits refresh_token in the response, the existing refresh_token is preserved.
func (o *OAuthClient) Refresh(ctx context.Context, current Session) (Session, error) {
	baseURL, err := normalizeOrigin(current.BaseURL, o.allowInsecureHTTP())
	if err != nil {
		return Session{}, &AuthError{Op: "refresh", Description: err.Error()}
	}
	if current.Token.RefreshToken == "" {
		return Session{}, &AuthError{Op: "refresh", Description: "refresh_token is missing", Err: ErrReauthRequired}
	}
	if current.ClientID == "" {
		return Session{}, &AuthError{Op: "refresh", Description: "client_id is required"}
	}

	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("client_id", current.ClientID)
	if current.ClientSecret != "" {
		form.Set("client_secret", current.ClientSecret)
	}
	form.Set("refresh_token", current.Token.RefreshToken)

	tr, err := o.postToken(ctx, "refresh", baseURL, form)
	if err != nil {
		return Session{}, err
	}

	updated := current
	updated.BaseURL = baseURL
	if updated.GrantID == "" {
		// Pin GrantID to the pre-rotation session before replacing refresh_token so continuity
		// survives refresh-token rotation and newly learned UserID values.
		updated.GrantID = sessionGrantID(current)
	}
	updated.Token.AccessToken = tr.AccessToken
	if tr.RefreshToken != "" {
		updated.Token.RefreshToken = tr.RefreshToken
	}
	if tr.TokenType != "" {
		updated.Token.TokenType = tr.TokenType
	} else if updated.Token.TokenType == "" {
		updated.Token.TokenType = "Bearer"
	}
	updated.Token.Expiry = computeExpiry(o.now(), tr.ExpiresIn)
	if tr.CanvasRegion != "" {
		updated.CanvasRegion = tr.CanvasRegion
	}
	if tr.User != nil {
		if tr.User.ID != 0 {
			updated.UserID = tr.User.ID
		}
		if tr.User.Name != "" {
			updated.UserName = tr.User.Name
		}
	}
	return updated, nil
}

func (o *OAuthClient) postToken(ctx context.Context, op, baseURL string, form url.Values) (tokenResponse, error) {
	endpoint := baseURL + "/login/oauth2/token"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return tokenResponse{}, &AuthError{Op: op, Description: "failed to construct token request"}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", o.userAgent())

	resp, err := o.noRedirectHTTPClient().Do(req)
	if err != nil {
		return tokenResponse{}, &AuthError{Op: op, Description: "token request failed", Err: sanitizeTransportErr(err)}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		code, desc := parseOAuthErrorBody(resp.Body)
		var sentinel error
		if op == "refresh" && (resp.StatusCode == http.StatusUnauthorized ||
			(resp.StatusCode == http.StatusBadRequest && (code == "invalid_grant" || code == "unauthorized_client"))) {
			sentinel = ErrReauthRequired
		}
		return tokenResponse{}, &AuthError{
			Op:          op,
			StatusCode:  resp.StatusCode,
			Code:        code,
			Description: desc,
			Err:         sentinel,
		}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDiagnosticBodyBytes))
	if err != nil {
		return tokenResponse{}, &AuthError{Op: op, Description: "failed reading token response", Err: sanitizeTransportErr(err)}
	}
	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return tokenResponse{}, &AuthError{Op: op, Description: "invalid token JSON response"}
	}
	if tr.AccessToken == "" {
		return tokenResponse{}, &AuthError{Op: op, Description: "token response missing access_token"}
	}
	return tr, nil
}

func defaultHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func computeExpiry(now time.Time, expiresIn int64) time.Time {
	if expiresIn <= 0 {
		return time.Time{}
	}
	return now.UTC().Add(time.Duration(expiresIn) * time.Second)
}

func randomState() (string, error) {
	var buf [24]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf[:]), nil
}

func normalizeDomain(input string) (string, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return "", errors.New("domain is required")
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return "", errors.New("invalid domain")
		}
		if u.User != nil {
			return "", errors.New("domain must not contain userinfo")
		}
		s = u.Host
	}
	s = strings.TrimSuffix(s, "/")
	if !isASCIIHost(s) || strings.ContainsAny(s, "/?#@ \t\r\n") {
		return "", errors.New("invalid domain")
	}
	return asciiLower(s), nil
}

func parseAbsoluteURL(raw string, allowHTTP bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !u.IsAbs() || u.Host == "" {
		return nil, errors.New("invalid URL")
	}
	if u.User != nil {
		return nil, errors.New("URL must not contain userinfo")
	}
	if !isASCIIHost(u.Host) {
		return nil, errors.New("non-ASCII hostname is not supported")
	}
	switch asciiLower(u.Scheme) {
	case "https":
	case "http":
		if !allowHTTP {
			return nil, errors.New("insecure http scheme not allowed")
		}
	default:
		return nil, errors.New("unsupported URL scheme")
	}
	return u, nil
}

func normalizeOrigin(raw string, allowHTTP bool) (string, error) {
	u, err := parseAbsoluteURL(raw, allowHTTP)
	if err != nil {
		return "", err
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("base URL must be an origin without path, query, or fragment")
	}
	scheme := asciiLower(u.Scheme)
	host := normalizeHostPort(scheme, u.Host)
	return scheme + "://" + host, nil
}

func normalizeHostPort(scheme, host string) string {
	h := asciiLower(host)
	if scheme == "https" {
		h = strings.TrimSuffix(h, ":443")
	} else if scheme == "http" {
		h = strings.TrimSuffix(h, ":80")
	}
	return h
}

func sameOriginURL(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	if !isASCIIHost(a.Host) || !isASCIIHost(b.Host) {
		return false
	}
	sa := asciiLower(a.Scheme)
	sb := asciiLower(b.Scheme)
	if sa != sb {
		return false
	}
	return normalizeHostPort(sa, a.Host) == normalizeHostPort(sb, b.Host)
}

// isASCIIHost rejects non-ASCII bytes and control characters so origin comparisons
// cannot diverge from net/http's IDNA/ASCII host resolution (e.g. Unicode Kelvin 'K' vs 'k').
func isASCIIHost(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
	}
	return true
}

func asciiLower(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b[i] = c
	}
	return string(b)
}

// sanitizeTransportErr strips raw URLs/headers embedded in *url.Error while preserving
// context cancellation and deadline semantics.
func sanitizeTransportErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		if ue.Timeout() {
			return errors.New("request timed out")
		}
		return errors.New("HTTP transport error")
	}
	return errors.New("HTTP request error")
}

func redactPresence(s string) string {
	if s == "" {
		return "<empty>"
	}
	return "<redacted>"
}

func formatExpiry(t time.Time) string {
	if t.IsZero() {
		return "<none>"
	}
	return t.UTC().Format(time.RFC3339)
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}
