package canvasauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMobileVerifyAndLoginFlowTLS(t *testing.T) {
	t.Parallel()

	var canvasSrv *httptest.Server
	canvasSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/login/oauth2/token" {
			http.NotFound(w, r)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		switch r.Form.Get("grant_type") {
		case "authorization_code":
			if r.Form.Get("code") != "auth-code-123" || r.Form.Get("client_secret") != "super-secret" {
				http.Error(w, `{"error":"invalid_grant","error_description":"leaked super-secret"}`, http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "tok-access-1",
				"refresh_token": "tok-refresh-1",
				"token_type":    "Bearer",
				"expires_in":    3600,
				"canvas_region": "us-east-1",
				"user":          map[string]any{"id": 42, "name": "Test Student"},
			})
		case "refresh_token":
			if r.Form.Get("refresh_token") != "tok-refresh-1" {
				http.Error(w, `{"error":"invalid_grant","error_description":"revoked dead-refresh"}`, http.StatusBadRequest)
				return
			}
			// Intentionally omit refresh_token to verify preservation.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "tok-access-2",
				"expires_in":   3600,
			})
		default:
			http.Error(w, `{"error":"unsupported_grant_type"}`, http.StatusBadRequest)
		}
	}))
	defer canvasSrv.Close()

	ssoSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/mobile_verify.json" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("User-Agent") != DefaultUserAgent || r.URL.Query().Get("user_agent") != DefaultUserAgent {
			http.Error(w, `{"error":"bad_ua"}`, http.StatusBadRequest)
			return
		}
		if r.URL.Query().Get("domain") != "canvas.example.edu" {
			_ = json.NewEncoder(w).Encode(map[string]any{"authorized": false, "result": 1})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"authorized":    true,
			"result":        0,
			"base_url":      canvasSrv.URL + "/",
			"client_id":     "170000000000044",
			"client_secret": "super-secret",
			"api_key":       "api-secret",
		})
	}))
	defer ssoSrv.Close()

	muxTransport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if "https://"+req.URL.Host == ssoSrv.URL {
			return ssoSrv.Client().Transport.RoundTrip(req)
		}
		return canvasSrv.Client().Transport.RoundTrip(req)
	})

	fixedNow := time.Date(2026, 12, 18, 5, 0, 0, 0, time.UTC)
	oauth := &OAuthClient{
		HTTPClient:  &http.Client{Transport: muxTransport, Timeout: 5 * time.Second},
		SSOURL:      ssoSrv.URL,
		RedirectURI: "https://sso.canvaslms.com/canvas/login",
		Now:         func() time.Time { return fixedNow },
	}

	if _, err := oauth.MobileVerify(context.Background(), "other.example.edu"); err == nil {
		t.Fatal("expected error for unauthorized domain")
	}

	login, err := oauth.BeginMobileLogin(context.Background(), "https://canvas.example.edu/", "my-cli")
	if err != nil {
		t.Fatalf("BeginMobileLogin: %v", err)
	}
	authU, err := url.Parse(login.URL())
	if err != nil {
		t.Fatalf("parse login URL: %v", err)
	}
	if authU.Query().Get("client_id") != "170000000000044" ||
		authU.Query().Get("mobile") != "1" ||
		authU.Query().Get("purpose") != "my-cli" ||
		authU.Query().Get("state") == "" {
		t.Fatalf("unexpected auth URL: %s", login.URL())
	}

	// Reject mismatched state, origin, fragments, duplicate params, or provider errors.
	if _, err := oauth.BeginLogin(LoginOptions{BaseURL: canvasSrv.URL, ClientID: "cid", RedirectURI: "https://sso.canvaslms.com/canvas/login#frag"}); err == nil {
		t.Fatal("expected error for redirect URI with fragment")
	}
	for _, badCB := range []string{
		"https://evil.example/canvas/login?code=auth-code-123&state=" + login.State,
		"https://sso.canvaslms.com/canvas/login?code=auth-code-123&state=wrong",
		"https://sso.canvaslms.com/canvas/login?code=a&code=b&state=" + login.State,
		"https://sso.canvaslms.com/canvas/login?code=a&state=" + login.State + "&state=other",
		"https://sso.canvaslms.com/canvas/login?code=%ZZ&state=" + login.State,
		"https://sso.canvaslms.com/canvas/login?error=access_denied&error_description=ECHOED_SECRET",
	} {
		_, err := login.Complete(context.Background(), badCB)
		if err == nil {
			t.Fatalf("expected error for callback %q", badCB)
		}
		if strings.Contains(err.Error(), "ECHOED_SECRET") {
			t.Fatalf("callback error leaked error_description: %v", err)
		}
	}

	cb := "https://sso.canvaslms.com/canvas/login?code=auth-code-123&state=" + url.QueryEscape(login.State)
	sess, err := login.Complete(context.Background(), cb)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if sess.Token.AccessToken != "tok-access-1" || sess.Token.RefreshToken != "tok-refresh-1" {
		t.Fatalf("unexpected tokens: %v", sess)
	}
	if sess.UserID != 42 || sess.UserName != "Test Student" {
		t.Fatalf("unexpected user metadata: %+v", sess)
	}
	if !sess.Token.Expiry.Equal(fixedNow.Add(time.Hour)) {
		t.Fatalf("unexpected expiry: %v", sess.Token.Expiry)
	}

	refreshed, err := oauth.Refresh(context.Background(), sess)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if refreshed.Token.AccessToken != "tok-access-2" {
		t.Fatalf("expected refreshed access token, got %q", refreshed.Token.AccessToken)
	}
	if refreshed.Token.RefreshToken != "tok-refresh-1" {
		t.Fatalf("expected preserved refresh token, got %q", refreshed.Token.RefreshToken)
	}

	// Revoked refresh token wraps ErrReauthRequired and MUST NOT echo provider error_description.
	revoked := refreshed
	revoked.Token.RefreshToken = "dead-refresh"
	_, err = oauth.Refresh(context.Background(), revoked)
	if !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("expected ErrReauthRequired, got %v", err)
	}
	if strings.Contains(err.Error(), "dead-refresh") {
		t.Fatalf("OAuth error echoed secret description: %v", err)
	}
}

func TestOAuthNeverFollowsRedirectsEvenWithCustomHTTPClient(t *testing.T) {
	t.Parallel()

	var attackerHits atomic.Int32
	attacker := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attackerHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer attacker.Close()

	redirector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, attacker.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	// Caller passes a custom http.Client whose default CheckRedirect WOULD follow redirects.
	customClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if "https://"+req.URL.Host == redirector.URL {
				return redirector.Client().Transport.RoundTrip(req)
			}
			return attacker.Client().Transport.RoundTrip(req)
		}),
	}
	oauth := &OAuthClient{
		HTTPClient: customClient,
		SSOURL:     redirector.URL,
	}

	if _, err := oauth.MobileVerify(context.Background(), "canvas.example.edu"); err == nil {
		t.Fatal("expected error on 307 redirect during MobileVerify")
	}
	if _, err := oauth.ExchangeCode(context.Background(), ExchangeRequest{
		BaseURL:      redirector.URL,
		ClientID:     "cid",
		ClientSecret: "csec",
		Code:         "code",
	}); err == nil {
		t.Fatal("expected error on 307 redirect during ExchangeCode")
	}
	if got := attackerHits.Load(); got != 0 {
		t.Fatalf("OAuth followed redirect to attacker %d times", got)
	}
}

func TestHTTPSMandatoryByDefaultAndRedaction(t *testing.T) {
	t.Parallel()

	oauth := &OAuthClient{SSOURL: "http://sso.example.test"}
	if _, err := oauth.MobileVerify(context.Background(), "canvas.example.edu"); err == nil {
		t.Fatal("expected insecure http SSOURL to be rejected")
	}

	sess := Session{
		BaseURL:      "https://canvas.example.edu",
		ClientID:     "cid",
		ClientSecret: "SECRET_CLIENT_VALUE",
		Token: Token{
			AccessToken:  "SECRET_ACCESS_VALUE",
			RefreshToken: "SECRET_REFRESH_VALUE",
		},
	}
	login := Login{
		BaseURL:      "https://canvas.example.edu",
		ClientID:     "cid",
		ClientSecret: "SECRET_LOGIN_VALUE",
		State:        "SECRET_STATE_VALUE",
	}
	loginOpts := LoginOptions{
		BaseURL:      "https://canvas.example.edu",
		ClientID:     "cid",
		ClientSecret: "SECRET_OPTS_VALUE",
	}
	exReq := ExchangeRequest{
		BaseURL:      "https://canvas.example.edu",
		ClientID:     "cid",
		ClientSecret: "SECRET_EXCH_VALUE",
		Code:         "SECRET_CODE_VALUE",
	}
	mv := MobileVerifyResult{
		Authorized:   true,
		BaseURL:      "https://canvas.example.edu",
		ClientID:     "cid",
		ClientSecret: "SECRET_MV_CLIENT",
		APIKey:       "SECRET_MV_APIKEY",
	}
	memStore := NewMemoryStore(sess)
	envStore := NewEnvStore(func(k string) string {
		if k == "CANVAS_REFRESH_TOKEN" {
			return "SECRET_ENV_VALUE"
		}
		if k == "CANVAS_BASE_URL" {
			return "https://canvas.example.edu"
		}
		return ""
	})
	_, _ = envStore.Load(context.Background())
	ts, _ := NewTokenSource(TokenSourceConfig{Store: memStore})

	login.RedirectURI = "https://canvas.example.edu/callback?code=SECRET_CODE"
	loginOpts.RedirectURI, exReq.RedirectURI = login.RedirectURI, login.RedirectURI
	containers := []any{sess, sess.Token, sess.authSnapshot(), login, loginOpts, exReq, mv, memStore, envStore, ts}
	for _, c := range containers {
		var buf strings.Builder
		slog.New(slog.NewJSONHandler(&buf, nil)).Info("test", "credential", c)
		for _, formatted := range []string{fmt.Sprint(c), fmt.Sprintf("%#v", c), buf.String()} {
			if strings.Contains(formatted, "SECRET_") {
				t.Errorf("container %T exposed credential material", c)
				break
			}
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
