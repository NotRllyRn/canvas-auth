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
				http.Error(w, `{"error":"invalid_grant","error_description":"bad code"}`, http.StatusBadRequest)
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
				http.Error(w, `{"error":"invalid_grant","error_description":"revoked"}`, http.StatusBadRequest)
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

	// Share a single TLS client trusting both test servers' CAs? Each httptest.NewTLSServer has its own CA,
	// so route by host across the two server transports.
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

	// Unauthorized domain fails cleanly.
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

	// Reject mismatched state or origin.
	if _, err := login.Complete(context.Background(), "https://evil.example/canvas/login?code=auth-code-123&state="+login.State); err == nil {
		t.Fatal("expected error on callback origin mismatch")
	}
	if _, err := login.Complete(context.Background(), "https://sso.canvaslms.com/canvas/login?code=auth-code-123&state=wrong"); err == nil {
		t.Fatal("expected error on callback state mismatch")
	}
	if _, err := login.Complete(context.Background(), "https://sso.canvaslms.com/canvas/login?error=access_denied&error_description=denied"); err == nil {
		t.Fatal("expected error on OAuth error callback")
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

	// Refresh preserves omitted refresh_token.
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

	// Revoked refresh token wraps ErrReauthRequired.
	revoked := refreshed
	revoked.Token.RefreshToken = "dead-refresh"
	_, err = oauth.Refresh(context.Background(), revoked)
	if !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("expected ErrReauthRequired, got %v", err)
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
	for _, formatted := range []string{fmt.Sprint(sess), fmt.Sprintf("%#v", sess), fmt.Sprint(sess.Token), fmt.Sprintf("%#v", sess.Token)} {
		for _, secret := range []string{"SECRET_CLIENT_VALUE", "SECRET_ACCESS_VALUE", "SECRET_REFRESH_VALUE"} {
			if strings.Contains(formatted, secret) {
				t.Fatalf("formatted output leaked %s: %s", secret, formatted)
			}
		}
	}

	mv := MobileVerifyResult{
		Authorized:   true,
		BaseURL:      "https://canvas.example.edu",
		ClientID:     "cid",
		ClientSecret: "SECRET_MV_CLIENT",
		APIKey:       "SECRET_MV_APIKEY",
	}
	for _, formatted := range []string{fmt.Sprint(mv), fmt.Sprintf("%#v", mv)} {
		if strings.Contains(formatted, "SECRET_MV_") {
			t.Fatalf("MobileVerifyResult leaked secret: %s", formatted)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
