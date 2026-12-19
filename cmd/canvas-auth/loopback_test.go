package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	canvasauth "github.com/NotRllyRn/canvas-auth"
)

func TestLoopbackAddress(t *testing.T) {
	const base = "http://127.0.0.1:8123"
	for _, raw := range []string{
		"", base, base + "/", base + "/../callback", base + "/%63allback", base + "/callback?", base + "/callback#",
		base + "/callback?a=b", base + "/callback#fragment", "http://user@127.0.0.1:8123/callback",
		"https://127.0.0.1:8123/callback", "http://localhost:8123/callback", "http://0.0.0.0:8123/callback",
		"http://[::1]:8123/callback", "http://127.0.0.1/callback", "http://127.0.0.1:0/callback",
		"http://127.0.0.1:1023/callback", "http://127.0.0.1:65536/callback", "http://127.0.0.1:08123/callback",
	} {
		if _, err := canvasauth.LoopbackAddress(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	for _, port := range []string{"1024", "65535"} {
		host := "127.0.0.1:" + port
		if got, err := canvasauth.LoopbackAddress("http://" + host + "/oauth/callback"); err != nil || got != host {
			t.Errorf("address = %q, %v", got, err)
		}
	}
}

func TestLoopbackLogin(t *testing.T) {
	for _, mode := range []string{"success", "denied", "cancel", "busy"} {
		t.Run(mode, func(t *testing.T) {
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			addr := ln.Addr().String()
			redirect := "http://" + addr + "/callback"
			var calls atomic.Int32
			var verifier atomic.Value
			canvas := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				verifier.Store(r.PostFormValue("code_verifier"))
				if r.Method != "POST" || r.URL.Path != "/login/oauth2/token" || r.PostFormValue("redirect_uri") != redirect ||
					r.PostFormValue("code") != "test-code" || r.PostFormValue("client_secret") != "test-secret" {
					t.Error("unexpected exchange request")
				}
				fmt.Fprint(w, `{"access_token":"test-token"}`)
			}))
			defer canvas.Close()
			oauth := &canvasauth.OAuthClient{HTTPClient: canvas.Client()}
			login, err := oauth.BeginLogin(canvasauth.LoginOptions{
				BaseURL: canvas.URL, ClientID: "client", ClientSecret: "test-secret", RedirectURI: redirect,
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var output strings.Builder
			a := &app{stderr: &output}
			var opened string
			a.openBrowser = func(file string) {
				opened = file
				fi, err := os.Stat(file)
				if err != nil || runtime.GOOS != "windows" && fi.Mode().Perm()&0077 != 0 {
					t.Fatal("browser redirect file missing or readable by others")
				}
				data, err := os.ReadFile(file)
				if err != nil || !strings.Contains(string(data), html.EscapeString(login.URL())) {
					t.Fatal("incorrect browser redirect")
				}
				if mode == "cancel" {
					cancel()
					return
				}
				client := &http.Client{Timeout: time.Second}
				defer client.CloseIdleConnections()
				check := func(method, host, suffix string, status int) {
					t.Helper()
					req, err := http.NewRequestWithContext(ctx, method, redirect+suffix, nil)
					if err != nil {
						t.Fatal("building callback")
					}
					req.Host = host
					resp, err := client.Do(req)
					if err != nil {
						t.Fatal("sending callback")
					}
					defer resp.Body.Close()
					body, err := io.ReadAll(resp.Body)
					if err != nil || resp.StatusCode != status || resp.Header.Get("Cache-Control") != "no-store" ||
						strings.Contains(string(body), login.State) || strings.Contains(string(body), "test-") {
						t.Fatalf("unexpected callback response, status %d, want %d", resp.StatusCode, status)
					}
				}
				state := "?state=" + login.State
				if mode == "denied" {
					check("GET", addr, state+"&error=access_denied", 200)
					return
				}
				valid := state + "&code=test-code"
				check("POST", addr, valid, 400)
				check("GET", "other.invalid", valid, 400)
				for _, suffix := range []string{
					"/wrong" + valid, "%2F" + valid, "?code=test-code", "?error=access_denied", "?state=bad&error=access_denied",
					"?state=bad&code=test-code", state, valid + "&error=access_denied", valid + "&code=other", valid + "&state=other",
					valid + "&bad=%zz", valid + "&a=1&a=2",
				} {
					check("GET", addr, suffix, 400)
				}
				check("GET", addr, valid, 200)
				check("GET", addr, valid, 409)
			}
			if mode == "busy" {
				_, err := a.loopbackLogin(ctx, login)
				if err == nil || opened != "" || output.Len() != 0 {
					t.Fatal("login started on occupied port")
				}
				return
			}
			sess, err := a.serveLoopback(ctx, login, ln)
			switch mode {
			case "success":
				if err != nil || sess.Token.AccessToken != "test-token" || calls.Load() != 1 {
					t.Fatal("expected exactly one successful exchange")
				}
				v := verifier.Load().(string)
				digest := sha256.Sum256([]byte(v))
				auth, err := url.Parse(login.URL())
				if err != nil || len(v) < 43 || auth.Query().Get("code_challenge_method") != "S256" ||
					auth.Query().Get("code_challenge") != base64.RawURLEncoding.EncodeToString(digest[:]) ||
					strings.Contains(login.URL(), v) {
					t.Fatal("PKCE challenge or verifier mismatch")
				}
			case "denied":
				var authErr *canvasauth.AuthError
				if !errors.As(err, &authErr) || authErr.Code != "access_denied" || calls.Load() != 0 {
					t.Fatal("denial mishandled")
				}
			case "cancel":
				if !errors.Is(err, context.Canceled) || calls.Load() != 0 {
					t.Fatal("cancel mishandled")
				}
			}
			if !strings.Contains(output.String(), login.URL()) || strings.Contains(output.String(), "test-secret") || strings.Contains(output.String(), "test-token") {
				t.Fatal("missing fallback URL or leaked secret")
			}
			if _, err := os.Stat(opened); !os.IsNotExist(err) {
				t.Fatal("browser file left behind")
			}
			if !errors.Is(ln.Close(), net.ErrClosed) {
				t.Fatal("listener left behind")
			}
		})
	}
}
