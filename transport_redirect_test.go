package canvasauth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuthTransportRefusesCrossOriginRedirects(t *testing.T) {
	const token = "redirect-fixture-token"
	canvasMux, externalMux := http.NewServeMux(), http.NewServeMux()
	canvas := httptest.NewTLSServer(canvasMux)
	t.Cleanup(canvas.Close)
	external := httptest.NewTLSServer(externalMux)
	t.Cleanup(external.Close)

	var canvasDestination, externalDestination, redirectSource atomic.Int32
	canvasMux.HandleFunc("/direct", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	externalMux.HandleFunc("/direct", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	canvasMux.HandleFunc("/created", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/resource")
		w.WriteHeader(http.StatusCreated)
	})
	canvasMux.HandleFunc("/mutation", func(w http.ResponseWriter, _ *http.Request) {
		canvasDestination.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	externalMux.HandleFunc("/asset", func(w http.ResponseWriter, _ *http.Request) {
		externalDestination.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	externalMux.HandleFunc("/bounce", func(w http.ResponseWriter, r *http.Request) {
		externalDestination.Add(1)
		http.Redirect(w, r, canvas.URL+"/mutation", http.StatusTemporaryRedirect)
	})
	redirect := func(target string, status int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			redirectSource.Add(1)
			http.Redirect(w, r, target, status)
		}
	}
	externalMux.HandleFunc("/temporary", redirect(canvas.URL+"/mutation", http.StatusTemporaryRedirect))
	externalMux.HandleFunc("/permanent", redirect(canvas.URL+"/mutation", http.StatusPermanentRedirect))
	canvasMux.HandleFunc("/download", redirect(external.URL+"/asset?signature=private-marker", http.StatusFound))
	canvasMux.HandleFunc("/bounce", redirect(external.URL+"/bounce", http.StatusTemporaryRedirect))

	source, err := NewTokenSource(TokenSourceConfig{Store: NewMemoryStore(Session{
		BaseURL:  canvas.URL,
		ClientID: "redirect-fixture-client",
		Token:    Token{AccessToken: token},
	})})
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: source.Transport(canvas.Client().Transport), Timeout: 5 * time.Second}

	// A routing client may delegate only Canvas requests to this transport.
	t.Run("follow-up from another transport", func(t *testing.T) {
		routed := &http.Client{Timeout: 5 * time.Second, Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Host == canvas.Listener.Addr().String() {
				return client.Transport.RoundTrip(req)
			}
			return external.Client().Transport.RoundTrip(req)
		})}
		before := canvasDestination.Load()
		resp, err := routed.Post(external.URL+"/temporary", "text/plain", strings.NewReader("fixture"))
		if resp != nil {
			resp.Body.Close()
		}
		if err == nil || canvasDestination.Load() != before {
			t.Error("expected incoming redirect to be refused before sending")
		}
	})

	t.Run("created", func(t *testing.T) {
		resp, err := client.Post(canvas.URL+"/created", "text/plain", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusCreated || resp.Header.Get("Location") != "/resource" {
			t.Error("non-redirect Location missing")
		}
	})

	for _, origin := range []struct{ name, url string }{{"canvas", canvas.URL}, {"external", external.URL}} {
		t.Run("direct_"+origin.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin.url+"/direct", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer fixture-placeholder")
			req.AddCookie(&http.Cookie{Name: "fixture", Value: "placeholder"})
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				t.Fatalf("direct request returned %d, want %d", resp.StatusCode, http.StatusNoContent)
			}
		})
	}

	for _, tc := range []struct{ name, method, url string }{
		{"external_307_to_canvas", http.MethodPost, external.URL + "/temporary"},
		{"external_308_to_canvas", http.MethodPost, external.URL + "/permanent"},
		{"canvas_to_external", http.MethodGet, canvas.URL + "/download?download_key=fixture"},
		{"canvas_to_external_to_canvas", http.MethodPost, canvas.URL + "/bounce"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			beforeSource, beforeCanvas, beforeExternal := redirectSource.Load(), canvasDestination.Load(), externalDestination.Load()
			req, err := http.NewRequestWithContext(t.Context(), tc.method, tc.url, strings.NewReader("fixture payload"))
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if err != nil && strings.Contains(err.Error(), "private-marker") {
				t.Error("redirect target appeared in error")
			}
			if resp != nil {
				_ = resp.Body.Close()
			}
			if err != nil || resp == nil || resp.StatusCode/100 != 3 || resp.Header.Get("Location") != "" {
				t.Error("expected redirect response without Location")
			}
			if redirectSource.Load() != beforeSource+1 {
				t.Error("expected one request to the redirect source")
			}
			if got := canvasDestination.Load() - beforeCanvas; got != 0 {
				t.Errorf("redirect sent %d requests to the Canvas destination", got)
			}
			if got := externalDestination.Load() - beforeExternal; got != 0 {
				t.Errorf("redirect sent %d requests to the external destination", got)
			}
		})
	}
}
