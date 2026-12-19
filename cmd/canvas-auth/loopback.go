package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	canvasauth "github.com/NotRllyRn/canvas-auth"
)

func (a *app) loopbackLogin(ctx context.Context, login *canvasauth.Login) (canvasauth.Session, error) {
	addr, err := canvasauth.LoopbackAddress(login.RedirectURI)
	if err != nil {
		return canvasauth.Session{}, err
	}
	if login.Mobile || login.State == "" {
		return canvasauth.Session{}, errors.New("--listen requires a fresh custom OAuth login")
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp4", addr)
	if err != nil {
		return canvasauth.Session{}, fmt.Errorf("listen for OAuth callback: %w", err)
	}
	return a.serveLoopback(ctx, login, ln)
}

func (a *app) serveLoopback(ctx context.Context, login *canvasauth.Login, ln net.Listener) (canvasauth.Session, error) {
	addr := ln.Addr().String()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	defer ln.Close() // Cancellation can beat Serve registering the listener.

	callback := make(chan string, 1)
	var received atomic.Bool
	server := &http.Server{
		ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10,
		ErrorLog: log.New(io.Discard, "", 0),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			raw := "http://" + addr + r.RequestURI
			if r.Method != http.MethodGet || r.Host != addr || !validCallback(raw, login, r.URL.RawQuery) {
				http.Error(w, "Invalid callback.", http.StatusBadRequest)
				return
			}
			if !received.CompareAndSwap(false, true) {
				http.Error(w, "Callback already received.", http.StatusConflict)
				return
			}
			fmt.Fprintln(w, "Callback received. Return to the terminal.")
			callback <- raw
		}),
	}
	defer server.Close()
	stopped := make(chan error, 1)
	go func() { stopped <- server.Serve(ln) }()

	fmt.Fprintln(a.stderr, "Open this URL on this computer to sign in within five minutes:")
	authURL := login.URL()
	fmt.Fprintln(a.stderr, authURL)
	if a.openBrowser != nil {
		if file := browserRedirect(authURL); file != "" {
			defer os.Remove(file)
			a.openBrowser(file)
		}
	}
	select {
	case raw := <-callback:
		// Give the browser time to receive the response before closing.
		drain, stop := context.WithTimeout(ctx, time.Second)
		defer stop()
		_ = server.Shutdown(drain)
		return login.Complete(ctx, raw)
	case err := <-stopped:
		return canvasauth.Session{}, err
	case <-ctx.Done():
		return canvasauth.Session{}, ctx.Err()
	}
}

func validCallback(raw string, login *canvasauth.Login, query string) bool {
	if raw != login.RedirectURI+"?"+query || strings.Contains(query, "#") {
		return false
	}
	// ParseCallbackURL surfaces OAuth denials before checking state. Require
	// matching state on those too, so a stray request cannot abort this login.
	q, err := url.ParseQuery(query)
	if err != nil || subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(login.State)) != 1 {
		return false
	}
	for _, values := range q {
		if len(values) != 1 {
			return false
		}
	}
	if q.Has("error") {
		return q.Get("error") != "" && !q.Has("code")
	}
	_, err = canvasauth.ParseCallbackURL(raw, login.RedirectURI, login.State)
	return err == nil
}

// Keep OAuth state out of the opener's process arguments.
func browserRedirect(authURL string) string {
	dir := os.TempDir()
	if !filepath.IsAbs(dir) {
		return ""
	}
	f, err := os.CreateTemp(dir, "canvas-auth-*.html")
	if err != nil {
		return ""
	}
	_, err = fmt.Fprintf(f, `<!doctype html><meta name="referrer" content="no-referrer"><meta http-equiv="refresh" content="0;url=%s">`, html.EscapeString(authURL))
	if f.Close() != nil || err != nil {
		os.Remove(f.Name())
		return ""
	}
	return f.Name()
}

func openSystemBrowser(file string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("/usr/bin/open", file)
	case "linux":
		cmd = exec.Command("/usr/bin/gio", "open", file)
	default:
		return
	}
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	for _, key := range []string{"HOME", "DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "XAUTHORITY"} {
		if v, ok := os.LookupEnv(key); ok {
			cmd.Env = append(cmd.Env, key+"="+v)
		}
	}
	if cmd.Start() == nil {
		go cmd.Wait()
	}
}
