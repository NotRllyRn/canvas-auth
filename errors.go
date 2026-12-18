package canvasauth

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const maxDiagnosticBodyBytes = 64 << 10 // 64 KiB cap for safe error parsing

var (
	// ErrNotLoggedIn indicates no credentials are stored yet.
	ErrNotLoggedIn = errors.New("canvasauth: not logged in")
	// ErrReauthRequired indicates stored credentials were rejected or revoked and interactive login is needed.
	ErrReauthRequired = errors.New("canvasauth: reauthentication required")
)

// AuthError describes an OAuth2 protocol or authorization failure without exposing secrets.
type AuthError struct {
	Op          string
	StatusCode  int
	Code        string
	Description string
	Err         error
}

func (e *AuthError) Error() string {
	var b strings.Builder
	b.WriteString("canvasauth: ")
	if e.Op != "" {
		b.WriteString(e.Op)
		b.WriteString(": ")
	}
	if e.Code != "" {
		b.WriteString(e.Code)
		if e.Description != "" {
			b.WriteString(": ")
			b.WriteString(e.Description)
		}
	} else if e.Description != "" {
		b.WriteString(e.Description)
	} else if e.StatusCode != 0 {
		fmt.Fprintf(&b, "HTTP %d", e.StatusCode)
	} else if e.Err != nil {
		b.WriteString(e.Err.Error())
	} else {
		b.WriteString("authentication failed")
	}
	if e.StatusCode != 0 && (e.Code != "" || e.Description != "") {
		fmt.Fprintf(&b, " (HTTP %d)", e.StatusCode)
	}
	return b.String()
}

func (e *AuthError) Unwrap() error {
	return e.Err
}

// APIError describes a non-2xx Canvas HTTP API response without exposing sensitive headers or URLs.
type APIError struct {
	Method    string
	Path      string
	Status    int
	RequestID string
	Message   string
}

func (e *APIError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "canvasauth: %s %s: HTTP %d", e.Method, e.Path, e.Status)
	if e.Message != "" {
		b.WriteString(": ")
		b.WriteString(e.Message)
	}
	if e.RequestID != "" {
		fmt.Fprintf(&b, " (request_id=%s)", e.RequestID)
	}
	return b.String()
}

// parseOAuthErrorBody extracts only standard non-secret OAuth error fields from a bounded response body.
func parseOAuthErrorBody(r io.Reader) (code, desc string) {
	if r == nil {
		return "", ""
	}
	data, err := io.ReadAll(io.LimitReader(r, maxDiagnosticBodyBytes))
	if err != nil || len(data) == 0 {
		return "", ""
	}
	var payload struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
		Message          string `json:"message"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return "", ""
	}
	desc = payload.ErrorDescription
	if desc == "" {
		desc = payload.Message
	}
	return strings.TrimSpace(payload.Error), strings.TrimSpace(desc)
}

func requestIDFromHeader(h http.Header) string {
	if h == nil {
		return ""
	}
	if v := h.Get("X-Request-Context-Id"); v != "" {
		return v
	}
	return h.Get("X-Request-Id")
}
