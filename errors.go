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
	// ErrUnsupportedPlatform indicates FileStore cannot enforce private permissions or OS-managed locking on this OS.
	ErrUnsupportedPlatform = errors.New("canvasauth: file store unsupported on this platform; use EnvStore or MemoryStore")
)

// knownOAuthErrors maps allowlisted RFC 6749 OAuth2 error codes to fixed non-secret descriptions
// so provider error responses can never echo credentials or tokens into logs.
var knownOAuthErrors = map[string]string{
	"invalid_request":           "invalid OAuth request",
	"invalid_client":            "invalid OAuth client",
	"invalid_grant":             "authorization grant is invalid or expired",
	"unauthorized_client":       "OAuth client is not authorized",
	"unsupported_grant_type":    "unsupported OAuth grant type",
	"invalid_scope":             "requested OAuth scope is invalid",
	"access_denied":             "authorization denied",
	"server_error":              "OAuth server error",
	"temporarily_unavailable":   "OAuth server temporarily unavailable",
	"unsupported_response_type": "unsupported OAuth response type",
}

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

// APIError describes a non-2xx Canvas HTTP API response without exposing sensitive headers,
// URLs, or untrusted server metadata in Error(). Inspect Method, Path and RequestID explicitly only in trusted contexts.
type APIError struct {
	Method    string
	Path      string
	Status    int
	RequestID string
	Message   string
}

// GoString keeps private response details out of debug output.
func (e *APIError) GoString() string { return e.Error() }

func (e *APIError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "canvasauth: HTTP %d", e.Status)
	if e.Message != "" {
		b.WriteString(": ")
		b.WriteString(e.Message)
	}
	return b.String()
}

// parseOAuthErrorBody extracts only allowlisted RFC 6749 error codes with fixed descriptions
// so untrusted provider bodies cannot echo secrets into logs or error messages.
func parseOAuthErrorBody(r io.Reader) (code, desc string) {
	if r == nil {
		return "", ""
	}
	data, err := io.ReadAll(io.LimitReader(r, maxDiagnosticBodyBytes))
	if err != nil || len(data) == 0 {
		return "", ""
	}
	var payload struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return "", ""
	}
	return sanitizeOAuthErrorCode(payload.Error)
}

func sanitizeOAuthErrorCode(raw string) (code, desc string) {
	c := strings.ToLower(strings.TrimSpace(raw))
	if c == "" {
		return "", ""
	}
	if fixed, ok := knownOAuthErrors[c]; ok {
		return c, fixed
	}
	return "oauth_error", "OAuth provider returned an error"
}

func requestIDFromHeader(h http.Header) string {
	if h == nil {
		return ""
	}
	v := h.Get("X-Request-Context-Id")
	if v == "" {
		v = h.Get("X-Request-Id")
	}
	return sanitizeRequestID(v)
}

func sanitizeRequestID(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 128 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == ':'
		if !ok {
			return ""
		}
	}
	return s
}
