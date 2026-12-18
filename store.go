package canvasauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const bundleVersion = 1

// Store persists and transactionally updates a Canvas OAuth Session.
// Implementations must serialize concurrent Update calls so refresh rotations
// cannot race and overwrite newer credentials.
type Store interface {
	Load(ctx context.Context) (Session, error)
	Update(ctx context.Context, fn func(*Session) error) error
}

type bundleEnvelope struct {
	Version int     `json:"v"`
	Session Session `json:"session"`
}

// EncodeBundle encodes a Session as a compact base64url versioned JSON string suitable for a single CI secret.
func EncodeBundle(s Session) (string, error) {
	if s.Empty() {
		return "", ErrNotLoggedIn
	}
	raw, err := json.Marshal(bundleEnvelope{
		Version: bundleVersion,
		Session: s,
	})
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeBundle decodes a bundle created by EncodeBundle (also accepts standard base64 or raw versioned JSON).
func DecodeBundle(bundle string) (Session, error) {
	s := strings.TrimSpace(bundle)
	if s == "" {
		return Session{}, ErrNotLoggedIn
	}
	var raw []byte
	if strings.HasPrefix(s, "{") {
		raw = []byte(s)
	} else {
		var err error
		if raw, err = base64.RawURLEncoding.DecodeString(s); err != nil {
			if raw, err = base64.URLEncoding.DecodeString(s); err != nil {
				if raw, err = base64.StdEncoding.DecodeString(s); err != nil {
					return Session{}, fmt.Errorf("canvasauth: decode bundle: %w", err)
				}
			}
		}
	}
	var env bundleEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return Session{}, fmt.Errorf("canvasauth: invalid bundle JSON: %w", err)
	}
	if env.Version != bundleVersion {
		return Session{}, fmt.Errorf("canvasauth: unsupported bundle version %d", env.Version)
	}
	if env.Session.Empty() {
		return Session{}, ErrNotLoggedIn
	}
	return env.Session, nil
}

// MemoryStore stores a Session in process memory guarded by a mutex.
type MemoryStore struct {
	mu      sync.Mutex
	session Session
	has     bool
}

// NewMemoryStore initializes a MemoryStore with an optional initial Session.
func NewMemoryStore(initial Session) *MemoryStore {
	return &MemoryStore{
		session: initial,
		has:     !initial.Empty(),
	}
}

func (m *MemoryStore) Load(_ context.Context) (Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.has || m.session.Empty() {
		return Session{}, ErrNotLoggedIn
	}
	return m.session, nil
}

func (m *MemoryStore) Update(_ context.Context, fn func(*Session) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	draft := m.session
	if !m.has {
		draft = Session{}
	}
	if err := fn(&draft); err != nil {
		return err
	}
	m.session = draft
	m.has = !draft.Empty()
	return nil
}

// EnvStore loads an initial Session from environment variables (CANVAS_AUTH_BUNDLE or
// individual CANVAS_* variables) and keeps subsequent token refreshes in process memory.
type EnvStore struct {
	mu      sync.Mutex
	getenv  func(string) string
	loaded  bool
	session Session
	loadErr error
}

// NewEnvStore creates an EnvStore reading from getenv (defaults to os.Getenv).
func NewEnvStore(getenv func(string) string) *EnvStore {
	if getenv == nil {
		getenv = os.Getenv
	}
	return &EnvStore{getenv: getenv}
}

func (e *EnvStore) ensureLoadedLocked() error {
	if e.loaded {
		return e.loadErr
	}
	e.loaded = true
	sess, err := sessionFromEnv(e.getenv)
	if err != nil {
		e.loadErr = err
		return err
	}
	e.session = sess
	return nil
}

func (e *EnvStore) Load(_ context.Context) (Session, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.ensureLoadedLocked(); err != nil {
		return Session{}, err
	}
	if e.session.Empty() {
		return Session{}, ErrNotLoggedIn
	}
	return e.session, nil
}

func (e *EnvStore) Update(_ context.Context, fn func(*Session) error) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	err := e.ensureLoadedLocked()
	if err != nil && !errors.Is(err, ErrNotLoggedIn) {
		return err
	}
	draft := e.session
	if err := fn(&draft); err != nil {
		return err
	}
	e.session = draft
	e.loadErr = nil
	return nil
}

func sessionFromEnv(getenv func(string) string) (Session, error) {
	if bundle := strings.TrimSpace(getenv("CANVAS_AUTH_BUNDLE")); bundle != "" {
		return DecodeBundle(bundle)
	}
	baseURL := strings.TrimSpace(getenv("CANVAS_BASE_URL"))
	if baseURL == "" {
		if domain := strings.TrimSpace(getenv("CANVAS_DOMAIN")); domain != "" {
			host, err := normalizeDomain(domain)
			if err != nil {
				return Session{}, err
			}
			baseURL = "https://" + host
		}
	}
	clientID := strings.TrimSpace(getenv("CANVAS_CLIENT_ID"))
	clientSecret := getenv("CANVAS_CLIENT_SECRET")
	refreshToken := strings.TrimSpace(getenv("CANVAS_REFRESH_TOKEN"))
	accessToken := strings.TrimSpace(getenv("CANVAS_ACCESS_TOKEN"))
	redirectURI := strings.TrimSpace(getenv("CANVAS_REDIRECT_URI"))
	expiresRaw := strings.TrimSpace(getenv("CANVAS_TOKEN_EXPIRY"))

	if baseURL == "" && accessToken == "" && refreshToken == "" {
		return Session{}, ErrNotLoggedIn
	}
	var expiry time.Time
	if expiresRaw != "" {
		parsed, err := time.Parse(time.RFC3339, expiresRaw)
		if err != nil {
			return Session{}, fmt.Errorf("canvasauth: invalid CANVAS_TOKEN_EXPIRY: %w", err)
		}
		expiry = parsed.UTC()
	}
	return Session{
		BaseURL:      strings.TrimRight(baseURL, "/"),
		ClientID:     clientID,
		ClientSecret: clientSecret,
		RedirectURI:  redirectURI,
		Token: Token{
			AccessToken:  accessToken,
			RefreshToken: refreshToken,
			TokenType:    "Bearer",
			Expiry:       expiry,
		},
	}, nil
}

// DefaultCredentialsPath returns the default user-scoped path for stored Canvas credentials.
func DefaultCredentialsPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "canvas-auth", "credentials.json"), nil
}

// FileStore persists a Session in a 0600 JSON file with atomic writes and cross-process locking.
type FileStore struct {
	Path string
	mu   sync.Mutex
}

// NewFileStore returns a FileStore targeting path.
func NewFileStore(path string) *FileStore {
	return &FileStore{Path: path}
}

func (f *FileStore) lockPath() string {
	return f.Path + ".lock"
}

func (f *FileStore) Load(ctx context.Context) (Session, error) {
	if err := ctx.Err(); err != nil {
		return Session{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.readFile()
}

// Update acquires both an in-process mutex and a cross-process lock on a sibling lock file,
// loads the latest session from disk, invokes fn, and atomically writes the updated session
// on success. If fn returns an error, the on-disk file is untouched.
func (f *FileStore) Update(ctx context.Context, fn func(*Session) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	dir := filepath.Dir(f.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("canvasauth: create config dir: %w", err)
	}
	lock, err := acquireFileLock(ctx, f.lockPath())
	if err != nil {
		return fmt.Errorf("canvasauth: acquire store lock: %w", err)
	}
	defer func() { _ = lock.Release() }()

	current, err := f.readFile()
	if err != nil && !errors.Is(err, ErrNotLoggedIn) {
		return err
	}
	draft := current
	if err := fn(&draft); err != nil {
		return err
	}
	return f.writeFileAtomic(dir, draft)
}

func (f *FileStore) readFile() (Session, error) {
	data, err := os.ReadFile(f.Path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Session{}, ErrNotLoggedIn
		}
		return Session{}, fmt.Errorf("canvasauth: read credentials: %w", err)
	}
	var env bundleEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return Session{}, fmt.Errorf("canvasauth: parse credentials: %w", err)
	}
	if env.Version != bundleVersion {
		return Session{}, fmt.Errorf("canvasauth: unsupported credentials version %d", env.Version)
	}
	if env.Session.Empty() {
		return Session{}, ErrNotLoggedIn
	}
	return env.Session, nil
}

func (f *FileStore) writeFileAtomic(dir string, s Session) error {
	data, err := json.MarshalIndent(bundleEnvelope{
		Version: bundleVersion,
		Session: s,
	}, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".canvas-auth-*.tmp")
	if err != nil {
		return fmt.Errorf("canvasauth: create temp credentials: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	// Lock down permissions BEFORE writing secret material to disk.
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("canvasauth: chmod temp credentials: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("canvasauth: write temp credentials: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("canvasauth: sync temp credentials: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("canvasauth: close temp credentials: %w", err)
	}
	if err := os.Rename(tmpName, f.Path); err != nil {
		return fmt.Errorf("canvasauth: rename credentials: %w", err)
	}
	cleanup = false

	// Best-effort directory sync for durability across power loss.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
