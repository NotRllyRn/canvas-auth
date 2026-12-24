package canvasauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	bundleVersion          = 1
	maxCredentialsFileSize = 1 << 20 // 1 MiB symmetry limit for credentials read/write
)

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
					return Session{}, errors.New("canvasauth: invalid bundle encoding")
				}
			}
		}
	}
	var env bundleEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return Session{}, errors.New("canvasauth: invalid bundle JSON")
	}
	if env.Version != bundleVersion {
		return Session{}, fmt.Errorf("canvasauth: unsupported bundle version %d", env.Version)
	}
	if env.Session.Empty() {
		return Session{}, ErrNotLoggedIn
	}
	return env.Session, nil
}

// IsCredentialBundle recognizes whole credential files and encoded bundles
// containing secrets, up to 2 MiB. It does not scan for embedded tokens.
func IsCredentialBundle(value string) bool {
	s := strings.TrimSpace(value)
	if len(s) == 0 || len(s) > 2*maxCredentialsFileSize || (s[0] != '{' && s[0] != 'e') {
		return false
	}
	session, err := DecodeBundle(s)
	return err == nil && (session.ClientSecret != "" || session.Token.AccessToken != "" || session.Token.RefreshToken != "")
}

// ctxLock is a cancelable single-holder in-process lock so waiters respect context deadlines.
type ctxLock struct {
	once sync.Once
	ch   chan struct{}
}

func (l *ctxLock) init() {
	l.once.Do(func() {
		l.ch = make(chan struct{}, 1)
	})
}

func (l *ctxLock) Lock(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	l.init()
	select {
	case l.ch <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-l.ch
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *ctxLock) Unlock() {
	<-l.ch
}

// MemoryStore stores a Session in process memory guarded by a cancelable lock.
type MemoryStore struct {
	lock    ctxLock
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

// String redacts stored session credentials.
func (m *MemoryStore) String() string { return "MemoryStore{<redacted>}" }

// GoString redacts stored session credentials for %#v formatting.
func (m *MemoryStore) GoString() string { return m.String() }

func (m *MemoryStore) Load(ctx context.Context) (Session, error) {
	if err := m.lock.Lock(ctx); err != nil {
		return Session{}, err
	}
	defer m.lock.Unlock()
	if !m.has || m.session.Empty() {
		return Session{}, ErrNotLoggedIn
	}
	return m.session, nil
}

func (m *MemoryStore) Update(ctx context.Context, fn func(*Session) error) error {
	if err := m.lock.Lock(ctx); err != nil {
		return err
	}
	defer m.lock.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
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
	lock    ctxLock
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

// String redacts stored session credentials.
func (e *EnvStore) String() string { return "EnvStore{<redacted>}" }

// GoString redacts stored session credentials for %#v formatting.
func (e *EnvStore) GoString() string { return e.String() }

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

func (e *EnvStore) Load(ctx context.Context) (Session, error) {
	if err := e.lock.Lock(ctx); err != nil {
		return Session{}, err
	}
	defer e.lock.Unlock()
	if err := e.ensureLoadedLocked(); err != nil {
		return Session{}, err
	}
	if e.session.Empty() {
		return Session{}, ErrNotLoggedIn
	}
	return e.session, nil
}

func (e *EnvStore) Update(ctx context.Context, fn func(*Session) error) error {
	if err := e.lock.Lock(ctx); err != nil {
		return err
	}
	defer e.lock.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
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
			return Session{}, errors.New("canvasauth: invalid CANVAS_TOKEN_EXPIRY (expected RFC3339)")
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
	lock ctxLock
}

// NewFileStore returns a FileStore targeting path.
func NewFileStore(path string) *FileStore {
	return &FileStore{Path: path}
}

// String formats FileStore without exposing credential contents.
func (f *FileStore) String() string { return "FileStore{<redacted>}" }

// LogValue prevents structured logging of misconfigured credential paths.
func (f *FileStore) LogValue() slog.Value { return slog.StringValue(f.String()) }

// GoString formats FileStore without exposing credential contents for %#v formatting.
func (f *FileStore) GoString() string { return f.String() }

func (f *FileStore) lockPath() string {
	return f.Path + ".lock"
}

// Reject misplaced bundles before the OS can echo them in a path error or
// create a lock file named after a secret.
func (f *FileStore) validatePath() error {
	if IsCredentialBundle(f.Path) {
		return errors.New("canvasauth: expected a file path, received a credential bundle")
	}
	if !fileStoreSupported {
		return ErrUnsupportedPlatform
	}
	return nil
}

func (f *FileStore) Load(ctx context.Context) (Session, error) {
	if err := f.validatePath(); err != nil {
		return Session{}, err
	}
	if err := f.lock.Lock(ctx); err != nil {
		return Session{}, err
	}
	defer f.lock.Unlock()
	return f.readFile()
}

// Update acquires both an in-process cancelable lock and a cross-process lock on a sibling lock file,
// loads the latest session from disk, invokes fn, and atomically writes the updated session
// on success. If fn returns an error, the on-disk file is untouched.
func (f *FileStore) Update(ctx context.Context, fn func(*Session) error) error {
	if err := f.validatePath(); err != nil {
		return err
	}
	if err := f.lock.Lock(ctx); err != nil {
		return err
	}
	defer f.lock.Unlock()

	dir := filepath.Dir(f.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("canvasauth: create config dir: %w", err)
	}
	lock, err := acquireFileLock(ctx, f.lockPath())
	if err != nil {
		return fmt.Errorf("canvasauth: acquire store lock: %w", err)
	}
	defer func() { _ = lock.Release() }()

	if err := ctx.Err(); err != nil {
		return err
	}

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
	file, err := openPrivateRegularFile(f.Path)
	if err != nil {
		return Session{}, err
	}
	defer func() { _ = file.Close() }()

	data, err := io.ReadAll(io.LimitReader(file, maxCredentialsFileSize+1))
	if err != nil {
		return Session{}, fmt.Errorf("canvasauth: read credentials: %w", err)
	}
	if len(data) > maxCredentialsFileSize {
		return Session{}, errors.New("canvasauth: credentials file exceeds size limit")
	}
	var env bundleEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return Session{}, errors.New("canvasauth: parse credentials JSON failed")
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
	if len(data) > maxCredentialsFileSize {
		return errors.New("canvasauth: serialized credentials exceed size limit")
	}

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

	return syncDir(dir)
}
