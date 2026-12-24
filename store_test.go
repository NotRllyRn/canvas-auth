package canvasauth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBundleCodecRoundTrip(t *testing.T) {
	t.Parallel()

	orig := Session{
		BaseURL:      "https://canvas.example.edu",
		ClientID:     "cid-1",
		ClientSecret: "csec-1",
		RedirectURI:  DefaultRedirectURI,
		Token: Token{
			AccessToken:  "acc-1",
			RefreshToken: "ref-1",
			TokenType:    "Bearer",
			Expiry:       time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC),
		},
		UserID:   7,
		UserName: "Ada",
	}

	encoded, err := EncodeBundle(orig)
	if err != nil {
		t.Fatalf("EncodeBundle: %v", err)
	}
	decoded, err := DecodeBundle(encoded)
	if err != nil {
		t.Fatalf("DecodeBundle: %v", err)
	}
	if decoded != orig {
		t.Fatalf("mismatch:\ngot  %+v\nwant %+v", decoded, orig)
	}

	rawJSON := `{"v":1,"session":{"base_url":"https://canvas.example.edu","client_id":"c","token":{"refresh_token":"r"}}}`
	got, err := DecodeBundle(rawJSON)
	if err != nil || got.Token.RefreshToken != "r" {
		t.Fatalf("raw JSON DecodeBundle failed: %+v, %v", got, err)
	}

	if _, err := DecodeBundle(`{"v":99,"session":{"base_url":"https://canvas.example.edu"}}`); err == nil {
		t.Fatal("expected unsupported version error")
	}
}

func TestEnvStoreBundleAndVars(t *testing.T) {
	t.Parallel()

	sess := Session{
		BaseURL:      "https://canvas.example.edu",
		ClientID:     "cid",
		ClientSecret: "csec",
		Token:        Token{AccessToken: "acc1", RefreshToken: "ref1"},
	}
	bundle, err := EncodeBundle(sess)
	if err != nil {
		t.Fatalf("EncodeBundle: %v", err)
	}

	store := NewEnvStore(func(k string) string {
		if k == "CANVAS_AUTH_BUNDLE" {
			return bundle
		}
		return ""
	})
	loaded, err := store.Load(context.Background())
	if err != nil || loaded.Token.AccessToken != "acc1" {
		t.Fatalf("Load bundle: %+v, %v", loaded, err)
	}

	if err := store.Update(context.Background(), func(s *Session) error {
		s.Token.AccessToken = "acc2"
		return nil
	}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	loaded2, err := store.Load(context.Background())
	if err != nil || loaded2.Token.AccessToken != "acc2" {
		t.Fatalf("expected updated in-memory token, got %q (err=%v)", loaded2.Token.AccessToken, err)
	}

	envMap := map[string]string{
		"CANVAS_DOMAIN":        "canvas.example.edu",
		"CANVAS_CLIENT_ID":     "cid2",
		"CANVAS_CLIENT_SECRET": "csec2",
		"CANVAS_REFRESH_TOKEN": "ref2",
	}
	varStore := NewEnvStore(func(k string) string { return envMap[k] })
	fromVars, err := varStore.Load(context.Background())
	if err != nil {
		t.Fatalf("Load vars: %v", err)
	}
	if fromVars.BaseURL != "https://canvas.example.edu" || fromVars.Token.RefreshToken != "ref2" {
		t.Fatalf("unexpected env vars session: %+v", fromVars)
	}
}

func TestFileStorePermissionsAtomicityAndConcurrency(t *testing.T) {
	if !fileStoreSupported {
		t.Skip("FileStore unsupported on this platform")
	}
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "credentials.json")
	store := NewFileStore(path)

	if _, err := store.Load(context.Background()); !errors.Is(err, ErrNotLoggedIn) {
		t.Fatalf("expected ErrNotLoggedIn, got %v", err)
	}

	err := store.Update(context.Background(), func(s *Session) error {
		s.BaseURL = "https://canvas.example.edu"
		s.ClientID = "cid"
		s.Token.AccessToken = "v0"
		s.Token.RefreshToken = "ref"
		return nil
	})
	if err != nil {
		t.Fatalf("initial Update: %v", err)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected 0600 perms, got %04o", perm)
		}
		dirInfo, err := os.Stat(filepath.Dir(path))
		if err != nil {
			t.Fatalf("Stat dir: %v", err)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Fatalf("expected 0700 dir perms, got %04o", perm)
		}
	}

	// Reject world-readable credentials file on Load.
	badPermPath := filepath.Join(dir, "world.json")
	if err := os.WriteFile(badPermPath, []byte(`{"v":1,"session":{"base_url":"https://canvas.example.edu","token":{"access_token":"a"}}}`), 0o644); err != nil {
		t.Fatalf("write badPermPath: %v", err)
	}
	_ = os.Chmod(badPermPath, 0o644)
	if _, err := NewFileStore(badPermPath).Load(context.Background()); err == nil {
		t.Fatal("expected Load to reject 0644 credentials file")
	}

	// Reject symlink credentials path on Load.
	symPath := filepath.Join(dir, "link.json")
	if err := os.Symlink(path, symPath); err == nil {
		if _, err := NewFileStore(symPath).Load(context.Background()); err == nil {
			t.Fatal("expected Load to reject symlink credentials file")
		}
	}

	// Callback failure leaves on-disk state intact.
	boom := errors.New("boom")
	if err := store.Update(context.Background(), func(s *Session) error {
		s.Token.AccessToken = "corrupted"
		return boom
	}); !errors.Is(err, boom) {
		t.Fatalf("expected boom, got %v", err)
	}
	got, err := store.Load(context.Background())
	if err != nil || got.Token.AccessToken != "v0" {
		t.Fatalf("state changed after failed update: %+v, %v", got, err)
	}

	// Concurrent in-process updates serialize cleanly.
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := store.Update(context.Background(), func(s *Session) error {
				s.UserID++
				return nil
			}); err != nil {
				t.Errorf("concurrent Update: %v", err)
			}
		}()
	}
	wg.Wait()

	final, err := store.Load(context.Background())
	if err != nil || final.UserID != 12 {
		t.Fatalf("expected UserID=12, got %d (err=%v)", final.UserID, err)
	}
}

func TestStoreLockRespectsContextDeadline(t *testing.T) {
	t.Parallel()

	store := NewMemoryStore(Session{
		BaseURL: "https://canvas.example.edu",
		Token:   Token{AccessToken: "a"},
	})
	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- store.Update(context.Background(), func(s *Session) error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	_, err := store.Load(ctx)
	close(release)
	<-done

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded waiting on store lock, got %v", err)
	}
}

func TestFileStoreCrossProcessLock(t *testing.T) {
	if !fileStoreSupported {
		t.Skip("FileStore unsupported on this platform")
	}
	if os.Getenv("CANVAS_AUTH_LOCK_HELPER") == "1" {
		path := os.Getenv("CANVAS_AUTH_LOCK_PATH")
		iters, _ := strconv.Atoi(os.Getenv("CANVAS_AUTH_LOCK_ITERS"))
		store := NewFileStore(path)
		for range iters {
			if err := store.Update(context.Background(), func(s *Session) error {
				s.BaseURL = "https://canvas.example.edu"
				s.UserID++
				return nil
			}); err != nil {
				t.Fatalf("helper update: %v", err)
			}
		}
		return
	}

	t.Parallel()

	path := filepath.Join(t.TempDir(), "credentials.json")
	const procs = 4
	const iters = 15

	var wg sync.WaitGroup
	errs := make(chan error, procs)
	for range procs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cmd := exec.Command(os.Args[0], "-test.run=^TestFileStoreCrossProcessLock$")
			cmd.Env = append(os.Environ(),
				"CANVAS_AUTH_LOCK_HELPER=1",
				"CANVAS_AUTH_LOCK_PATH="+path,
				"CANVAS_AUTH_LOCK_ITERS="+strconv.Itoa(iters),
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				errs <- errors.New(string(out) + ": " + err.Error())
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("subprocess failed: %v", err)
	}

	got, err := NewFileStore(path).Load(context.Background())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if want := int64(procs * iters); got.UserID != want {
		t.Fatalf("cross-process lock race: got %d increments, want %d", got.UserID, want)
	}
}

func TestFileStoreRejectsBundleAsPath(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, token := range []string{"fixture", strings.Repeat("fixture", 50)} {
		bundle, err := EncodeBundle(Session{BaseURL: "https://canvas.example.edu", Token: Token{AccessToken: token}})
		if err != nil {
			t.Fatal(err)
		}
		store := NewFileStore(bundle)
		var out strings.Builder
		slog.New(slog.NewJSONHandler(&out, nil)).Info("test", "store", store)
		if strings.Contains(fmt.Sprintf("%v %#v %s", store, store, out.String()), bundle) {
			t.Error("formatted store exposed bundle")
		}
		if _, err := store.Load(t.Context()); err == nil || errors.Is(err, ErrNotLoggedIn) || strings.Contains(err.Error(), bundle) {
			t.Error("load did not reject bundle path safely")
		}
		if err := store.Update(t.Context(), func(*Session) error { t.Error("unexpected update"); return nil }); err == nil || strings.Contains(err.Error(), bundle) {
			t.Error("update did not reject bundle path safely")
		}
	}
	if entries, err := os.ReadDir("."); err != nil || len(entries) > 0 {
		t.Error("file or lock created for bundle")
	}
}
