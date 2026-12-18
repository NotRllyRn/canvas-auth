package canvasauth

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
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

	// Raw versioned JSON also accepted.
	rawJSON := `{"v":1,"session":{"base_url":"https://canvas.example.edu","client_id":"c","token":{"refresh_token":"r"}}}`
	got, err := DecodeBundle(rawJSON)
	if err != nil || got.Token.RefreshToken != "r" {
		t.Fatalf("raw JSON DecodeBundle failed: %+v, %v", got, err)
	}

	// Unsupported version rejected.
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

	// Update persists in process memory.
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

	// Individual env vars fallback.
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

	// Concurrent in-process updates serialize cleanly (count via UserID).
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

func TestFileStoreCrossProcessLock(t *testing.T) {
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
