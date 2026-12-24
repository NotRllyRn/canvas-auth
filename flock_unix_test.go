//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package canvasauth

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestFileStoreRejectsFIFOWithoutBlocking(t *testing.T) {
	t.Parallel()

	fifoPath := filepath.Join(t.TempDir(), "creds.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, err := NewFileStore(fifoPath).Load(ctx)
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected FIFO credentials path to be rejected")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("FileStore.Load blocked on FIFO credentials path")
	}
}

func TestFileStoreUpdateRejectsUnsafeLock(t *testing.T) {
	t.Parallel()

	for _, kind := range []string{"symlink", "fifo", "permissive"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "credentials.json")
			lockPath, target := path+".lock", path+".target"
			const original = "untouched"
			switch kind {
			case "symlink":
				if err := os.WriteFile(target, []byte(original), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, lockPath); err != nil {
					t.Fatal(err)
				}
			case "permissive":
				if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(lockPath, 0o644); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := syscall.Mkfifo(lockPath, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				done <- NewFileStore(path).Update(ctx, func(s *Session) error {
					s.Token.AccessToken = "test-token"
					return nil
				})
			}()
			select {
			case err := <-done:
				if err == nil || errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("Update returned %v, expected lock rejection", err)
				}
			case <-time.After(500 * time.Millisecond):
				t.Fatal("Update blocked on lock path")
			}
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("credentials path changed, Lstat error: %v", err)
			}
			if kind == "symlink" {
				if got, err := os.ReadFile(target); err != nil || string(got) != original {
					t.Errorf("symlink target changed, read %q, error %v", got, err)
				}
			}
		})
	}
}
