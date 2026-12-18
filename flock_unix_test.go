//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package canvasauth

import (
	"context"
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
