//go:build unix

package main

import (
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestDownloadPreservesPrivateUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)

	outPath := filepath.Join(t.TempDir(), "private-dl.bin")
	if err := writeFileAtomic(outPath, false, false, func(w io.Writer) error {
		_, err := io.WriteString(w, "homework")
		return err
	}); err != nil {
		t.Fatalf("writeFileAtomic: %v", err)
	}
	fi, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("download overrode umask 077: got perm %04o", fi.Mode().Perm())
	}
}

func TestOpenRegularNoFollowRejectsFIFOWithoutBlocking(t *testing.T) {
	t.Parallel()

	fifo := filepath.Join(t.TempDir(), "named.pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	f, _, err := openRegularFileNoFollow(fifo, false)
	if err == nil {
		_ = f.Close()
		t.Fatalf("expected FIFO to be rejected")
	}
}
