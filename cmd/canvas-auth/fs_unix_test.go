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
	if err := writeFileAtomic(outPath, writeFileOpts{}, func(w io.Writer) error {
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

func TestOpenRegularNoFollowRejectsFIFOAndSymlinkDotDot(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	fifo := filepath.Join(tmp, "named.pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if f, _, err := openRegularFileNoFollow(fifo, false); err == nil {
		_ = f.Close()
		t.Fatalf("expected FIFO to be rejected")
	}

	outside := t.TempDir()
	realFile := filepath.Join(tmp, "real.txt")
	if err := os.WriteFile(realFile, []byte("ok"), 0o600); err != nil {
		t.Fatalf("write real: %v", err)
	}
	symDir := filepath.Join(tmp, "sym")
	if err := os.Symlink(outside, symDir); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	// Must reject raw symlink component even when followed by "..".
	if f, _, err := openRegularFileNoFollow(symDir+string(filepath.Separator)+".."+string(filepath.Separator)+"real.txt", false); err == nil {
		_ = f.Close()
		t.Fatalf("expected symlink/.. traversal to be rejected")
	}
}

func TestIsPipeFileDistinguishesPipesFromLogFiles(t *testing.T) {
	t.Parallel()

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer func() { _ = r.Close(); _ = w.Close() }()
	if !isPipeFile(w) {
		t.Fatalf("expected pipe writer to be detected as pipe")
	}

	logFile := filepath.Join(t.TempDir(), "output.log")
	f, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("open logFile: %v", err)
	}
	defer func() { _ = f.Close() }()
	if isPipeFile(f) {
		t.Fatalf("regular 0644 log file must NOT be treated as a safe pipe")
	}
}
