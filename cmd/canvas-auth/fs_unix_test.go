//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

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
	if f, _, err := openRegularFileNoFollow(symDir+string(filepath.Separator)+".."+string(filepath.Separator)+"real.txt", false); err == nil {
		_ = f.Close()
		t.Fatalf("expected symlink/.. traversal to be rejected")
	}
}

func TestStagingDirOwnership(t *testing.T) {
	const me = 501
	for _, tc := range []struct {
		mode  os.FileMode
		owner uint32
		want  bool
	}{
		{os.ModeSticky | 0o777, 502, false},
		{os.ModeSticky | 0o777, 0, true},
		{os.ModeSticky | 0o777, me, true},
		{0o755, me, true},
		{0o775, me, false},
		{0o755, 502, false},
	} {
		if got := safeStagingDir(tc.mode, tc.owner, me); got != tc.want {
			t.Errorf("mode %v, owner %d: got %v, want %v", tc.mode, tc.owner, got, tc.want)
		}
	}
}

func TestLocalBackslashFilename(t *testing.T) {
	path := filepath.Join(t.TempDir(), `notes\`)
	if err := writeFileAtomic(path, writeFileOpts{}, func(w io.Writer) error {
		_, err := io.WriteString(w, "ok")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	f, _, err := openRegularFileNoFollow(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if data, err := io.ReadAll(f); err != nil || string(data) != "ok" {
		t.Fatalf("got %q, %v", data, err)
	}
}
