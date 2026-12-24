//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package canvasauth

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

const fileStoreSupported = true

type fileLock struct {
	f *os.File
}

func acquireFileLock(ctx context.Context, lockPath string) (*fileLock, error) {
	f, err := openPrivateFile(lockPath, os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, err
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return &fileLock{f: f}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			_ = f.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, ctx.Err()
		case <-time.After(15 * time.Millisecond):
		}
	}
}

func (l *fileLock) Release() error {
	if l == nil || l.f == nil {
		return nil
	}
	errUnlock := syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)
	errClose := l.f.Close()
	l.f = nil
	if errUnlock != nil {
		return errUnlock
	}
	return errClose
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("canvasauth: open config dir for sync: %w", err)
	}
	errSync := d.Sync()
	errClose := d.Close()
	if errSync != nil && !errors.Is(errSync, syscall.EINVAL) && !errors.Is(errSync, syscall.EROFS) {
		return fmt.Errorf("canvasauth: sync config dir: %w", errSync)
	}
	return errClose
}

func openPrivateRegularFile(path string) (*os.File, error) {
	return openPrivateFile(path, os.O_RDONLY)
}

func openPrivateFile(path string, flags int) (*os.File, error) {
	// O_NONBLOCK prevents blocking indefinitely if path is a FIFO/named pipe before f.Stat().
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		if flags&os.O_CREATE == 0 && errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotLoggedIn
		}
		if errors.Is(err, syscall.ELOOP) {
			return nil, errors.New("canvasauth: expected a regular file without symlinks")
		}
		return nil, fmt.Errorf("canvasauth: open private file: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("canvasauth: stat private file: %w", err)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("canvasauth: expected a regular file without symlinks")
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		_ = f.Close()
		return nil, fmt.Errorf("canvasauth: private file permissions %04o are too permissive (require 0600)", perm)
	}
	return f, nil
}
