package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// rejectSymlinksInPath walks every component of path and rejects any existing symlink.
// On macOS, top-level OS symlinks (/var -> private/var, /tmp -> private/tmp) are permitted
// while all nested components remain strictly checked.
func rejectSymlinksInPath(path string, allowMissing bool) error {
	clean := filepath.Clean(path)
	if clean == "" || clean == "." {
		return nil
	}

	vol := filepath.VolumeName(clean)
	rest := strings.TrimPrefix(clean, vol)
	isAbs := filepath.IsAbs(clean)

	var cur string
	if isAbs {
		cur = vol + string(filepath.Separator)
		rest = strings.TrimLeft(rest, string(filepath.Separator))
	} else {
		cur = ""
	}
	if rest == "" {
		return nil
	}

	parts := strings.Split(rest, string(filepath.Separator))
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else if cur == vol+string(filepath.Separator) {
			cur = cur + part
		} else {
			cur = filepath.Join(cur, part)
		}

		if runtime.GOOS == "darwin" && isAbs && i == 0 && (cur == "/var" || cur == "/tmp") {
			continue
		}

		info, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				if allowMissing {
					return nil
				}
				return err
			}
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to traverse symlink %q", cur)
		}
	}
	return nil
}

// mkdirAllNoSymlinks creates missing directories along dir while rejecting any symlink component.
func mkdirAllNoSymlinks(dir string, perm os.FileMode) error {
	clean := filepath.Clean(dir)
	if clean == "" || clean == "." {
		return nil
	}
	if err := rejectSymlinksInPath(clean, true); err != nil {
		return err
	}

	vol := filepath.VolumeName(clean)
	rest := strings.TrimPrefix(clean, vol)
	isAbs := filepath.IsAbs(clean)

	var cur string
	if isAbs {
		cur = vol + string(filepath.Separator)
		rest = strings.TrimLeft(rest, string(filepath.Separator))
	}
	if rest == "" {
		return nil
	}

	parts := strings.Split(rest, string(filepath.Separator))
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else if cur == vol+string(filepath.Separator) {
			cur = cur + part
		} else {
			cur = filepath.Join(cur, part)
		}

		if runtime.GOOS == "darwin" && isAbs && i == 0 && (cur == "/var" || cur == "/tmp") {
			continue
		}

		info, err := os.Lstat(cur)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing to traverse symlink %q", cur)
			}
			if !info.IsDir() {
				return fmt.Errorf("%q is not a directory", cur)
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if mkErr := os.Mkdir(cur, perm); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			return mkErr
		}
	}
	return nil
}

func openRegularFileNoFollow(path string, requirePrivate bool) (*os.File, os.FileInfo, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil, usageError{msg: "file path is empty"}
	}
	clean := filepath.Clean(path)
	if err := rejectSymlinksInPath(clean, false); err != nil {
		return nil, nil, err
	}
	f, err := openRegularNoFollowOS(clean)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, usageError{msg: fmt.Sprintf("%q is not a regular file", path)}
	}
	if requirePrivate && runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		_ = f.Close()
		return nil, nil, fmt.Errorf("secret file %q permissions %04o are too permissive (require 0600)", path, info.Mode().Perm())
	}
	return f, info, nil
}

func createTempFileWithMode(dir string, mode os.FileMode) (*os.File, error) {
	var rnd [8]byte
	for range 16 {
		if _, err := rand.Read(rnd[:]); err != nil {
			return nil, err
		}
		name := filepath.Join(dir, ".canvas-auth-out-"+hex.EncodeToString(rnd[:])+".tmp")
		// Rely on OS umask for non-private files (0o666) instead of Chmod(0o644) so private umasks are preserved.
		f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, mode)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	return nil, errors.New("failed to allocate unique temporary file")
}

func writeFileAtomic(destPath string, private bool, force bool, writeFn func(io.Writer) error) error {
	if destPath == "" || strings.HasSuffix(destPath, string(filepath.Separator)) {
		return usageError{msg: "output path must name a file"}
	}
	destPath = filepath.Clean(destPath)
	if destPath == "." || destPath == ".." || destPath == string(filepath.Separator) {
		return usageError{msg: "output path must name a file"}
	}
	if err := rejectSymlinksInPath(destPath, true); err != nil {
		return err
	}
	if info, err := os.Lstat(destPath); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite non-regular file %q", destPath)
		}
		if !force {
			return fmt.Errorf("refusing to overwrite existing file %q; pass --force to overwrite", destPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	dir := filepath.Dir(destPath)
	dirPerm := os.FileMode(0o755)
	fileMode := os.FileMode(0o666)
	if private {
		dirPerm = 0o700
		fileMode = 0o600
	}
	if err := mkdirAllNoSymlinks(dir, dirPerm); err != nil {
		return err
	}

	tmp, err := createTempFileWithMode(dir, fileMode)
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	removeTmp := true
	defer func() {
		if removeTmp {
			_ = os.Remove(tmpName)
		}
	}()

	if err := writeFn(tmp); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	if err := rejectSymlinksInPath(destPath, true); err != nil {
		return err
	}

	if !force {
		// os.Link is atomic and fails with ErrExist if destPath already exists, preventing overwrite races.
		if err := os.Link(tmpName, destPath); err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("refusing to overwrite existing file %q; pass --force to overwrite", destPath)
			}
			return err
		}
		// Keep removeTmp=true so the temporary hardlink is unlinked after destPath is linked.
		return nil
	}

	if info, err := os.Lstat(destPath); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to overwrite non-regular file %q", destPath)
	}
	if err := os.Rename(tmpName, destPath); err != nil {
		return err
	}
	removeTmp = false
	return nil
}

func isSamePathOrFile(a, b string) bool {
	if strings.TrimSpace(a) == "" || strings.TrimSpace(b) == "" {
		return false
	}
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	if errA == nil && errB == nil && filepath.Clean(absA) == filepath.Clean(absB) {
		return true
	}
	fiA, errA := os.Lstat(a)
	fiB, errB := os.Lstat(b)
	if errA == nil && errB == nil && os.SameFile(fiA, fiB) {
		return true
	}
	return false
}
