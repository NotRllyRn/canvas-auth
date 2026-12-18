//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	canvasauth "github.com/NotRllyRn/canvas-auth"
)

// Atomic local file staging and private 0600 file writes require POSIX permissions and linkat/sticky
// semantics (matching FileStore in the root package). Non-POSIX platforms support EnvStore API/CLI
// commands and safe local file reads.
const posixPrivateFilesSupported = false

func openRootDirNoSymlinks(isAbs bool, vol string, parts []string) (*os.Root, error) {
	start := "."
	if isAbs {
		start = vol + string(filepath.Separator)
	}
	cur, err := os.OpenRoot(start)
	if err != nil {
		return nil, err
	}
	curPath := start
	for _, part := range parts {
		before, statErr := cur.Lstat(part)
		if statErr != nil {
			_ = cur.Close()
			return nil, statErr
		}
		if before.Mode()&os.ModeSymlink != 0 {
			_ = cur.Close()
			return nil, fmt.Errorf("refusing to traverse symlink %q", filepath.Join(curPath, part))
		}
		if !before.IsDir() {
			_ = cur.Close()
			return nil, fmt.Errorf("%q is not a directory", filepath.Join(curPath, part))
		}
		next, openErr := cur.OpenRoot(part)
		_ = cur.Close()
		if openErr != nil {
			return nil, openErr
		}
		after, afterErr := next.Stat(".")
		if afterErr != nil || !os.SameFile(before, after) {
			_ = next.Close()
			return nil, fmt.Errorf("directory %q changed during traversal", filepath.Join(curPath, part))
		}
		cur = next
		curPath = filepath.Join(curPath, part)
	}
	return cur, nil
}

func openRegularFileNoFollow(path string, requirePrivate bool) (*os.File, os.FileInfo, error) {
	if requirePrivate {
		return nil, nil, canvasauth.ErrUnsupportedPlatform
	}
	isAbs, vol, dirParts, leaf, err := splitRawPath(path)
	if err != nil {
		return nil, nil, err
	}
	root, err := openRootDirNoSymlinks(isAbs, vol, dirParts)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = root.Close() }()

	before, lerr := root.Lstat(leaf)
	if lerr != nil {
		return nil, nil, lerr
	}
	if before.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("refusing to follow symlink %q", path)
	}
	if !before.Mode().IsRegular() {
		return nil, nil, usageError{msg: fmt.Sprintf("%q is not a regular file", path)}
	}
	f, err := root.OpenFile(leaf, os.O_RDONLY, 0)
	if err != nil {
		return nil, nil, err
	}
	after, err := validateOpenedRegularFile(f, path, false)
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !os.SameFile(before, after) {
		_ = f.Close()
		return nil, nil, fmt.Errorf("file %q changed during open", path)
	}
	return f, after, nil
}

func writeFileAtomic(_ string, _ writeFileOpts, _ func(io.Writer) error) error {
	return canvasauth.ErrUnsupportedPlatform
}

func writeFileInDirDynamic(_ string, _ writeFileOpts, _ func(io.Writer) (string, error)) (string, error) {
	return "", canvasauth.ErrUnsupportedPlatform
}
