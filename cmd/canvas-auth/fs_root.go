//go:build !linux

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	canvasauth "github.com/NotRllyRn/canvas-auth"
)

func openRootDirNoSymlinks(isAbs bool, vol string, parts []string, allowCreate bool, dirPerm os.FileMode) (*os.Root, error) {
	start := "."
	if isAbs {
		start = vol + string(filepath.Separator)
	}
	cur, err := os.OpenRoot(start)
	if err != nil {
		return nil, err
	}
	curPath := start
	for i, part := range parts {
		if runtime.GOOS == "darwin" && isAbs && i == 0 && (part == "var" || part == "tmp") {
			_ = cur.Close()
			priv := filepath.Join("/private", part)
			cur, err = os.OpenRoot(priv)
			if err != nil {
				return nil, err
			}
			curPath = priv
			continue
		}
		before, statErr := cur.Lstat(part)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) && allowCreate {
				if mkErr := cur.Mkdir(part, dirPerm); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
					_ = cur.Close()
					return nil, mkErr
				}
				before, statErr = cur.Lstat(part)
			}
			if statErr != nil {
				_ = cur.Close()
				return nil, statErr
			}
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
	if requirePrivate && !posixPrivateFilesSupported {
		return nil, nil, canvasauth.ErrUnsupportedPlatform
	}
	isAbs, vol, dirParts, leaf, err := splitRawPath(path)
	if err != nil {
		return nil, nil, err
	}
	root, err := openRootDirNoSymlinks(isAbs, vol, dirParts, false, 0)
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
	f, err := root.OpenFile(leaf, regularFileReadFlags, 0)
	if err != nil {
		return nil, nil, err
	}
	after, err := validateOpenedRegularFile(f, path, requirePrivate)
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	// Verify opened fd matches the exact non-symlink regular file that Lstat checked.
	if !os.SameFile(before, after) {
		_ = f.Close()
		return nil, nil, fmt.Errorf("file %q changed during open", path)
	}
	return f, after, nil
}
