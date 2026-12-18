//go:build !linux

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

func openRootDirNoSymlinks(isAbs bool, vol string, parts []string, allowCreate bool, dirPerm os.FileMode) (*os.Root, string, error) {
	start := "."
	if isAbs {
		start = vol + string(filepath.Separator)
	}
	cur, err := os.OpenRoot(start)
	if err != nil {
		return nil, "", err
	}
	curPath := start
	for i, part := range parts {
		if runtime.GOOS == "darwin" && isAbs && i == 0 && (part == "var" || part == "tmp") {
			_ = cur.Close()
			priv := filepath.Join("/private", part)
			cur, err = os.OpenRoot(priv)
			if err != nil {
				return nil, "", err
			}
			curPath = priv
			continue
		}
		if part == ".." {
			nextPath := filepath.Join(curPath, "..")
			_ = cur.Close()
			cur, err = os.OpenRoot(nextPath)
			if err != nil {
				return nil, "", err
			}
			curPath = nextPath
			continue
		}
		info, statErr := cur.Lstat(part)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) && allowCreate {
				if mkErr := cur.Mkdir(part, dirPerm); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
					_ = cur.Close()
					return nil, "", mkErr
				}
				info, statErr = cur.Lstat(part)
			}
			if statErr != nil {
				_ = cur.Close()
				return nil, "", statErr
			}
		}
		if info.Mode()&os.ModeSymlink != 0 {
			_ = cur.Close()
			return nil, "", fmt.Errorf("refusing to traverse symlink %q", filepath.Join(curPath, part))
		}
		if !info.IsDir() {
			_ = cur.Close()
			return nil, "", fmt.Errorf("%q is not a directory", filepath.Join(curPath, part))
		}
		next, openErr := cur.OpenRoot(part)
		_ = cur.Close()
		if openErr != nil {
			return nil, "", openErr
		}
		cur = next
		curPath = filepath.Join(curPath, part)
	}
	return cur, curPath, nil
}

func openRegularFileNoFollow(path string, requirePrivate bool) (*os.File, os.FileInfo, error) {
	isAbs, vol, dirParts, leaf, err := splitRawPath(path)
	if err != nil {
		return nil, nil, err
	}
	root, _, err := openRootDirNoSymlinks(isAbs, vol, dirParts, false, 0)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = root.Close() }()

	if info, lerr := root.Lstat(leaf); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("refusing to follow symlink %q", path)
	}
	f, err := root.OpenFile(leaf, os.O_RDONLY|osNoFollowFlag|osNonBlockFlag, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := validateOpenedRegularFile(f, path, requirePrivate)
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, info, nil
}

func checkLeafInRoot(root *os.Root, dirPath, leaf string, opts writeFileOpts, displayPath string) error {
	if err := validateSingleLeaf(leaf); err != nil {
		return err
	}
	full := filepath.Join(dirPath, leaf)
	if isProtectedByPath(displayPath, opts.protectedPaths) || isProtectedByPath(full, opts.protectedPaths) {
		return usageError{msg: "refusing to overwrite active credentials store file"}
	}
	info, err := root.Lstat(leaf)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if isProtectedByFileInfo(info, opts.protectedPaths) {
		return usageError{msg: "refusing to overwrite active credentials store file"}
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to overwrite non-regular file %q", displayPath)
	}
	if !opts.force {
		return fmt.Errorf("refusing to overwrite existing file %q; pass --force to overwrite (%w)", displayPath, errOverwriteRefused)
	}
	return nil
}

func createTempFileInRoot(root *os.Root, mode os.FileMode) (*os.File, string, error) {
	for range 16 {
		name, err := randomTempName()
		if err != nil {
			return nil, "", err
		}
		f, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL|osNoFollowFlag, mode)
		if err == nil {
			return f, name, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, "", err
		}
	}
	return nil, "", errors.New("failed to allocate unique temporary file")
}

func writeFileAtomic(destPath string, opts writeFileOpts, writeFn func(io.Writer) error) error {
	isAbs, vol, dirParts, leaf, err := splitRawPath(destPath)
	if err != nil {
		return err
	}
	if isProtectedByPath(destPath, opts.protectedPaths) {
		return usageError{msg: "refusing to overwrite active credentials store file"}
	}
	dirPerm := os.FileMode(0o755)
	fileMode := os.FileMode(0o666)
	if opts.private {
		dirPerm = 0o700
		fileMode = 0o600
	}
	root, dirPath, err := openRootDirNoSymlinks(isAbs, vol, dirParts, true, dirPerm)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	if err := checkLeafInRoot(root, dirPath, leaf, opts, destPath); err != nil {
		return err
	}

	if !opts.force {
		f, err := root.OpenFile(leaf, os.O_WRONLY|os.O_CREATE|os.O_EXCL|osNoFollowFlag, fileMode)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("refusing to overwrite existing file %q; pass --force to overwrite (%w)", destPath, errOverwriteRefused)
			}
			return err
		}
		cleanup := true
		defer func() {
			if cleanup {
				_ = root.Remove(leaf)
			}
		}()
		if err := writeFn(f); err != nil {
			_ = f.Close()
			return err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		cleanup = false
		return nil
	}

	tmp, tmpName, err := createTempFileInRoot(root, fileMode)
	if err != nil {
		return err
	}
	removeTmp := true
	defer func() {
		if removeTmp {
			_ = root.Remove(tmpName)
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
	if err := checkLeafInRoot(root, dirPath, leaf, opts, destPath); err != nil {
		return err
	}
	if err := os.Rename(filepath.Join(dirPath, tmpName), filepath.Join(dirPath, leaf)); err != nil {
		return err
	}
	removeTmp = false
	return nil
}

func writeFileInDirDynamic(outDir string, opts writeFileOpts, writeAndNameFn func(io.Writer) (string, error)) (string, error) {
	isAbs, vol, dirParts, err := splitRawDir(outDir)
	if err != nil {
		return "", err
	}
	dirPerm := os.FileMode(0o755)
	fileMode := os.FileMode(0o666)
	if opts.private {
		dirPerm = 0o700
		fileMode = 0o600
	}
	root, dirPath, err := openRootDirNoSymlinks(isAbs, vol, dirParts, true, dirPerm)
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()

	tmp, tmpName, err := createTempFileInRoot(root, fileMode)
	if err != nil {
		return "", err
	}
	removeTmp := true
	defer func() {
		if removeTmp {
			_ = root.Remove(tmpName)
		}
	}()

	leaf, err := writeAndNameFn(tmp)
	if err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}

	destPath := filepath.Join(outDir, leaf)
	if err := checkLeafInRoot(root, dirPath, leaf, opts, destPath); err != nil {
		return "", err
	}
	if !opts.force {
		if err := os.Link(filepath.Join(dirPath, tmpName), filepath.Join(dirPath, leaf)); err != nil {
			if errors.Is(err, os.ErrExist) {
				return "", fmt.Errorf("refusing to overwrite existing file %q; pass --force to overwrite (%w)", destPath, errOverwriteRefused)
			}
			return "", err
		}
		return destPath, nil
	}
	if err := os.Rename(filepath.Join(dirPath, tmpName), filepath.Join(dirPath, leaf)); err != nil {
		return "", err
	}
	removeTmp = false
	return destPath, nil
}
