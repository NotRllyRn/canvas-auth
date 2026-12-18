//go:build !linux

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	canvasauth "github.com/NotRllyRn/canvas-auth"
)

func openRootDirNoSymlinks(isAbs bool, vol string, parts []string, allowCreate bool, dirPerm os.FileMode) (*os.Root, error) {
	start := "."
	if isAbs {
		start = vol + string(filepath.Separator)
	} else {
		// Consume any leading ".." segments as the starting root; reject ".." after descending
		// so we never re-resolve an already-traversed path by pathname.
		var lead []string
		for len(parts) > 0 && parts[0] == ".." {
			lead = append(lead, "..")
			parts = parts[1:]
		}
		if len(lead) > 0 {
			start = filepath.Join(lead...)
		}
	}
	cur, err := os.OpenRoot(start)
	if err != nil {
		return nil, err
	}
	curPath := start
	for i, part := range parts {
		if part == ".." {
			_ = cur.Close()
			return nil, fmt.Errorf("refusing to traverse '..' after directory component in %q", curPath)
		}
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
		// Verify the opened directory handle matches the exact non-symlink directory Lstat checked.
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
	isAbs, vol, dirParts, leaf, err := splitRawPath(path)
	if err != nil {
		return nil, nil, err
	}
	root, err := openRootDirNoSymlinks(isAbs, vol, dirParts, false, 0)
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

func isProtectedTargetInRoot(root *os.Root, leaf string, protectedPaths []string) bool {
	if len(protectedPaths) == 0 {
		return false
	}
	dirInfo, dirErr := root.Stat(".")
	for _, p := range protectedPaths {
		if p == "" {
			continue
		}
		if dirErr == nil && filepath.Base(p) == leaf {
			if pdirInfo, err := os.Stat(filepath.Dir(p)); err == nil && os.SameFile(dirInfo, pdirInfo) {
				return true
			}
		}
	}
	if leafInfo, err := root.Lstat(leaf); err == nil && isProtectedByFileInfo(leafInfo, protectedPaths) {
		return true
	}
	return false
}

func checkLeafInRoot(root *os.Root, leaf string, opts writeFileOpts, displayPath string) error {
	if err := validateSingleLeaf(leaf); err != nil {
		return err
	}
	if isProtectedByPath(displayPath, opts.protectedPaths) || isProtectedTargetInRoot(root, leaf, opts.protectedPaths) {
		return usageError{msg: "refusing to overwrite active credentials store file"}
	}
	info, err := root.Lstat(leaf)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to overwrite non-regular file %q", displayPath)
	}
	if !opts.force {
		return fmt.Errorf("refusing to overwrite existing file %q; pass --force to overwrite (%w)", displayPath, errOverwriteRefused)
	}
	return nil
}

func createPrivateStageInRoot(root *os.Root, fileMode os.FileMode) (*os.Root, string, *os.File, error) {
	for range 16 {
		name, err := randomTempName()
		if err != nil {
			return nil, "", nil, err
		}
		if mkErr := root.Mkdir(name, 0o700); mkErr != nil {
			if errors.Is(mkErr, os.ErrExist) {
				continue
			}
			return nil, "", nil, mkErr
		}
		before, lerr := root.Lstat(name)
		if lerr != nil || before.Mode()&os.ModeSymlink != 0 || !before.IsDir() {
			_ = root.Remove(name)
			return nil, "", nil, errors.New("staging directory verification failed")
		}
		if runtime.GOOS != "windows" && before.Mode().Perm()&0o077 != 0 {
			_ = root.Remove(name)
			return nil, "", nil, errors.New("staging directory permissions are too permissive")
		}
		stageRoot, openErr := root.OpenRoot(name)
		if openErr != nil {
			_ = root.Remove(name)
			return nil, "", nil, openErr
		}
		after, aerr := stageRoot.Stat(".")
		if aerr != nil || !os.SameFile(before, after) {
			_ = stageRoot.Close()
			_ = root.Remove(name)
			return nil, "", nil, errors.New("staging directory changed during open")
		}
		tmp, tmpErr := stageRoot.OpenFile("out", os.O_RDWR|os.O_CREATE|os.O_EXCL|osNoFollowFlag, fileMode)
		if tmpErr != nil {
			_ = stageRoot.Close()
			_ = root.Remove(name)
			return nil, "", nil, tmpErr
		}
		return stageRoot, name, tmp, nil
	}
	return nil, "", nil, errors.New("failed to allocate unique staging directory")
}

func publishFromStageInRoot(root *os.Root, stageName, leaf string, opts writeFileOpts, displayPath string) (movedOut bool, err error) {
	if err := checkLeafInRoot(root, leaf, opts, displayPath); err != nil {
		return false, err
	}
	src := stageName + "/out"
	if !opts.force {
		if err := root.Link(src, leaf); err != nil {
			if errors.Is(err, os.ErrExist) {
				return false, fmt.Errorf("refusing to overwrite existing file %q; pass --force to overwrite (%w)", displayPath, errOverwriteRefused)
			}
			return false, err
		}
		return false, nil
	}
	if err := root.Rename(src, leaf); err != nil {
		return false, err
	}
	return true, nil
}

func writeFileAtomic(destPath string, opts writeFileOpts, writeFn func(io.Writer) error) error {
	if opts.private && !posixPrivateFilesSupported {
		return canvasauth.ErrUnsupportedPlatform
	}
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
	root, err := openRootDirNoSymlinks(isAbs, vol, dirParts, true, dirPerm)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	if err := checkLeafInRoot(root, leaf, opts, destPath); err != nil {
		return err
	}

	stageRoot, stageName, tmp, err := createPrivateStageInRoot(root, fileMode)
	if err != nil {
		return err
	}
	movedOut := false
	defer func() {
		if !movedOut {
			_ = stageRoot.Remove("out")
		}
		_ = stageRoot.Close()
		_ = root.Remove(stageName)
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

	movedOut, err = publishFromStageInRoot(root, stageName, leaf, opts, destPath)
	return err
}

func writeFileInDirDynamic(outDir string, opts writeFileOpts, writeAndNameFn func(io.Writer) (string, error)) (string, error) {
	if opts.private && !posixPrivateFilesSupported {
		return "", canvasauth.ErrUnsupportedPlatform
	}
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
	root, err := openRootDirNoSymlinks(isAbs, vol, dirParts, true, dirPerm)
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()

	stageRoot, stageName, tmp, err := createPrivateStageInRoot(root, fileMode)
	if err != nil {
		return "", err
	}
	movedOut := false
	defer func() {
		if !movedOut {
			_ = stageRoot.Remove("out")
		}
		_ = stageRoot.Close()
		_ = root.Remove(stageName)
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
	movedOut, err = publishFromStageInRoot(root, stageName, leaf, opts, destPath)
	if err != nil {
		return "", err
	}
	return destPath, nil
}
