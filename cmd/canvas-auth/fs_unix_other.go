//go:build darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

const posixPrivateFilesSupported = true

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
	f, err := root.OpenFile(leaf, os.O_RDONLY|syscall.O_NONBLOCK, 0)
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

// verifySafeStagingDir requires the destination directory to prevent other unprivileged users from
// unlinking or replacing our 0700 staging subdirectory before Root.Link runs (either owned by euid
// with no group/other write bits, or POSIX sticky bit set like /tmp).
func verifySafeStagingDir(root *os.Root) error {
	info, err := root.Stat(".")
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSticky != 0 {
		return nil
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot verify destination directory ownership")
	}
	if st.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0o022 != 0 {
		return errors.New("refusing to stage output in a non-sticky shared writable directory")
	}
	return nil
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

func checkLeafAbsentInRoot(root *os.Root, leaf string, opts writeFileOpts, displayPath string) error {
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
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to overwrite symlink %q", displayPath)
	}
	return fmt.Errorf("refusing to overwrite existing file %q (%w)", displayPath, errOverwriteRefused)
}

func createPrivateStageInRoot(root *os.Root, fileMode os.FileMode) (*os.Root, string, *os.File, error) {
	if err := verifySafeStagingDir(root); err != nil {
		return nil, "", nil, err
	}
	euid := uint32(os.Geteuid())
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
		if lerr != nil || before.Mode()&os.ModeSymlink != 0 || !before.IsDir() || before.Mode().Perm()&0o077 != 0 {
			_ = root.Remove(name)
			return nil, "", nil, errors.New("staging directory verification failed")
		}
		if st, ok := before.Sys().(*syscall.Stat_t); !ok || st.Uid != euid {
			_ = root.Remove(name)
			return nil, "", nil, errors.New("staging directory ownership verification failed")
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
		tmp, tmpErr := stageRoot.OpenFile("out", os.O_RDWR|os.O_CREATE|os.O_EXCL, fileMode)
		if tmpErr != nil {
			_ = stageRoot.Close()
			_ = root.Remove(name)
			return nil, "", nil, tmpErr
		}
		return stageRoot, name, tmp, nil
	}
	return nil, "", nil, errors.New("failed to allocate unique staging directory")
}

func publishFromStageInRoot(root, stageRoot *os.Root, stageName, leaf string, opts writeFileOpts, displayPath string) error {
	if err := checkLeafAbsentInRoot(root, leaf, opts, displayPath); err != nil {
		return err
	}
	// Verify stageName in root still refers to our exact pinned 0700 stageRoot before Link.
	curStage, err := root.Lstat(stageName)
	if err != nil {
		return err
	}
	pinnedStage, err := stageRoot.Stat(".")
	if err != nil || curStage.Mode()&os.ModeSymlink != 0 || !os.SameFile(curStage, pinnedStage) {
		return errors.New("staging directory changed before publish")
	}
	if err := root.Link(stageName+"/out", leaf); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("refusing to overwrite existing file %q (%w)", displayPath, errOverwriteRefused)
		}
		return err
	}
	return nil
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
	root, err := openRootDirNoSymlinks(isAbs, vol, dirParts, true, dirPerm)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	if err := checkLeafAbsentInRoot(root, leaf, opts, destPath); err != nil {
		return err
	}

	stageRoot, stageName, tmp, err := createPrivateStageInRoot(root, fileMode)
	if err != nil {
		return err
	}
	defer func() {
		_ = stageRoot.Remove("out")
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

	return publishFromStageInRoot(root, stageRoot, stageName, leaf, opts, destPath)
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
	root, err := openRootDirNoSymlinks(isAbs, vol, dirParts, true, dirPerm)
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()

	stageRoot, stageName, tmp, err := createPrivateStageInRoot(root, fileMode)
	if err != nil {
		return "", err
	}
	defer func() {
		_ = stageRoot.Remove("out")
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
	if err := publishFromStageInRoot(root, stageRoot, stageName, leaf, opts, destPath); err != nil {
		return "", err
	}
	return destPath, nil
}
