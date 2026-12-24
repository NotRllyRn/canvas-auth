//go:build darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

const (
	posixPrivateFilesSupported = true
	regularFileReadFlags       = os.O_RDONLY | syscall.O_NONBLOCK
)

// verifySafeStagingDir requires the destination directory to prevent other unprivileged users from
// unlinking or replacing our 0700 staging subdirectory before Root.Link runs (either owned by euid
// with no group/other write bits, or sticky and owned by root or euid).
func verifySafeStagingDir(root *os.Root) error {
	info, err := root.Stat(".")
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot verify destination directory ownership")
	}
	if !safeStagingDir(info.Mode(), st.Uid, uint32(os.Geteuid())) {
		return errors.New("refusing to stage output in an untrusted directory")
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

func (dest fileDestination) stage(opts writeFileOpts, write func(io.Writer) (string, error)) (string, error) {
	dirPerm, fileMode := writeFileModes(opts.private)
	root, err := openRootDirNoSymlinks(dest.abs, "", dest.parts, true, dirPerm)
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()

	if dest.leaf != "" {
		if err := checkLeafAbsentInRoot(root, dest.leaf, opts, dest.path); err != nil {
			return "", err
		}
	}

	stageRoot, stageName, tmp, err := createPrivateStageInRoot(root, fileMode)
	if err != nil {
		return "", err
	}
	defer func() {
		_ = stageRoot.Remove("out")
		_ = stageRoot.Close()
		_ = root.Remove(stageName)
	}()

	if err := dest.writeAndClose(tmp, write); err != nil {
		return "", err
	}
	if err := publishFromStageInRoot(root, stageRoot, stageName, dest.leaf, opts, dest.path); err != nil {
		return "", err
	}
	return dest.path, nil
}
