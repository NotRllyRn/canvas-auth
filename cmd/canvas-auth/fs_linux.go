//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

func openDirFDNoSymlinks(isAbs bool, parts []string, allowCreate bool, dirPerm uint32) (int, error) {
	start := "."
	if isAbs {
		start = "/"
	}
	curfd, err := syscall.Open(start, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for _, part := range parts {
		flags := syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_CLOEXEC
		if part != ".." {
			flags |= syscall.O_NOFOLLOW
		}
		nextfd, openErr := syscall.Openat(curfd, part, flags, 0)
		if openErr != nil {
			if errors.Is(openErr, syscall.ENOENT) && allowCreate && part != ".." {
				if mkErr := syscall.Mkdirat(curfd, part, dirPerm); mkErr != nil && !errors.Is(mkErr, syscall.EEXIST) {
					_ = syscall.Close(curfd)
					return -1, mkErr
				}
				nextfd, openErr = syscall.Openat(curfd, part, flags, 0)
			}
			if openErr != nil {
				_ = syscall.Close(curfd)
				if errors.Is(openErr, syscall.ELOOP) || errors.Is(openErr, syscall.ENOTDIR) {
					return -1, fmt.Errorf("refusing to traverse symlink or non-directory component %q", part)
				}
				return -1, openErr
			}
		}
		_ = syscall.Close(curfd)
		curfd = nextfd
	}
	return curfd, nil
}

func linkat(olddirfd int, oldpath string, newdirfd int, newpath string, flags int) error {
	p1, err := syscall.BytePtrFromString(oldpath)
	if err != nil {
		return err
	}
	p2, err := syscall.BytePtrFromString(newpath)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall6(
		syscall.SYS_LINKAT,
		uintptr(olddirfd),
		uintptr(unsafe.Pointer(p1)),
		uintptr(newdirfd),
		uintptr(unsafe.Pointer(p2)),
		uintptr(flags),
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func isProtectedTargetInDirFD(dirfd int, leaf string, protectedPaths []string) bool {
	if len(protectedPaths) == 0 {
		return false
	}
	var dirStat syscall.Stat_t
	hasDirStat := syscall.Fstat(dirfd, &dirStat) == nil
	for _, p := range protectedPaths {
		if p == "" {
			continue
		}
		if hasDirStat && filepath.Base(p) == leaf {
			if pdirInfo, err := os.Stat(filepath.Dir(p)); err == nil {
				if st, ok := pdirInfo.Sys().(*syscall.Stat_t); ok && st.Dev == dirStat.Dev && st.Ino == dirStat.Ino {
					return true
				}
			}
		}
	}
	// Check existing leaf inode against protected paths (catches hardlinks too).
	fd, err := syscall.Openat(dirfd, leaf, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err == nil {
		f := os.NewFile(uintptr(fd), leaf)
		fi, statErr := f.Stat()
		_ = f.Close()
		if statErr == nil && isProtectedByFileInfo(fi, protectedPaths) {
			return true
		}
	}
	return false
}

func openRegularFileNoFollow(path string, requirePrivate bool) (*os.File, os.FileInfo, error) {
	isAbs, _, dirParts, leaf, err := splitRawPath(path)
	if err != nil {
		return nil, nil, err
	}
	dirfd, err := openDirFDNoSymlinks(isAbs, dirParts, false, 0)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = syscall.Close(dirfd) }()

	fd, err := syscall.Openat(dirfd, leaf, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, nil, fmt.Errorf("refusing to follow symlink %q", path)
		}
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := validateOpenedRegularFile(f, path, requirePrivate)
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, info, nil
}

func createTempFileInDirFD(dirfd int, mode uint32) (*os.File, string, error) {
	for range 16 {
		name, err := randomTempName()
		if err != nil {
			return nil, "", err
		}
		// Rely on OS umask for non-private files (0o666) instead of chmod so private umasks are preserved.
		fd, err := syscall.Openat(dirfd, name, syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, mode)
		if err == nil {
			return os.NewFile(uintptr(fd), name), name, nil
		}
		if !errors.Is(err, syscall.EEXIST) {
			return nil, "", err
		}
	}
	return nil, "", errors.New("failed to allocate unique temporary file")
}

func checkLeafBeforePlaceInDirFD(dirfd int, leaf string, opts writeFileOpts, displayPath string) error {
	if err := validateSingleLeaf(leaf); err != nil {
		return err
	}
	if isProtectedByPath(displayPath, opts.protectedPaths) || isProtectedTargetInDirFD(dirfd, leaf, opts.protectedPaths) {
		return usageError{msg: "refusing to overwrite active credentials store file"}
	}
	fd, err := syscall.Openat(dirfd, leaf, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("refusing to overwrite symlink %q", displayPath)
		}
		return err
	}
	f := os.NewFile(uintptr(fd), displayPath)
	fi, statErr := f.Stat()
	_ = f.Close()
	if statErr != nil {
		return statErr
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("refusing to overwrite non-regular file %q", displayPath)
	}
	if !opts.force {
		return fmt.Errorf("refusing to overwrite existing file %q; pass --force to overwrite (%w)", displayPath, errOverwriteRefused)
	}
	return nil
}

func placeTempInDirFD(dirfd int, tmpName, leaf string, opts writeFileOpts, displayPath string) (unlinkedTmp bool, err error) {
	if err := checkLeafBeforePlaceInDirFD(dirfd, leaf, opts, displayPath); err != nil {
		return false, err
	}
	if !opts.force {
		// linkat is atomic within the pinned dirfd and fails with EEXIST if leaf exists (including symlinks).
		if err := linkat(dirfd, tmpName, dirfd, leaf, 0); err != nil {
			if errors.Is(err, syscall.EEXIST) {
				return false, fmt.Errorf("refusing to overwrite existing file %q; pass --force to overwrite (%w)", displayPath, errOverwriteRefused)
			}
			return false, err
		}
		return false, nil
	}
	if err := syscall.Renameat(dirfd, tmpName, dirfd, leaf); err != nil {
		return false, err
	}
	return true, nil
}

func writeFileAtomic(destPath string, opts writeFileOpts, writeFn func(io.Writer) error) error {
	isAbs, _, dirParts, leaf, err := splitRawPath(destPath)
	if err != nil {
		return err
	}
	if isProtectedByPath(destPath, opts.protectedPaths) {
		return usageError{msg: "refusing to overwrite active credentials store file"}
	}
	dirPerm := uint32(0o755)
	fileMode := uint32(0o666)
	if opts.private {
		dirPerm = 0o700
		fileMode = 0o600
	}
	dirfd, err := openDirFDNoSymlinks(isAbs, dirParts, true, dirPerm)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Close(dirfd) }()

	if err := checkLeafBeforePlaceInDirFD(dirfd, leaf, opts, destPath); err != nil {
		return err
	}

	tmp, tmpName, err := createTempFileInDirFD(dirfd, fileMode)
	if err != nil {
		return err
	}
	removeTmp := true
	defer func() {
		if removeTmp {
			_ = syscall.Unlinkat(dirfd, tmpName)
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

	renamed, err := placeTempInDirFD(dirfd, tmpName, leaf, opts, destPath)
	if err != nil {
		return err
	}
	if renamed {
		removeTmp = false
	}
	return nil
}

func writeFileInDirDynamic(outDir string, opts writeFileOpts, writeAndNameFn func(io.Writer) (string, error)) (string, error) {
	isAbs, _, dirParts, err := splitRawDir(outDir)
	if err != nil {
		return "", err
	}
	dirPerm := uint32(0o755)
	fileMode := uint32(0o666)
	if opts.private {
		dirPerm = 0o700
		fileMode = 0o600
	}
	dirfd, err := openDirFDNoSymlinks(isAbs, dirParts, true, dirPerm)
	if err != nil {
		return "", err
	}
	defer func() { _ = syscall.Close(dirfd) }()

	tmp, tmpName, err := createTempFileInDirFD(dirfd, fileMode)
	if err != nil {
		return "", err
	}
	removeTmp := true
	defer func() {
		if removeTmp {
			_ = syscall.Unlinkat(dirfd, tmpName)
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
	renamed, err := placeTempInDirFD(dirfd, tmpName, leaf, opts, destPath)
	if err != nil {
		return "", err
	}
	if renamed {
		removeTmp = false
	}
	return destPath, nil
}
