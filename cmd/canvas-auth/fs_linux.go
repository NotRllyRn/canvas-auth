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

	canvasauth "github.com/NotRllyRn/canvas-auth"
)

const linuxATRemoveDir = 0x200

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

func unlinkatFlags(dirfd int, path string, flags int) error {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall(
		syscall.SYS_UNLINKAT,
		uintptr(dirfd),
		uintptr(unsafe.Pointer(p)),
		uintptr(flags),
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

// createPrivateStageInDirFD creates a private 0700 staging subdirectory pinned by fd inside dirfd
// and opens a temp file inside it. Because stagefd is 0700 and owned by our euid, other users in
// a shared writable directory cannot tamper with or swap the staged file before linkat/renameat.
func createPrivateStageInDirFD(dirfd int, fileMode uint32) (stagefd int, stageName string, tmp *os.File, err error) {
	euid := uint32(os.Geteuid())
	for range 16 {
		name, rndErr := randomTempName()
		if rndErr != nil {
			return -1, "", nil, rndErr
		}
		if mkErr := syscall.Mkdirat(dirfd, name, 0o700); mkErr != nil {
			if errors.Is(mkErr, syscall.EEXIST) {
				continue
			}
			return -1, "", nil, mkErr
		}
		sfd, openErr := syscall.Openat(dirfd, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if openErr != nil {
			_ = unlinkatFlags(dirfd, name, linuxATRemoveDir)
			return -1, "", nil, openErr
		}
		var st syscall.Stat_t
		if fstatErr := syscall.Fstat(sfd, &st); fstatErr != nil || st.Uid != euid || st.Mode&0o077 != 0 {
			_ = syscall.Close(sfd)
			_ = unlinkatFlags(dirfd, name, linuxATRemoveDir)
			return -1, "", nil, errors.New("staging directory failed ownership or permission check")
		}
		tfd, tmpErr := syscall.Openat(sfd, "out", syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, fileMode)
		if tmpErr != nil {
			_ = syscall.Close(sfd)
			_ = unlinkatFlags(dirfd, name, linuxATRemoveDir)
			return -1, "", nil, tmpErr
		}
		return sfd, name, os.NewFile(uintptr(tfd), "out"), nil
	}
	return -1, "", nil, errors.New("failed to allocate unique staging directory")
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

func publishFromStageFD(stagefd, dirfd int, leaf string, opts writeFileOpts, displayPath string) (movedOut bool, err error) {
	if err := checkLeafBeforePlaceInDirFD(dirfd, leaf, opts, displayPath); err != nil {
		return false, err
	}
	if !opts.force {
		// linkat publishes directly from pinned stagefd (0700) into dirfd without re-resolving stageName.
		if err := linkat(stagefd, "out", dirfd, leaf, 0); err != nil {
			if errors.Is(err, syscall.EEXIST) {
				return false, fmt.Errorf("refusing to overwrite existing file %q; pass --force to overwrite (%w)", displayPath, errOverwriteRefused)
			}
			return false, err
		}
		return false, nil
	}
	if err := syscall.Renameat(stagefd, "out", dirfd, leaf); err != nil {
		return false, err
	}
	return true, nil
}

func writeFileAtomic(destPath string, opts writeFileOpts, writeFn func(io.Writer) error) error {
	if opts.private && !posixPrivateFilesSupported {
		return canvasauth.ErrUnsupportedPlatform
	}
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

	stagefd, stageName, tmp, err := createPrivateStageInDirFD(dirfd, fileMode)
	if err != nil {
		return err
	}
	movedOut := false
	defer func() {
		if !movedOut {
			_ = syscall.Unlinkat(stagefd, "out")
		}
		_ = syscall.Close(stagefd)
		_ = unlinkatFlags(dirfd, stageName, linuxATRemoveDir)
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

	movedOut, err = publishFromStageFD(stagefd, dirfd, leaf, opts, destPath)
	return err
}

func writeFileInDirDynamic(outDir string, opts writeFileOpts, writeAndNameFn func(io.Writer) (string, error)) (string, error) {
	if opts.private && !posixPrivateFilesSupported {
		return "", canvasauth.ErrUnsupportedPlatform
	}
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

	stagefd, stageName, tmp, err := createPrivateStageInDirFD(dirfd, fileMode)
	if err != nil {
		return "", err
	}
	movedOut := false
	defer func() {
		if !movedOut {
			_ = syscall.Unlinkat(stagefd, "out")
		}
		_ = syscall.Close(stagefd)
		_ = unlinkatFlags(dirfd, stageName, linuxATRemoveDir)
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
	movedOut, err = publishFromStageFD(stagefd, dirfd, leaf, opts, destPath)
	if err != nil {
		return "", err
	}
	return destPath, nil
}
