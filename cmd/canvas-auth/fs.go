package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

type writeFileOpts struct {
	private        bool
	protectedPaths []string
}

func protectedStorePaths(source, storeFilePath string) []string {
	if source != "file" || strings.TrimSpace(storeFilePath) == "" {
		return nil
	}
	p := strings.TrimSpace(storeFilePath)
	return []string{p, p + ".lock"}
}

func randomTempName() (string, error) {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	return ".canvas-auth-out-" + hex.EncodeToString(rnd[:]) + ".tmp", nil
}

// validateRawPathSemantics rejects empty, drive-relative (e.g. "C:foo"), and Windows
// root-relative (e.g. "\foo" without volume) paths so volume/root semantics can never be lost.
func validateRawPathSemantics(raw string, isWindows bool) (isAbs bool, vol string, rest string, err error) {
	if strings.TrimSpace(raw) == "" {
		return false, "", "", usageError{msg: "path is empty"}
	}
	if isWindows {
		// Detect drive letter prefix like "C:" or UNC prefix "\\server\share".
		if len(raw) >= 2 && ((raw[0] >= 'a' && raw[0] <= 'z') || (raw[0] >= 'A' && raw[0] <= 'Z')) && raw[1] == ':' {
			vol = raw[:2]
			rest = raw[2:]
			if !strings.HasPrefix(rest, `\`) && !strings.HasPrefix(rest, "/") {
				return false, "", "", usageError{msg: "drive-relative paths are not supported"}
			}
			isAbs = true
			rest = strings.TrimLeft(rest, `\/`)
			return isAbs, vol, rest, nil
		}
		if strings.HasPrefix(raw, `\\`) || strings.HasPrefix(raw, "//") {
			return false, "", "", usageError{msg: "UNC paths are not supported"}
		}
		if strings.HasPrefix(raw, `\`) || strings.HasPrefix(raw, "/") {
			return false, "", "", usageError{msg: "root-relative paths without a drive letter are not supported"}
		}
		return false, "", raw, nil
	}

	return strings.HasPrefix(raw, "/"), "", strings.TrimLeft(raw, "/"), nil
}

// Split before cleaning so ".." never bypasses a symlink check and "file/." never names "file".
func splitRawForOS(raw string, isWindows, wantLeaf bool) (isAbs bool, vol string, dirParts []string, leaf string, err error) {
	isAbs, vol, rest, err := validateRawPathSemantics(raw, isWindows)
	if err != nil {
		return false, "", nil, "", err
	}
	if isWindows {
		rest = strings.ReplaceAll(rest, `\`, "/")
	}
	if wantLeaf {
		i := strings.LastIndexByte(rest, '/') + 1
		rest, leaf = rest[:i], rest[i:]
		if leaf == "" || leaf == "." || leaf == ".." {
			return false, "", nil, "", usageError{msg: "path must name a file"}
		}
	}
	for part := range strings.SplitSeq(rest, "/") {
		switch part {
		case "", ".":
			continue
		case "..":
			return false, "", nil, "", usageError{msg: "path must not contain '..' segments"}
		}
		dirParts = append(dirParts, part)
	}
	return isAbs, vol, dirParts, leaf, nil
}

func splitRawPath(raw string) (isAbs bool, vol string, dirParts []string, leaf string, err error) {
	return splitRawForOS(raw, runtime.GOOS == "windows", true)
}

func splitRawDir(raw string) (isAbs bool, vol string, dirParts []string, err error) {
	isAbs, vol, dirParts, _, err = splitRawForOS(raw, runtime.GOOS == "windows", false)
	return
}

func safeStagingDir(mode os.FileMode, owner, euid uint32) bool {
	// A sticky directory's owner can still replace a staging entry before Root.Link.
	if mode&os.ModeSticky != 0 {
		return owner == 0 || owner == euid
	}
	return owner == euid && mode.Perm()&0o022 == 0
}

func validateSingleLeaf(name string) error {
	if name == "." || !filepath.IsLocal(name) || filepath.Base(name) != name {
		return fmt.Errorf("invalid filename %q", name)
	}
	return nil
}

func isProtectedByPath(destPath string, protectedPaths []string) bool {
	if len(protectedPaths) == 0 || destPath == "" {
		return false
	}
	absDest, errDest := filepath.Abs(destPath)
	cleanDest := filepath.Clean(destPath)
	for _, p := range protectedPaths {
		if p == "" {
			continue
		}
		if cleanDest == filepath.Clean(p) {
			return true
		}
		if errDest == nil {
			if absP, errP := filepath.Abs(p); errP == nil && filepath.Clean(absDest) == filepath.Clean(absP) {
				return true
			}
		}
	}
	return false
}

func isProtectedByFileInfo(fi os.FileInfo, protectedPaths []string) bool {
	if fi == nil || len(protectedPaths) == 0 {
		return false
	}
	for _, p := range protectedPaths {
		if p == "" {
			continue
		}
		if pfi, err := os.Lstat(p); err == nil && os.SameFile(fi, pfi) {
			return true
		}
	}
	return false
}

func validateOpenedRegularFile(f *os.File, path string, requirePrivate bool) (os.FileInfo, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, usageError{msg: fmt.Sprintf("%q is not a regular file", path)}
	}
	if requirePrivate && runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("secret file %q permissions %04o are too permissive (require 0600)", path, info.Mode().Perm())
	}
	return info, nil
}

var errOverwriteRefused = errors.New("destination file already exists")

// Keep credential files out of request bodies, even when reached by a hard link.
func (a *app) checkInput(g globalOpts, path string, info os.FileInfo) error {
	paths := protectedStorePaths("file", g.storePath)
	paths = append(paths, protectedStorePaths("file", a.getenv("CANVAS_CREDENTIALS_FILE"))...)
	if a.defaultStoreFn != nil {
		if p, err := a.defaultStorePath(); err == nil {
			paths = append(paths, protectedStorePaths("file", p)...)
		}
	}
	if isProtectedByPath(path, paths) || isProtectedByFileInfo(info, paths) {
		return usageError{msg: "refusing to use a credentials or lock file as input"}
	}
	return nil
}

func (a *app) openInput(g globalOpts, path string, private bool) (*os.File, os.FileInfo, error) {
	f, info, err := openRegularFileNoFollow(path, private)
	if err != nil {
		return nil, nil, err
	}
	if err := a.checkInput(g, path, info); err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, info, nil
}
