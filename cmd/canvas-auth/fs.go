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
	force          bool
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

// splitRawPath splits an uncleaned path into (isAbs, volume, dirParts, leaf) without collapsing
// "symlink/.." lexically or dropping a terminal "." segment (e.g. "file/." is rejected).
func splitRawPath(raw string) (isAbs bool, vol string, dirParts []string, leaf string, err error) {
	if raw == "" || strings.HasSuffix(raw, string(filepath.Separator)) || (filepath.Separator != '/' && strings.HasSuffix(raw, "/")) {
		return false, "", nil, "", usageError{msg: "path must name a file"}
	}
	vol = filepath.VolumeName(raw)
	rest := strings.TrimPrefix(raw, vol)
	isAbs = filepath.IsAbs(raw)
	if isAbs {
		rest = strings.TrimLeft(rest, string(filepath.Separator)+"/")
	}
	rawParts := strings.FieldsFunc(rest, func(r rune) bool {
		return r == filepath.Separator || r == '/'
	})
	if len(rawParts) == 0 {
		return false, "", nil, "", usageError{msg: "path must name a file"}
	}
	// Check the raw final segment BEFORE skipping "." so "file/." cannot silently target "file".
	lastRaw := rawParts[len(rawParts)-1]
	if lastRaw == "." || lastRaw == ".." {
		return false, "", nil, "", usageError{msg: "path must name a file"}
	}
	leaf = lastRaw
	for _, p := range rawParts[:len(rawParts)-1] {
		if p == "" || p == "." {
			continue
		}
		dirParts = append(dirParts, p)
	}
	return isAbs, vol, dirParts, leaf, nil
}

// splitRawDir splits an uncleaned directory path into (isAbs, volume, dirParts).
func splitRawDir(raw string) (isAbs bool, vol string, dirParts []string, err error) {
	if strings.TrimSpace(raw) == "" {
		return false, "", nil, usageError{msg: "directory path is empty"}
	}
	vol = filepath.VolumeName(raw)
	rest := strings.TrimPrefix(raw, vol)
	isAbs = filepath.IsAbs(raw)
	if isAbs {
		rest = strings.TrimLeft(rest, string(filepath.Separator)+"/")
	}
	for _, p := range strings.FieldsFunc(rest, func(r rune) bool {
		return r == filepath.Separator || r == '/'
	}) {
		if p == "" || p == "." {
			continue
		}
		dirParts = append(dirParts, p)
	}
	return isAbs, vol, dirParts, nil
}

func validateSingleLeaf(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\") {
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
