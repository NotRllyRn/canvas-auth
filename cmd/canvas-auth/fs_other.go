//go:build !unix

package main

import (
	"fmt"
	"os"
)

func openRegularNoFollowOS(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to follow symlink %q", path)
	}
	if !info.Mode().IsRegular() {
		return nil, usageError{msg: fmt.Sprintf("%q is not a regular file", path)}
	}
	return os.Open(path)
}
