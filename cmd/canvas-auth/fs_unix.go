//go:build unix

package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func openRegularNoFollowOS(path string) (*os.File, error) {
	// O_NOFOLLOW blocks symlink traversal on the leaf; O_NONBLOCK prevents blocking on FIFOs before f.Stat().
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("refusing to follow symlink %q", path)
		}
		return nil, err
	}
	return f, nil
}
