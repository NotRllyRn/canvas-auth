//go:build unix && !linux

package main

import "syscall"

const (
	osNoFollowFlag = syscall.O_NOFOLLOW
	osNonBlockFlag = syscall.O_NONBLOCK
)
