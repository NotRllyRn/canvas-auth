//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package main

const posixPrivateFilesSupported = false
