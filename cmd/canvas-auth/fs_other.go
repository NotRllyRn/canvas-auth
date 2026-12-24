//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package main

import (
	"io"
	"os"

	canvasauth "github.com/NotRllyRn/canvas-auth"
)

// Atomic local file staging and private 0600 file writes require POSIX permissions and linkat/sticky
// semantics (matching FileStore in the root package). Non-POSIX platforms support EnvStore API/CLI
// commands and safe local file reads.
const (
	posixPrivateFilesSupported = false
	regularFileReadFlags       = os.O_RDONLY
)

func writeFileAtomic(_ string, _ writeFileOpts, _ func(io.Writer) error) error {
	return canvasauth.ErrUnsupportedPlatform
}

func writeFileInDirDynamic(_ string, _ writeFileOpts, _ func(io.Writer) (string, error)) (string, error) {
	return "", canvasauth.ErrUnsupportedPlatform
}
