//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package canvasauth

import (
	"context"
	"os"
)

// FileStore requires private file permissions (0600) and kernel-managed cross-process
// locks. Platforms without POSIX chmod + flock must use EnvStore or MemoryStore.
const fileStoreSupported = false

type fileLock struct{}

func acquireFileLock(_ context.Context, _ string) (*fileLock, error) {
	return nil, ErrUnsupportedPlatform
}

func (*fileLock) Release() error { return nil }

func syncDir(_ string) error { return ErrUnsupportedPlatform }

func openPrivateRegularFile(_ string) (*os.File, error) {
	return nil, ErrUnsupportedPlatform
}
