//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"io"
	"os"
	"path/filepath"
)

func writeFileModes(private bool) (dirPerm, fileMode os.FileMode) {
	if private {
		return 0o700, 0o600
	}
	return 0o755, 0o666
}

// A fixed destination is checked before transferring data. For --dir the
// response supplies the leaf, and path initially names the directory.
type fileDestination struct {
	path  string
	abs   bool
	parts []string
	leaf  string
}

func writeFileAtomic(path string, opts writeFileOpts, write func(io.Writer) error) error {
	abs, _, parts, leaf, err := splitRawPath(path)
	if err != nil {
		return err
	}
	if isProtectedByPath(path, opts.protectedPaths) {
		return usageError{msg: "refusing to overwrite active credentials store file"}
	}
	dest := fileDestination{path: path, abs: abs, parts: parts, leaf: leaf}
	_, err = dest.stage(opts, func(w io.Writer) (string, error) { return leaf, write(w) })
	return err
}

func writeFileInDirDynamic(dir string, opts writeFileOpts, write func(io.Writer) (string, error)) (string, error) {
	abs, _, parts, err := splitRawDir(dir)
	if err != nil {
		return "", err
	}
	dest := fileDestination{path: dir, abs: abs, parts: parts}
	return dest.stage(opts, write)
}

func (dest *fileDestination) writeAndClose(tmp *os.File, write func(io.Writer) (string, error)) error {
	leaf, err := write(tmp)
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if dest.leaf == "" {
		dest.leaf = leaf
		dest.path = filepath.Join(dest.path, leaf)
	}
	return closeErr
}
