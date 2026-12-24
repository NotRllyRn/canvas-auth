package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"
)

func TestLinuxOutputStaging(t *testing.T) {
	const leaf = "result"
	const payload = "downloaded bytes"
	for _, mode := range []string{"fixed", "dynamic"} {
		t.Run(mode, func(t *testing.T) {
			t.Run("shared_directory", func(t *testing.T) {
				dir := linuxSharedDir(t)
				mustLinuxFS(t, writeLinuxOutput(mode, dir, leaf, writeFileOpts{}, func(w io.Writer) error {
					assertLinuxMode(t, linuxStagingDir(t, dir), 0o700)
					_, err := io.WriteString(w, payload)
					return err
				}))
				assertLinuxContents(t, filepath.Join(dir, leaf), payload)
				assertLinuxEntries(t, dir, leaf)
			})

			t.Run("stage_name_replaced", func(t *testing.T) {
				dir := linuxSharedDir(t)
				moved := filepath.Join(dir, "moved-stage")
				var decoy string
				mustLinuxFS(t, writeLinuxOutput(mode, dir, leaf, writeFileOpts{}, func(w io.Writer) error {
					decoy = linuxStagingDir(t, dir)
					mustLinuxFS(t, os.Rename(decoy, moved))
					mustLinuxFS(t, os.Mkdir(decoy, 0o700))
					mustLinuxFS(t, os.WriteFile(filepath.Join(decoy, "out"), []byte("decoy"), 0o600))
					_, err := io.WriteString(w, payload)
					return err
				}))
				assertLinuxContents(t, filepath.Join(dir, leaf), payload)
				assertLinuxContents(t, filepath.Join(decoy, "out"), "decoy")
				assertLinuxEntries(t, decoy, "out")
				assertLinuxEntries(t, moved)
			})

			t.Run("destination_replaced", func(t *testing.T) {
				dir := linuxSharedDir(t)
				moved := filepath.Join(filepath.Dir(dir), "moved-dest")
				decoy := t.TempDir()
				mustLinuxFS(t, writeLinuxOutput(mode, dir, leaf, writeFileOpts{}, func(w io.Writer) error {
					mustLinuxFS(t, os.Rename(dir, moved))
					mustLinuxFS(t, os.Symlink(decoy, dir))
					_, err := io.WriteString(w, payload)
					return err
				}))
				assertLinuxContents(t, filepath.Join(moved, leaf), payload)
				assertLinuxEntries(t, moved, leaf)
				assertLinuxEntries(t, decoy)
			})

			t.Run("destination_appears", func(t *testing.T) {
				dir := linuxSharedDir(t)
				path := filepath.Join(dir, leaf)
				err := writeLinuxOutput(mode, dir, leaf, writeFileOpts{}, func(w io.Writer) error {
					_, err := io.WriteString(w, payload)
					mustLinuxFS(t, err)
					return os.WriteFile(path, []byte("other writer"), 0o600)
				})
				if !errors.Is(err, errOverwriteRefused) {
					t.Fatalf("expected overwrite refusal, got %v", err)
				}
				assertLinuxContents(t, path, "other writer")
				assertLinuxEntries(t, dir, leaf)
			})

			t.Run("symlink_appears", func(t *testing.T) {
				dir := linuxSharedDir(t)
				mustLinuxFS(t, os.WriteFile(filepath.Join(dir, "other"), []byte("keep"), 0o600))
				err := writeLinuxOutput(mode, dir, leaf, writeFileOpts{}, func(io.Writer) error {
					return os.Symlink("other", filepath.Join(dir, leaf))
				})
				if err == nil || errors.Is(err, errOverwriteRefused) {
					t.Fatalf("expected symlink refusal, got %v", err)
				}
				assertLinuxContents(t, filepath.Join(dir, leaf), "keep")
				assertLinuxEntries(t, dir, "other", leaf)
			})

			t.Run("callback_fails", func(t *testing.T) {
				dir := linuxSharedDir(t)
				failure := errors.New("transfer interrupted")
				err := writeLinuxOutput(mode, dir, leaf, writeFileOpts{}, func(w io.Writer) error {
					_, err := io.WriteString(w, payload)
					mustLinuxFS(t, err)
					return failure
				})
				if !errors.Is(err, failure) {
					t.Fatalf("expected callback error, got %v", err)
				}
				assertLinuxEntries(t, dir)
			})
		})
	}
}

func TestLinuxRechecksProtectedParentBeforePublish(t *testing.T) {
	dir, other := t.TempDir(), t.TempDir()
	alias := filepath.Join(t.TempDir(), "alias")
	mustLinuxFS(t, os.Symlink(other, alias))
	opts := writeFileOpts{protectedPaths: protectedStorePaths("file", filepath.Join(alias, "store"))}
	err := writeFileAtomic(filepath.Join(dir, "store.lock"), opts, func(io.Writer) error {
		mustLinuxFS(t, os.Remove(alias))
		return os.Symlink(dir, alias)
	})
	var usage usageError
	if !errors.As(err, &usage) {
		t.Fatalf("expected protected lock refusal, got %v", err)
	}
	assertLinuxEntries(t, dir)
}

func TestLinuxOutputProtectsStore(t *testing.T) {
	for _, mode := range []string{"fixed", "dynamic"} {
		for _, suffix := range []string{"", ".lock"} {
			for _, shape := range []string{"absent", "aliased_parent", "hardlink"} {
				t.Run(mode+"/store"+suffix+"/"+shape, func(t *testing.T) {
					dir := t.TempDir()
					store := filepath.Join(dir, "store")
					leaf := "store" + suffix
					var wantEntries []string
					switch shape {
					case "aliased_parent":
						alias := filepath.Join(t.TempDir(), "alias")
						mustLinuxFS(t, os.Symlink(dir, alias))
						store = filepath.Join(alias, "store")
					case "hardlink":
						store = filepath.Join(t.TempDir(), "store")
						leaf = "alias"
						mustLinuxFS(t, os.WriteFile(store+suffix, []byte("preserve"), 0o600))
						mustLinuxFS(t, os.Link(store+suffix, filepath.Join(dir, leaf)))
						wantEntries = []string{leaf}
					}
					opts := writeFileOpts{protectedPaths: protectedStorePaths("file", store)}
					wrote := false
					err := writeLinuxOutput(mode, dir, leaf, opts, func(w io.Writer) error {
						wrote = true
						_, err := io.WriteString(w, "replacement")
						return err
					})
					var usage usageError
					if !errors.As(err, &usage) {
						t.Fatalf("expected protected-target usage error, got %v", err)
					}
					if wrote != (mode == "dynamic") {
						t.Fatalf("callback called = %t for %s output", wrote, mode)
					}
					assertLinuxEntries(t, dir, wantEntries...)
					if shape == "hardlink" {
						assertLinuxContents(t, store+suffix, "preserve")
						assertLinuxContents(t, filepath.Join(dir, leaf), "preserve")
					}
				})
			}
		}
	}
}

func TestLinuxOutputRejectsFIFOWithoutBlocking(t *testing.T) {
	for _, mode := range []string{"fixed", "dynamic"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			fifo := filepath.Join(dir, "pipe")
			mustLinuxFS(t, syscall.Mkfifo(fifo, 0o600))
			opts := writeFileOpts{protectedPaths: protectedStorePaths("file", filepath.Join(dir, "store"))}
			result := make(chan error, 1)
			go func() {
				result <- writeLinuxOutput(mode, dir, "pipe", opts, func(io.Writer) error { return nil })
			}()
			select {
			case err := <-result:
				if !errors.Is(err, errOverwriteRefused) {
					t.Fatalf("expected FIFO overwrite refusal, got %v", err)
				}
			case <-time.After(2 * time.Second):
				// Release a blocking reader so a regression does not leave a goroutine behind.
				fd, err := syscall.Open(fifo, syscall.O_RDWR|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
				if err == nil {
					defer syscall.Close(fd)
					select {
					case <-result:
					case <-time.After(2 * time.Second):
					}
				}
				t.Fatal("opening a FIFO destination blocked")
			}
			info, err := os.Lstat(fifo)
			mustLinuxFS(t, err)
			if info.Mode()&os.ModeNamedPipe == 0 {
				t.Fatalf("destination is no longer a FIFO: %v", info.Mode())
			}
			assertLinuxEntries(t, dir, "pipe")
		})
	}
}

func TestLinuxOutputRejectsInRootRelativeSymlinks(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	mustLinuxFS(t, os.Mkdir("real", 0o700))
	mustLinuxFS(t, os.WriteFile("real/original", []byte("preserve"), 0o600))
	mustLinuxFS(t, os.Symlink("real", "alias"))
	mustLinuxFS(t, os.Symlink("original", "real/leaf-alias"))

	for _, mode := range []string{"fixed", "dynamic"} {
		t.Run(mode, func(t *testing.T) {
			for _, path := range []string{"alias/new", "real/leaf-alias"} {
				err := writeLinuxOutput(mode, filepath.Dir(path), filepath.Base(path), writeFileOpts{}, func(io.Writer) error { return nil })
				if err == nil || errors.Is(err, errOverwriteRefused) {
					t.Errorf("expected symlink refusal for %q, got %v", path, err)
				}
			}
		})
	}
	for _, path := range []string{"alias/original", "real/leaf-alias"} {
		if f, _, err := openRegularFileNoFollow(path, false); err == nil {
			_ = f.Close()
			t.Errorf("opened symlink %q", path)
		}
	}
	assertLinuxContents(t, "real/original", "preserve")
	assertLinuxEntries(t, "real", "leaf-alias", "original")
}

func TestLinuxOutputPrivateModes(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	for _, mode := range []string{"fixed", "dynamic"} {
		t.Run(mode, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "private")
			mustLinuxFS(t, writeLinuxOutput(mode, dir, "result", writeFileOpts{private: true}, func(w io.Writer) error {
				stage := linuxStagingDir(t, dir)
				assertLinuxMode(t, stage, 0o700)
				assertLinuxMode(t, filepath.Join(stage, "out"), 0o600)
				_, err := io.WriteString(w, "private contents")
				return err
			}))
			assertLinuxMode(t, dir, 0o700)
			assertLinuxMode(t, filepath.Join(dir, "result"), 0o600)
			assertLinuxEntries(t, dir, "result")
		})
	}
}

func writeLinuxOutput(mode, dir, leaf string, opts writeFileOpts, write func(io.Writer) error) error {
	path := filepath.Join(dir, leaf)
	if mode == "fixed" {
		return writeFileAtomic(path, opts, write)
	}
	output, err := writeFileInDirDynamic(dir, opts, func(w io.Writer) (string, error) {
		return leaf, write(w)
	})
	if err == nil && output != path {
		return fmt.Errorf("published path = %q, want %q", output, path)
	}
	return err
}

func linuxSharedDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "shared")
	mustLinuxFS(t, os.Mkdir(dir, 0o775))
	mustLinuxFS(t, os.Chmod(dir, 0o775))
	return dir
}

func linuxStagingDir(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	mustLinuxFS(t, err)
	if len(entries) != 1 || !entries[0].IsDir() {
		t.Fatalf("expected one staging directory, got %v", entries)
	}
	return filepath.Join(dir, entries[0].Name())
}

func mustLinuxFS(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func assertLinuxContents(t *testing.T, path, want string) {
	t.Helper()
	data, err := os.ReadFile(path)
	mustLinuxFS(t, err)
	if string(data) != want {
		t.Fatalf("%s contains %q, want %q", path, data, want)
	}
}

func assertLinuxEntries(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	mustLinuxFS(t, err)
	got := make([]string, 0, len(entries))
	for _, entry := range entries {
		got = append(got, entry.Name())
	}
	if !slices.Equal(got, want) {
		t.Fatalf("directory %s contains %v, want %v", dir, got, want)
	}
}

func assertLinuxMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	mustLinuxFS(t, err)
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s mode = %04o, want %04o", path, got, want)
	}
}
