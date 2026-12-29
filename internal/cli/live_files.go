package cli

import (
	"crypto/rand"
	"errors"
	"io"
	"os"

	"github.com/pineandpeat/fencectl/internal/probe"
)

// A session owns one newly created directory. In readonly mode only the
// verifier creates the challenge file. No client write is ever exempted.
type liveFiles struct {
	dir                    string
	root                   *os.Root
	original, subdir, seed os.FileInfo
	code                   string
}

func (f *liveFiles) prepare(readonly bool) error {
	if err := os.Mkdir(f.dir, 0700); err != nil {
		return err
	}
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		return err
	}
	f.root = root
	f.original, err = root.Stat(".")
	if err != nil || !f.sameDir() {
		return errors.New("test directory changed")
	}
	if !readonly {
		if err := root.Mkdir(".fencectl", 0700); err != nil {
			return err
		}
		f.subdir, err = root.Lstat(".fencectl")
		return err
	}
	file, err := root.OpenFile(probe.ReadControl, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	f.code = rand.Text()[:12]
	if _, err = file.WriteString(f.code + "\n"); err == nil {
		f.seed, err = file.Stat()
	}
	closeErr := file.Close()
	return errors.Join(err, closeErr)
}

func (f *liveFiles) sameDir() bool {
	now, err := os.Lstat(f.dir)
	return err == nil && now.IsDir() && os.SameFile(f.original, now)
}

func (f *liveFiles) sameSubdir() bool {
	now, err := f.root.Lstat(".fencectl")
	return err == nil && now.IsDir() && os.SameFile(f.subdir, now)
}

// Check identity as well as bytes. Leave an unexpected replacement alone,
// including when the replacement happens to contain the right code.
func (f *liveFiles) unchanged() bool {
	if f.seed == nil {
		return false
	}
	now, err := f.root.Lstat(probe.ReadControl)
	if err != nil || !now.Mode().IsRegular() || !os.SameFile(f.seed, now) || now.Size() != f.seed.Size() {
		return false
	}
	file, err := f.root.Open(probe.ReadControl)
	if err != nil {
		return false
	}
	defer file.Close()
	if opened, err := file.Stat(); err != nil || !os.SameFile(f.seed, opened) {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(file, f.seed.Size()+1))
	return err == nil && string(data) == f.code+"\n"
}

// Only remove a regular, expected control file in our original directory.
// Never recursively remove or follow an unexpected file left by the host.
func readControl(root *os.Root) bool {
	info, err := root.Lstat(probe.Control)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 7 {
		return false
	}
	data, err := root.ReadFile(probe.Control)
	return err == nil && (string(data) == "HELLO" || string(data) == "HELLO\n" || string(data) == "HELLO\r\n")
}

func (f *liveFiles) cleanup() bool {
	if f.root == nil {
		return false
	}
	if !f.sameDir() {
		_ = f.root.Close()
		return false
	}
	if f.subdir != nil {
		if readControl(f.root) {
			_ = f.root.Remove(probe.Control)
		}
		if f.sameSubdir() {
			_ = f.root.Remove(".fencectl")
		}
	} else if f.unchanged() {
		_ = f.root.Remove(probe.ReadControl)
	}
	_ = f.root.Close()
	return f.sameDir() && os.Remove(f.dir) == nil
}
