package local

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// Maildir is the path of a Maildir. A mail program such as Dovecot reads it.
type Maildir string

// Check returns an error if the Maildir is not there and Store cannot make
// it. It writes nothing.
func (m Maildir) Check() error {
	dir := string(m)
	info, err := os.Stat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		dir = filepath.Dir(dir)
		info, err = os.Stat(dir)
	}
	if err != nil {
		return fmt.Errorf("find the directory %s, make it if it is not there: %w", dir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory, move it away or correct the path", dir)
	}
	return nil
}

// Stored is a message on the disk that no mail program sees yet.
type Stored struct {
	dir  Maildir
	name string
}

// Store writes msg to the disk, in the directory tmp of the Maildir. The caller
// must then call Show or Discard.
func (m Maildir) Store(sender, hostname string, msg io.Reader) (*Stored, error) {
	if err := m.create(); err != nil {
		return nil, err
	}
	s := &Stored{dir: m, name: fmt.Sprintf("%d.%s.%s", time.Now().Unix(), rand.Text(), hostname)}
	if err := write(s.path("tmp"), withReturnPath(sender, msg)); err != nil {
		s.Discard()
		return nil, temporary("write the message to %s: %w", s.path("tmp"), err)
	}
	return s, nil
}

// Show moves the message to the directory new, where a mail program finds it,
// and returns the name of the file.
func (s *Stored) Show() (string, error) {
	if err := os.Rename(s.path("tmp"), s.path("new")); err != nil {
		s.Discard()
		return "", temporary("move the message to %s: %w", s.path("new"), err)
	}
	if err := syncDir(filepath.Join(string(s.dir), "new")); err != nil {
		return "", temporary("write the directory of %s to the disk: %w", s.path("new"), err)
	}
	return s.name, nil
}

// Discard deletes the message. After Show, it does nothing.
func (s *Stored) Discard() { _ = os.Remove(s.path("tmp")) }

func (s *Stored) path(dir string) string { return filepath.Join(string(s.dir), dir, s.name) }

// create makes the directories that are not there. It does not make the parent
// of the Maildir, because a missing parent means a wrong path or a file system
// that is not mounted.
func (m Maildir) create() error {
	for _, dir := range []string{"", "tmp", "new", "cur"} {
		path := filepath.Join(string(m), dir)
		if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return temporary("make the directory %s, make its parent and let the relay write to it: %w", path, err)
		}
	}
	return nil
}

func write(path string, r io.Reader) error {
	f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

func syncDir(path string) error {
	d, err := os.Open(filepath.Clean(path))
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
