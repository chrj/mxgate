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

// Check returns an error if the Maildir is not there and Deliver cannot make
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

// Deliver writes msg to the Maildir and returns the name of the file. The file
// is on the disk when Deliver returns. A mail program never sees a part of a
// message, because the file gets its name in new/ after the last write.
func (m Maildir) Deliver(sender, hostname string, msg io.Reader) (string, error) {
	if err := m.create(); err != nil {
		return "", err
	}

	name := fmt.Sprintf("%d.%s.%s", time.Now().Unix(), rand.Text(), hostname)
	tmp := filepath.Join(string(m), "tmp", name)
	if err := write(tmp, withReturnPath(sender, msg)); err != nil {
		_ = os.Remove(tmp)
		return "", temporary("write the message to %s: %w", tmp, err)
	}
	newDir := filepath.Join(string(m), "new")
	if err := os.Rename(tmp, filepath.Join(newDir, name)); err != nil {
		_ = os.Remove(tmp)
		return "", temporary("move the message to %s: %w", newDir, err)
	}
	if err := syncDir(newDir); err != nil {
		return "", temporary("write the directory %s to the disk: %w", newDir, err)
	}
	return name, nil
}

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
