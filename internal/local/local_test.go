package local

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/chrj/smtpd/v2"
)

const (
	msg    = "Subject: hi\r\n\r\nbody\r\n"
	stored = "Return-Path: <a@example.net>\nSubject: hi\n\nbody\n"
)

func code(t *testing.T, err error) int {
	t.Helper()
	if err == nil {
		return 250
	}
	var reply smtpd.Error
	if !errors.As(err, &reply) {
		t.Fatalf("got %v, want an error with a reply", err)
	}
	return reply.Code
}

func files(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, filepath.Join(dir, e.Name()))
	}
	return names
}

func TestLineEndings(t *testing.T) {
	for in, want := range map[string]string{
		"a\r\nb\r\n": "a\nb\n",
		"a\nb":       "a\nb",
		"a\rb\r":     "a\rb\r",
		"a\r\r\n":    "a\r\n",
		"":           "",
	} {
		// The small reads put each CR at the end of a read.
		got, err := io.ReadAll(iotest.OneByteReader(withReturnPath("", iotest.OneByteReader(strings.NewReader(in)))))
		if err != nil || string(got) != "Return-Path: <>\n"+want {
			t.Errorf("%q: got %q, %v, want %q after the Return-Path", in, got, err, want)
		}
	}
}

func TestReturnPathHoldsNoLineBreak(t *testing.T) {
	got, err := io.ReadAll(withReturnPath("a\r\nX-Forged: 1", strings.NewReader("")))
	if err != nil || string(got) != "Return-Path: <a??X-Forged: 1>\n" {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestMaildir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "alice")
	for range 2 { // The second message finds the directories.
		s, err := Maildir(dir).Store("a@example.net", "mx.example.com", strings.NewReader(msg))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Show(); err != nil {
			t.Fatal(err)
		}
		s.Discard() // After Show, this does nothing.
	}

	got := files(t, filepath.Join(dir, "new"))
	if len(got) != 2 || len(files(t, filepath.Join(dir, "tmp"))) != 0 || len(files(t, filepath.Join(dir, "cur"))) != 0 {
		t.Fatalf("want two messages in new and no other file, got %q", got)
	}
	for _, path := range got {
		data, err := os.ReadFile(path)
		if err != nil || string(data) != stored {
			t.Errorf("got %q, %v, want %q", data, err, stored)
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("got %v, %v, want a file that only the owner can read", info, err)
		}
	}
}

func TestMaildirDiscard(t *testing.T) {
	dir := t.TempDir()
	s, err := Maildir(dir).Store("a@example.net", "mx.example.com", strings.NewReader(msg))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(files(t, filepath.Join(dir, "new"))); n != 0 {
		t.Errorf("a mail program sees %d messages before Show, want 0", n)
	}
	s.Discard()
	if n := len(files(t, filepath.Join(dir, "new"))) + len(files(t, filepath.Join(dir, "tmp"))); n != 0 {
		t.Errorf("%d files stay, want 0", n)
	}
}

func TestMaildirFaults(t *testing.T) {
	t.Run("no parent", func(t *testing.T) {
		m := Maildir(filepath.Join(t.TempDir(), "missing", "alice"))
		if _, err := m.Store("a@example.net", "mx.example.com", strings.NewReader(msg)); code(t, err) != 451 {
			t.Errorf("got %v, want 451", err)
		}
		if m.Check() == nil {
			t.Error("Check found no fault")
		}
	})
	t.Run("message ends early", func(t *testing.T) {
		dir := t.TempDir()
		r := io.MultiReader(strings.NewReader(msg), iotest.ErrReader(errors.New("lost")))
		if _, err := Maildir(dir).Store("a@example.net", "mx.example.com", r); code(t, err) != 451 {
			t.Errorf("got %v, want 451", err)
		}
		if n := len(files(t, filepath.Join(dir, "new"))) + len(files(t, filepath.Join(dir, "tmp"))); n != 0 {
			t.Errorf("%d files stay, want 0", n)
		}
	})
	t.Run("a file in its place", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "alice")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		for _, m := range []Maildir{Maildir(file), Maildir(filepath.Join(file, "mail"))} {
			if m.Check() == nil {
				t.Errorf("%s: Check found no fault", m)
			}
			if _, err := m.Store("a@example.net", "mx.example.com", strings.NewReader(msg)); code(t, err) != 451 {
				t.Errorf("%s: got %v, want 451", m, err)
			}
		}
	})
	t.Run("not made yet", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "alice")
		if err := Maildir(dir).Check(); err != nil {
			t.Error(err)
		}
		if _, err := os.Stat(dir); err == nil {
			t.Error("Check made the Maildir")
		}
	})
}

func TestProgram(t *testing.T) {
	big := strings.Repeat("x", 1<<20)
	tests := map[string]struct {
		script string
		msg    string
		code   int
		log    string // a part of the error
	}{
		"reads the message": {`cat > "$1/out"; echo "$SENDER $RECIPIENT $2" >> "$1/out"`, msg, 250, ""},
		"reads nothing":     {`exit 0`, big, 250, ""},
		"unknown user":      {`cat > /dev/null; exit 67`, msg, 554, "status 67"},
		"bad data":          {`exit 65`, big, 554, "status 65"},
		"try later":         {`exit 75`, msg, 451, "status 75"},
		"fault":             {`echo "no such table" >&2; exit 1`, msg, 451, "no such table"},
		"signal":            {`kill -9 $$`, msg, 451, "killed"},
		"long text":         {`head -c 100000 /dev/zero | tr '\0' x >&2; exit 1`, msg, 451, "xxx"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			p := Program{"/bin/sh", "-c", tt.script, "sh", dir, "two words; $(false)"}
			_, err := p.Deliver(context.Background(), 10*time.Second, "a@example.net", "b@example.com", strings.NewReader(tt.msg))
			if got := code(t, err); got != tt.code {
				t.Fatalf("got %d (%v), want %d", got, err, tt.code)
			}
			if tt.log != "" && (!strings.Contains(err.Error(), tt.log) || len(err.Error()) > 1500) {
				t.Errorf("got %d bytes %.200q, want a short text with %q", len(err.Error()), err, tt.log)
			}
			if name == "reads the message" {
				got, err := os.ReadFile(filepath.Join(dir, "out"))
				if want := stored + "a@example.net b@example.com two words; $(false)\n"; err != nil || string(got) != want {
					t.Errorf("got %q, %v, want %q", got, err, want)
				}
			}
		})
	}
}

func TestProgramGetsOnlyItsOwnEnvironment(t *testing.T) {
	t.Setenv("MXGATE_TEST", "private")
	p := Program{"/bin/sh", "-c", `test -z "$MXGATE_TEST"`}
	if _, err := p.Deliver(context.Background(), 10*time.Second, "", "b@example.com", strings.NewReader(msg)); err != nil {
		t.Error(err)
	}
}

func TestProgramStopsAfterTheTimeout(t *testing.T) {
	start := time.Now()
	_, err := Program{"/bin/sh", "-c", "exec sleep 60"}.Deliver(context.Background(), 100*time.Millisecond, "", "b@example.com", strings.NewReader(msg))
	if code(t, err) != 451 || time.Since(start) > 20*time.Second {
		t.Errorf("got %v after %s, want 451", err, time.Since(start))
	}
}

func TestMissingProgram(t *testing.T) {
	p := Program{"/missing/program"}
	if _, err := p.Deliver(context.Background(), time.Second, "", "b@example.com", strings.NewReader(msg)); code(t, err) != 451 {
		t.Errorf("got %v, want 451", err)
	}
	if p.Check() == nil {
		t.Error("Check found no fault")
	}
}
