package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenAppendsOneLinePerEvent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")

	for _, sender := range []string{"a@example.net", "x\n{\"forged\":true}"} {
		l, closeLog, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := l.Write(Event{Stage: "message", Action: Accepted, Sender: sender}); err != nil {
			t.Fatal(err)
		}
		if err := closeLog(); err != nil {
			t.Fatal(err)
		}
	}

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(b), "\n"); got != 2 {
		t.Errorf("got %d lines, want 2:\n%s", got, b)
	}
	if !strings.Contains(string(b), `"action":"accepted"`) {
		t.Errorf("the action is missing:\n%s", b)
	}
}
