package local

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// refusals are the exit statuses of sysexits.h that refuse a message for good:
// EX_DATAERR, EX_NOUSER, EX_UNAVAILABLE and EX_NOPERM. Each other status except
// 0 is temporary, so a fault of the program does not lose mail.
var refusals = []int{65, 67, 69, 77}

// maxStderr bounds the text of the program that goes to the log.
const maxStderr = 1024

// Program is a command with its arguments. No shell reads it.
type Program []string

// Check returns an error if the program is not there or is not executable.
func (p Program) Check() error {
	if _, err := exec.LookPath(p[0]); err != nil {
		return fmt.Errorf("find the program %s, install it or correct its path: %w", p[0], err)
	}
	return nil
}

// Deliver runs the program with msg on its standard input, and waits until it
// ends. A program that runs longer than timeout is stopped.
//
// The client chooses the sender and a part of the recipient. The program gets
// them in the environment and never as arguments, so they cannot be options.
func (p Program) Deliver(ctx context.Context, timeout time.Duration, sender, recipient string, msg io.Reader) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stderr := &head{max: maxStderr}
	cmd := exec.CommandContext(ctx, p[0], p[1:]...) // #nosec G204 -- the command comes from the configuration and not from the sender
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "SENDER=" + sender, "RECIPIENT=" + recipient}
	cmd.Stdin = withReturnPath(sender, msg)
	cmd.Stderr = stderr
	// A child of the program can keep the pipes open after the program ends.
	cmd.WaitDelay = 5 * time.Second

	err := cmd.Run()
	if err == nil || errors.Is(err, exec.ErrWaitDelay) {
		return "exit status 0", nil
	}
	if ctx.Err() != nil {
		return "", temporary("the program %s did not end in time: %w", p[0], ctx.Err())
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && slices.Contains(refusals, exit.ExitCode()) {
		return "", fmt.Errorf("%w: the program %s ended with %w: %s", errPermanent, p[0], err, stderr)
	}
	return "", temporary("the program %s ended with %w: %s", p[0], err, stderr)
}

// head keeps the first bytes that the program writes, and drops the others.
type head struct {
	buf bytes.Buffer
	max int
}

func (h *head) Write(b []byte) (int, error) {
	h.buf.Write(b[:min(len(b), h.max-h.buf.Len())])
	return len(b), nil
}

func (h *head) String() string { return strings.TrimSpace(h.buf.String()) }
