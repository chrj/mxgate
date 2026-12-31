package route

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/chrj/smtpd/v2"

	"github.com/chrj/mxgate/internal/config"
	"github.com/chrj/mxgate/internal/local"
	"github.com/chrj/mxgate/internal/metrics"
	"github.com/chrj/mxgate/internal/upstream"
)

// Transaction is one mail transaction with each target of a destination. After
// an error, the caller must call Close.
type Transaction struct {
	targets []target
	partial bool
	metrics *metrics.Set
}

// Receipt is what the targets say about a message that the relay delivered.
type Receipt struct {
	Reply string
	// Refused holds the error of each target that refused the message for good
	// after another one took it.
	Refused error
}

// target is one place that gets the message.
type target interface {
	// name says where the message goes, for the audit log.
	name() string
	rcpt(addr string) error
	// prepare stores what the target can store before it shows the message.
	prepare(msg io.Reader) error
	// send delivers the message and returns the reply of the target.
	send(ctx context.Context, msg io.Reader) (string, error)
	quit()
	close()
}

// Name says where the message goes, for the audit log.
func (t *Transaction) Name() string {
	names := make([]string, 0, len(t.targets))
	for _, target := range t.targets {
		names = append(names, target.name())
	}
	return strings.Join(names, ", ")
}

// Rcpt gives the recipient of d to each target. The key of d must be the one
// that the transaction started with.
func (t *Transaction) Rcpt(d Destination) error {
	taken := false
	for i, target := range t.targets {
		if err := target.rcpt(d.parts[i].recipient); err != nil {
			t.partial = taken
			return err
		}
		if _, ok := target.(server); ok {
			taken = true
		}
	}
	return nil
}

// Partial reports whether a server holds a recipient that another one refused.
// SMTP cannot take the recipient back, so the transaction is not good for
// another one.
func (t *Transaction) Partial() bool { return t.partial }

// Send delivers the message to each target. msg returns a new reader of the
// message for each call.
//
// The caller has one reply for the client, so the targets that can still go
// back come last. A Maildir stores the message first and shows it after all
// other targets took it. The others get the message in their order. An error
// before the first of them took the message means that no target has it.
//
// After that, a temporary error makes the client send the message again, and a
// target can get it two times. A target that refuses the message for good does
// not fail the transaction, because the next try has the same result.
func (t *Transaction) Send(ctx context.Context, msg func() io.Reader) (Receipt, error) {
	prepared := make([]time.Duration, len(t.targets))
	for i, target := range t.targets {
		start := time.Now()
		if err := target.prepare(msg()); err != nil {
			t.metrics.Upstream(target.name(), metrics.Message, start, err)
			return Receipt{}, err
		}
		prepared[i] = time.Since(start)
	}

	replies := make([]string, len(t.targets))
	var refused []error
	taken := false
	send := func(i int) error {
		target := t.targets[i]
		start := time.Now().Add(-prepared[i]) // the metric is the work for this target only
		reply, err := target.send(ctx, msg())
		t.metrics.Upstream(target.name(), metrics.Message, start, err)
		if err != nil && taken && isPermanent(err) {
			refused = append(refused, fmt.Errorf("%s: %w", target.name(), err))
			replies[i] = "refused: " + err.Error()
			return nil
		}
		if err != nil {
			return err
		}
		taken = true
		replies[i] = reply
		return nil
	}
	for _, last := range []bool{false, true} {
		for i, target := range t.targets {
			if _, isMaildir := target.(*maildir); isMaildir != last {
				continue
			}
			if err := send(i); err != nil {
				return Receipt{}, err
			}
		}
	}

	if len(replies) > 1 {
		for i, target := range t.targets {
			replies[i] = target.name() + ": " + replies[i]
		}
	}
	return Receipt{Reply: strings.Join(replies, ", "), Refused: errors.Join(refused...)}, nil
}

// Quit ends the transaction after a delivery.
func (t *Transaction) Quit() {
	for _, target := range t.targets {
		target.quit()
	}
}

// Close ends the transaction. A target that does not have the message yet does
// not get it.
func (t *Transaction) Close() {
	for _, target := range t.targets {
		target.close()
	}
}

func isPermanent(err error) bool {
	if own, ok := errors.AsType[smtpd.Error](err); ok {
		return own.Code >= 500
	}
	return upstream.IsPermanent(err)
}

// direct is for a target that stores nothing before the delivery.
type direct struct{}

func (direct) prepare(io.Reader) error { return nil }

type server struct {
	direct
	tx *upstream.Transaction
}

func (t server) name() string           { return t.tx.Addr }
func (t server) rcpt(addr string) error { return t.tx.Rcpt(addr) }
func (t server) quit()                  { t.tx.Quit() }
func (t server) close()                 { t.tx.Close() }

func (t server) send(_ context.Context, msg io.Reader) (string, error) { return t.tx.Send(msg) }

type program struct {
	direct
	command           local.Program
	sender, recipient string
	timeout           config.Duration
}

func (t *program) name() string    { return "command:" + t.command[0] }
func (*program) rcpt(string) error { return nil }
func (*program) quit()             {}
func (*program) close()            {}

func (t *program) send(ctx context.Context, msg io.Reader) (string, error) {
	return t.command.Deliver(ctx, t.timeout.D(), t.sender, t.recipient, msg)
}

type maildir struct {
	dir              local.Maildir
	sender, hostname string
	stored           *local.Stored
}

func (t *maildir) name() string    { return "maildir:" + string(t.dir) }
func (*maildir) rcpt(string) error { return nil }
func (*maildir) quit()             {}

func (t *maildir) prepare(msg io.Reader) error {
	stored, err := t.dir.Store(t.sender, t.hostname, msg)
	t.stored = stored
	return err
}

func (t *maildir) send(context.Context, io.Reader) (string, error) { return t.stored.Show() }

func (t *maildir) close() {
	if t.stored != nil {
		t.stored.Discard()
	}
}
