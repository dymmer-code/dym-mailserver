package mailbox

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
)

type api struct {
	mailboxes []string
	reported  []dymmer.Usage
	reports   int
}

func (a *api) Mailboxes(context.Context) ([]string, error) { return a.mailboxes, nil }

func (a *api) ReportUsage(_ context.Context, _ time.Time, rows []dymmer.Usage) error {
	a.reports++
	a.reported = append(a.reported, rows...)
	return nil
}

// doveadm answers by the words of the command; it keeps what it was asked.
type doveadm struct {
	answers map[string]string
	fail    string
	asked   []string
}

func (d *doveadm) run(args ...string) ([]byte, error) {
	line := strings.Join(args, " ")
	d.asked = append(d.asked, line)
	if d.fail != "" && strings.Contains(line, d.fail) {
		return nil, errors.New("doveadm failed")
	}
	best := ""
	for words := range d.answers {
		if strings.Contains(line, words) && len(words) > len(best) {
			best = words
		}
	}
	return []byte(d.answers[best]), nil
}

const sizes = `[{"mailbox":"INBOX","messages":"2","vsize":"30"},{"mailbox":"Sent","messages":"0","vsize":"0"}]`

func store(t *testing.T, root, domain, key string) {
	t.Helper()
	dir := filepath.Join(root, domain, key, "storage")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "dovecot.map.index.log"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestUsageIsMeasuredAndReported(t *testing.T) {
	root := t.TempDir()
	store(t, root, "one.test", "k1")
	a := &api{mailboxes: []string{"ann@one.test"}}
	d := &doveadm{answers: map[string]string{"user -f home": "/mail/one.test/k1\n", "mailbox status": sizes}}
	count, bytes, err := (Usage{API: a, Doveadm: d.run, MailRoot: root}).Run(context.Background())
	if err != nil || count != 1 || bytes != 30 || len(a.reported) != 1 || a.reported[0] != (dymmer.Usage{Email: "ann@one.test", Bytes: 30}) {
		t.Fatal(count, bytes, err, a.reported)
	}
	if !strings.Contains(strings.Join(d.asked, "\n"), "-f json mailbox status -u ann@one.test messages vsize *") {
		t.Fatal(d.asked)
	}
	a.reports = 0
	if _, _, err := (Usage{API: a, Doveadm: d.run, MailRoot: root, DryRun: true}).Run(context.Background()); err != nil || a.reports != 0 {
		t.Fatal(err, a.reports)
	}
}

func TestNothingIsReportedIfOneCannotBeMeasured(t *testing.T) {
	root := t.TempDir()
	store(t, root, "one.test", "k1")
	for name, answers := range map[string]map[string]string{
		"no store":        {"user -f home": "/mail/one.test/other", "mailbox status": sizes},
		"strange home":    {"user -f home": "/mail/../etc", "mailbox status": sizes},
		"no inbox":        {"user -f home": "/mail/one.test/k1", "mailbox status": `[{"mailbox":"Sent","messages":"0","vsize":"0"}]`},
		"size of nothing": {"user -f home": "/mail/one.test/k1", "mailbox status": `[{"mailbox":"INBOX","messages":"1","vsize":"0"}]`},
	} {
		a := &api{mailboxes: []string{"ann@one.test"}}
		d := &doveadm{answers: answers}
		if _, _, err := (Usage{API: a, Doveadm: d.run, MailRoot: root}).Run(context.Background()); err == nil || a.reports != 0 {
			t.Error(name, err, a.reports)
		}
	}
}

func TestAnAddressDoveadmWouldReadAsSomethingElseIsRefused(t *testing.T) {
	for _, email := range []string{"a*@one.test", "a?b@one.test", "-A@one.test", "ann", "ann@../x"} {
		a := &api{mailboxes: []string{email}}
		d := &doveadm{}
		if _, _, err := (Usage{API: a, Doveadm: d.run, MailRoot: t.TempDir()}).Run(context.Background()); err == nil || len(d.asked) != 0 {
			t.Error(email, err, d.asked)
		}
	}
}
