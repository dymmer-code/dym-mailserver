package newsletters

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
)

const token = "0123456789abcdef0123456789abcdef"

func attempt(seq int, mutate ...func(*Attempt)) Attempt {
	a := Attempt{Seq: seq, Sender: "bounce+" + token + "@shop.test", Recipient: "ann@example.com", Outcome: "accepted_remote",
		DSN: "2.0.0", Response: "250 ok", QueueID: "ABC123", HappenedAt: "2026-12-11T10:00:00Z"}
	for _, m := range mutate {
		m(&a)
	}
	return a
}

func dsn(to, action, status string) []byte {
	return []byte(strings.ReplaceAll(`From: MAILER-DAEMON@mx.example.com
To: `+to+`
Date: Fri, 11 Dec 2026 12:00:00 +0200
Subject: Undelivered Mail Returned to Sender
MIME-Version: 1.0
Content-Type: multipart/report; report-type=delivery-status; boundary="b"

--b
Content-Type: text/plain

Sorry.

--b
Content-Type: message/delivery-status

Reporting-MTA: dns; mx.example.com

Final-Recipient: rfc822; ann@example.com
Action: `+action+`
Status: `+status+`
Diagnostic-Code: smtp; 550 5.1.1 User unknown

--b--
`, "\n", "\r\n"))
}

type fake struct {
	rows    []Attempt
	sent    [][]dymmer.NewsletterEvent
	fail    error
	mailbox map[string][]byte
}

func (f *fake) DepositNewsletterEvents(_ context.Context, events []dymmer.NewsletterEvent) error {
	if f.fail != nil {
		return f.fail
	}
	f.sent = append(f.sent, events)
	return nil
}

func (f *fake) Export(after, limit int) ([]Attempt, error) {
	var rows []Attempt
	for _, r := range f.rows {
		if r.Seq > after && len(rows) < limit {
			rows = append(rows, r)
		}
	}
	return rows, nil
}

func (f *fake) LastSeq() (int, error) {
	last := 0
	for _, r := range f.rows {
		last = max(last, r.Seq)
	}
	return last, nil
}

func (f *fake) doveadm(args ...string) ([]byte, error) {
	line := strings.Join(args, " ")
	switch {
	case strings.HasPrefix(line, "search -u bounces@x.test mailbox INBOX SINCE 2026-11-27"):
		var out strings.Builder
		for _, uid := range []string{"1", "2", "3"} {
			if _, ok := f.mailbox[uid]; ok {
				fmt.Fprintf(&out, "guid %s\n", uid)
			}
		}
		return []byte(out.String()), nil
	case strings.HasPrefix(line, "fetch -u bounces@x.test text mailbox INBOX uid "):
		return append([]byte("text:\n"), f.mailbox[args[len(args)-1]]...), nil
	}
	return nil, errors.New("unexpected doveadm " + line)
}

func setup(t *testing.T, mailbox string) (Depositor, *fake, *[]string) {
	t.Helper()
	f := &fake{mailbox: map[string][]byte{}}
	var logs []string
	d := Depositor{API: f, CDR: f, Doveadm: f.doveadm, Mailbox: mailbox, Max: 200, SinceDays: 14,
		StateFile: filepath.Join(t.TempDir(), "newsletter-events.json"),
		Log:       func(line string) { logs = append(logs, line) },
		Now:       func() time.Time { return time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC) }}
	return d, f, &logs
}

func TestSendsOnlyWhatTheListsSentAndRemembersWhereItWas(t *testing.T) {
	d, f, _ := setup(t, "")
	f.rows = []Attempt{attempt(1), attempt(2, func(a *Attempt) { a.Sender = "ann@shop.test" }), attempt(3, func(a *Attempt) { a.Sender = "" }),
		attempt(4, func(a *Attempt) { a.Outcome, a.DSN = "deferred", "4.7.28" }), attempt(5, func(a *Attempt) { a.Outcome = "queued" })}
	result, err := d.Run(context.Background())
	if err != nil || result != (Result{Attempts: 2}) {
		t.Fatal(result, err)
	}
	if len(f.sent) != 1 || len(f.sent[0]) != 2 {
		t.Fatalf("%+v", f.sent)
	}
	first := f.sent[0][0]
	if first != (dymmer.NewsletterEvent{Token: token, Recipient: "ann@example.com", Outcome: "accepted_remote", DSN: "2.0.0",
		Response: "250 ok", QueueID: "ABC123", At: "2026-12-11T10:00:00Z"}) || f.sent[0][1].Outcome != "deferred" {
		t.Fatalf("%+v", f.sent[0])
	}
	f.sent = nil
	if _, err := d.Run(context.Background()); err != nil || f.sent != nil {
		t.Fatal(f.sent, err)
	}
}

func TestTheRecipientIsTheOneTheListWroteTo(t *testing.T) {
	d, f, _ := setup(t, "")
	f.rows = []Attempt{attempt(1, func(a *Attempt) { a.Recipient, a.OriginalRecipient = "ann@elsewhere.test", "ann@example.com" })}
	d.Run(context.Background())
	if f.sent[0][0].Recipient != "ann@example.com" {
		t.Fatalf("%+v", f.sent)
	}
}

func TestSendsInGroupsThatFitARequestAndCutsLongResponses(t *testing.T) {
	d, f, _ := setup(t, "")
	for n := 1; n <= 450; n++ {
		f.rows = append(f.rows, attempt(n, func(a *Attempt) { a.Response = strings.Repeat("x", 4096) }))
	}
	if _, err := d.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	var sizes []int
	for _, group := range f.sent {
		sizes = append(sizes, len(group))
		for _, e := range group {
			if len(e.Response) > 300 {
				t.Fatal("long response")
			}
		}
	}
	if fmt.Sprint(sizes) != "[200 200 50]" {
		t.Fatal(sizes)
	}
}

func TestKeepsItsPlaceWhenDymmerFails(t *testing.T) {
	d, f, _ := setup(t, "")
	f.rows = []Attempt{attempt(1)}
	f.fail = errors.New("down")
	if _, err := d.Run(context.Background()); err == nil {
		t.Fatal("no error")
	}
	f.fail = nil
	if _, err := d.Run(context.Background()); err != nil || len(f.sent) != 1 {
		t.Fatal(f.sent, err)
	}
}

func TestStartsAgainWhenTheRecordWasStartedAgain(t *testing.T) {
	d, f, logs := setup(t, "")
	f.rows = []Attempt{attempt(7)}
	d.Run(context.Background())
	f.rows = []Attempt{attempt(1)}
	d.Run(context.Background())
	if len(f.sent) != 2 || !strings.Contains(strings.Join(*logs, "\n"), "started again") {
		t.Fatal(f.sent, *logs)
	}
}

func TestADryRunSaysWhatItWouldDoAndChangesNothing(t *testing.T) {
	d, f, _ := setup(t, "bounces@x.test")
	f.rows = []Attempt{attempt(1)}
	f.mailbox["1"] = dsn("bounce+"+token+"@shop.test", "failed", "5.1.1")
	d.DryRun = true
	result, err := d.Run(context.Background())
	if err != nil || result != (Result{Attempts: 1, Bounces: 1}) || f.sent != nil {
		t.Fatal(result, err, f.sent)
	}
	if _, err := os.Stat(d.StateFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("state written", err)
	}
}

func TestReadsTheBouncesThatComeBackLaterOnce(t *testing.T) {
	d, f, _ := setup(t, "bounces@x.test")
	f.mailbox = map[string][]byte{"1": dsn("bounce+"+token+"@shop.test", "failed", "5.1.1"),
		"2": dsn("bounce+"+token+"@shop.test", "delayed", "4.2.2"), "3": []byte("Subject: hello\n\nhi\n")}
	for range 2 {
		if _, err := d.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.sent) != 1 || len(f.sent[0]) != 1 {
		t.Fatalf("%+v", f.sent)
	}
	want := dymmer.NewsletterEvent{Token: token, Recipient: "ann@example.com", Outcome: "failed", DSN: "5.1.1",
		Response: "smtp; 550 5.1.1 User unknown", At: "2026-12-11T10:00:00Z"}
	if f.sent[0][0] != want {
		t.Fatalf("%+v", f.sent[0][0])
	}
}

func TestABounceThatNamesNoListMessageIsIgnored(t *testing.T) {
	d, f, _ := setup(t, "bounces@x.test")
	f.mailbox["1"] = dsn("bounce@shop.test", "failed", "5.1.1")
	if result, err := d.Run(context.Background()); err != nil || result.Bounces != 0 || f.sent != nil {
		t.Fatal(result, err, f.sent)
	}
}

func TestWithoutAMailboxNoBounceIsRead(t *testing.T) {
	d, f, _ := setup(t, "")
	f.mailbox["1"] = dsn("bounce+"+token+"@shop.test", "failed", "5.1.1")
	d.Doveadm = func(...string) ([]byte, error) { t.Fatal("doveadm was run"); return nil, nil }
	d.Run(context.Background())
}

func TestABounceIsMarkedDoneOnlyAfterDymmerTookIt(t *testing.T) {
	d, f, _ := setup(t, "bounces@x.test")
	f.mailbox["1"] = dsn("bounce+"+token+"@shop.test", "failed", "5.1.1")
	f.fail = errors.New("down")
	if _, err := d.Run(context.Background()); err == nil {
		t.Fatal("no error")
	}
	f.fail = nil
	d.Run(context.Background())
	if len(f.sent) != 1 {
		t.Fatal(f.sent)
	}
}

func TestABounceWithLinesEndingInLFAloneIsRead(t *testing.T) {
	d, f, _ := setup(t, "bounces@x.test")
	f.mailbox["1"] = []byte(strings.ReplaceAll(string(dsn("bounce+"+token+"@shop.test", "failed", "5.1.1")), "\r\n", "\n"))
	if result, err := d.Run(context.Background()); err != nil || result.Bounces != 1 {
		t.Fatal(result, err)
	}
}
