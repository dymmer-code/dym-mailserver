package drafts

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dymmer-code/dym-mailserver/internal/dymmer"
)

const address = "draft+0123456789abcdef@example.com"

type api struct {
	addresses []dymmer.DraftAddress
	got       []dymmer.Draft
	err       error
}

func (a *api) DraftAddresses(context.Context) ([]dymmer.DraftAddress, error) { return a.addresses, nil }

func (a *api) DepositDraft(_ context.Context, d dymmer.Draft) (string, error) {
	if a.err != nil {
		return "", a.err
	}
	a.got = append(a.got, d)
	return "created", nil
}

type doveadm struct {
	messages map[string]string
	expunged []string
}

func (d *doveadm) run(args ...string) ([]byte, error) {
	switch args[0] {
	case "search":
		var out strings.Builder
		for uid := range d.messages {
			out.WriteString("guid " + uid + "\n")
		}
		return []byte(out.String()), nil
	case "fetch":
		return []byte("text:\n" + d.messages[args[len(args)-1]]), nil
	case "expunge":
		d.expunged = append(d.expunged, args[len(args)-1])
		return nil, nil
	}
	return nil, errors.New("unexpected")
}

func setup(t *testing.T, a *api, d *doveadm) (Collector, *int) {
	dir := t.TempDir()
	applied := 0
	return Collector{API: a, Doveadm: d.run, Mailbox: "drafts@example.net",
		RspamdMap: filepath.Join(dir, "rspamd.map"), PostfixMap: filepath.Join(dir, "newsletter_drafts"),
		SealFile: filepath.Join(dir, "seal"), Apply: func() error { applied++; return nil },
		Log: func(string) {}}, &applied
}

func read(t *testing.T, path string) string {
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func email(seal, body string) string {
	return "X-Dymmer-Draft-Address: " + address + "\r\nX-Dymmer-Draft-Sender: ann@example.com\r\n" +
		"X-Dymmer-Draft-Seal: " + seal + "\r\nMessage-ID: <1@x>\r\nSubject: =?utf-8?q?News_of_d=C3=ADa?=\r\n" + body
}

const alternative = "Content-Type: multipart/alternative; boundary=b\r\n\r\n" +
	"--b\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nHola ma=F1ana\r\n" +
	"--b\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\nPHA+SG9sYTwvcD4=\r\n--b--\r\n"

func TestWritesWhatTheServerHasToAccept(t *testing.T) {
	a := &api{addresses: []dymmer.DraftAddress{{Address: address, Senders: []string{"ann@example.com", "bob@example.com"}}}}
	c, applied := setup(t, a, &doveadm{})
	for range 2 {
		if _, err := c.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	seal := strings.TrimSpace(read(t, c.SealFile))
	want := "seal " + seal + "\ncollector drafts@example.net\n" + address + " ann@example.com,bob@example.com\n"
	if got := read(t, c.RspamdMap); got != want || len(seal) != 32 {
		t.Fatalf("rspamd map %q", got)
	}
	if got := read(t, c.PostfixMap); got != address+"\tdrafts@example.net\n" {
		t.Fatalf("postfix map %q", got)
	}
	if *applied != 1 {
		t.Fatalf("applied %d times", *applied)
	}
}

func TestKeepsTheLastValidConfiguration(t *testing.T) {
	a := &api{addresses: []dymmer.DraftAddress{{Address: address, Senders: []string{"ann@example.com"}}}}
	c, _ := setup(t, a, &doveadm{})
	if _, err := c.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := read(t, c.RspamdMap)
	for _, bad := range []dymmer.DraftAddress{
		{Address: "ann@example.com", Senders: []string{"ann@example.com"}},
		{Address: address, Senders: []string{"a b@example.com"}},
		{Address: address, Senders: []string{"x@example.com\nseal 1"}},
	} {
		a.addresses = []dymmer.DraftAddress{bad}
		if _, err := c.Run(context.Background()); err == nil {
			t.Fatalf("%+v was accepted", bad)
		}
		if read(t, c.RspamdMap) != before {
			t.Fatal("the files changed")
		}
	}
}

func TestDepositsWhatRspamdSealedAndRemovesIt(t *testing.T) {
	a := &api{}
	d := &doveadm{}
	c, _ := setup(t, a, d)
	if _, err := c.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	seal := strings.TrimSpace(read(t, c.SealFile))
	d.messages = map[string]string{"1": email(seal, alternative), "2": email("forged", alternative)}
	result, err := c.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.Deposited != 1 || result.Discarded != 1 || len(d.expunged) != 2 {
		t.Fatalf("%+v %v", result, d.expunged)
	}
	want := dymmer.Draft{Address: address, Sender: "ann@example.com", Subject: "News of día",
		HTML: "<p>Hola</p>", Text: "Hola mañana", ID: "<1@x>"}
	if len(a.got) != 1 || a.got[0] != want {
		t.Fatalf("%+v", a.got)
	}
}

func TestKeepsTheMailWhenDymmerCannotTakeIt(t *testing.T) {
	a := &api{}
	d := &doveadm{}
	c, _ := setup(t, a, d)
	if _, err := c.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	d.messages = map[string]string{"1": email(strings.TrimSpace(read(t, c.SealFile)), "\r\nHi\r\n")}
	a.err = errors.New("down")
	if _, err := c.Run(context.Background()); err == nil || len(d.expunged) != 0 {
		t.Fatalf("expunged %v", d.expunged)
	}
	a.err = &dymmer.Refused{Reason: "not_allowed"}
	if _, err := c.Run(context.Background()); err != nil || len(d.expunged) != 1 {
		t.Fatalf("%v %v", err, d.expunged)
	}
}

func TestDryRunTouchesNothing(t *testing.T) {
	d := &doveadm{messages: map[string]string{"1": email("x", "\r\nHi\r\n")}}
	c, applied := setup(t, &api{}, d)
	c.DryRun = true
	if _, err := c.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(c.RspamdMap); err == nil || *applied != 0 || len(d.expunged) != 0 {
		t.Fatal("something was touched")
	}
}
