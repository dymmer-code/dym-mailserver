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
	rspamd := filepath.Join(dir, "rspamd")
	if err := os.Mkdir(rspamd, 0o755); err != nil {
		t.Fatal(err)
	}
	applied := 0
	return Collector{API: a, Doveadm: d.run, Mailbox: "drafts@example.net",
		RspamdDir: rspamd, PostfixMap: filepath.Join(dir, "newsletter_drafts"),
		SealFile: filepath.Join(dir, "seal"), ReloadRules: func() error { return nil },
		RspamdInside: "/inside", Load: Server{RulesDir: rspamd}.Load,
		Alias: func(changed bool) error {
			if changed {
				applied++
			}
			return nil
		},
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
	a := &api{addresses: []dymmer.DraftAddress{{Address: address, Senders: []dymmer.DraftSender{{Address: "ann@example.com", Logins: []string{"ann@example.com"}}, {Address: "news@example.com", Logins: []string{"ann@example.com", "bob@example.com"}}}}}}
	c, applied := setup(t, a, &doveadm{})
	for range 2 {
		if _, err := c.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	seal := strings.TrimSpace(read(t, c.SealFile))
	want := "seal " + seal + "\ncollector drafts@example.net\n" + address + " ann@example.com:ann@example.com,news@example.com:ann@example.com,news@example.com:bob@example.com\n"
	if got := read(t, filepath.Join(c.RspamdDir, "newsletter_drafts.map")); got != want || len(seal) != 32 {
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
	a := &api{addresses: []dymmer.DraftAddress{{Address: address, Senders: from("ann@example.com")}}}
	c, _ := setup(t, a, &doveadm{})
	if _, err := c.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	mapFile := filepath.Join(c.RspamdDir, "newsletter_drafts.map")
	before := read(t, mapFile)
	for _, bad := range []dymmer.DraftAddress{
		{Address: "ann@example.com", Senders: from("ann@example.com")},
		{Address: address, Senders: []dymmer.DraftSender{{Address: "ann@example.com"}}},
		{Address: address, Senders: from("a b@example.com")},
		{Address: address, Senders: []dymmer.DraftSender{{Address: "x@example.com", Logins: []string{"x@example.com\nseal 1"}}}},
	} {
		a.addresses = []dymmer.DraftAddress{bad}
		if _, err := c.Run(context.Background()); err == nil {
			t.Fatalf("%+v was accepted", bad)
		}
		if read(t, mapFile) != before {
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
	if entries, _ := os.ReadDir(c.RspamdDir); len(entries) != 0 || *applied != 0 || len(d.expunged) != 0 {
		t.Fatal("something was touched")
	}
}

func TestInstallsTheRuleAndKeepsItLoaded(t *testing.T) {
	c, _ := setup(t, &api{}, &doveadm{})
	reloads := 0
	c.ReloadRules = func() error { reloads++; return nil }
	local := filepath.Join(c.RspamdDir, "rspamd.local.lua")
	if err := os.WriteFile(local, []byte("-- another rule\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := c.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	rule := read(t, filepath.Join(c.RspamdDir, "newsletter-drafts.lua"))
	if !strings.Contains(rule, "NEWSLETTER_DRAFT") || reloads != 1 {
		t.Fatalf("reloads %d", reloads)
	}
	loader := loaderLine("/inside")
	if !strings.Contains(rule, "/inside/newsletter_drafts.map") {
		t.Fatal("the rule does not know its map")
	}
	if got := read(t, local); got != loader+"\n-- another rule\n" {
		t.Fatalf("local rules %q", got)
	}
	// Whoever replaces the local rules gets the line back
	if err := os.WriteFile(local, []byte("-- replaced\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Run(context.Background()); err != nil || reloads != 2 || !strings.HasPrefix(read(t, local), loaderLine("/inside")) {
		t.Fatalf("%v, reloads %d", err, reloads)
	}
}

func TestARuleThatIsRefusedIsTakenAwayAndNothingIsDelivered(t *testing.T) {
	a := &api{addresses: []dymmer.DraftAddress{{Address: address, Senders: from("ann@example.com")}}}
	c, applied := setup(t, a, &doveadm{})
	c.ReloadRules = func() error { return errors.New("syntax error") }
	if _, err := c.Run(context.Background()); err == nil || *applied != 0 {
		t.Fatalf("%v, applied %d", err, *applied)
	}
	if _, err := os.Stat(filepath.Join(c.RspamdDir, "newsletter-drafts.lua")); err == nil {
		t.Fatal("the rule stayed")
	}
}

func TestAliasAddsTheMapOfPostfixOnce(t *testing.T) {
	dir := t.TempDir()
	value := "hash:/etc/postfix/virtual_alias_maps"
	var ran []string
	j := Server{Postfix: []string{"jexec", "postfix"}, MapsDir: dir, MapsInside: "/etc/postfix",
		Run: func(name string, args ...string) ([]byte, error) {
			line := strings.Join(args, " ")
			ran = append(ran, line)
			switch {
			case strings.Contains(line, "postconf -h"):
				return []byte(value + "\n"), nil
			case strings.Contains(line, "postconf -e"):
				value = strings.TrimPrefix(args[len(args)-1], "virtual_alias_maps = ")
			case strings.Contains(line, "postmap"):
				return nil, os.WriteFile(filepath.Join(dir, "newsletter_drafts.db"), nil, 0o644)
			}
			return nil, nil
		}}
	if err := j.Alias(true); err != nil {
		t.Fatal(err)
	}
	if value != "hash:/etc/postfix/virtual_alias_maps, hash:/etc/postfix/newsletter_drafts" || len(ran) != 4 {
		t.Fatalf("%q %v", value, ran)
	}
	ran = nil
	if err := j.Alias(false); err != nil || len(ran) != 1 {
		t.Fatalf("%v %v", err, ran)
	}
}

func TestInAContainerTheLineIsAddedFromInside(t *testing.T) {
	var ran []string
	s := Server{Rspamd: []string{"docker", "exec", "rspamd-1"}, LocalInside: "/etc/rspamd/rspamd.local.lua",
		Run: func(name string, args ...string) ([]byte, error) {
			ran = append([]string{name}, args...)
			return []byte("added\n"), nil
		}}
	added, err := s.Load("the line")
	if err != nil || !added {
		t.Fatal(added, err)
	}
	if ran[0] != "docker" || ran[2] != "rspamd-1" || ran[len(ran)-2] != "the line" || ran[len(ran)-1] != s.LocalInside {
		t.Fatalf("%q", ran)
	}
}

func from(address string) []dymmer.DraftSender {
	return []dymmer.DraftSender{{Address: address, Logins: []string{address}}}
}

func TestTheRuleRunsBeforeTheAliasesOfRspamd(t *testing.T) {
	// Its `aliases` prefilter (top + 1) drops the `+code` of the recipients.
	if !strings.Contains(rule, "priority = require('lua_util').symbols_priorities.top + 2,") {
		t.Fatal("the rule does not run first")
	}
}

func TestTheRuleRefusesWhatIsSentStraightToTheCollector(t *testing.T) {
	if !strings.Contains(rule, "task:set_pre_result('reject', 'This mailbox does not take mail', SYMBOL)") {
		t.Fatal("anybody can write to the collector")
	}
}
